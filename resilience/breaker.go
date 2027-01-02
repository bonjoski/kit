// Package resilience provides per-target circuit breakers and jittered
// exponential backoff retries with strict context cancellation and zero lock-held I/O.
package resilience

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// State represents the current state of a circuit breaker.
type State int

const (
	// StateClosed allows requests through normally while counting consecutive failures.
	StateClosed State = iota
	// StateOpen short-circuits all requests until ResetTimeout elapses.
	StateOpen
	// StateHalfOpen admits a bounded number of probe requests to test recovery.
	StateHalfOpen
)

// String returns the human-readable state name.
func (s State) String() string {
	switch s {
	case StateClosed:
		return "closed"
	case StateOpen:
		return "open"
	case StateHalfOpen:
		return "half-open"
	default:
		return "unknown"
	}
}

var (
	// ErrCircuitOpen is returned when the circuit breaker is open or half-open probes are saturated.
	ErrCircuitOpen = errors.New("resilience: circuit breaker is open")
	// ErrNilContext is returned when a nil context.Context is passed.
	ErrNilContext = errors.New("resilience: nil context")
	// ErrNilFunc is returned when a nil callback is passed.
	ErrNilFunc = errors.New("resilience: nil function")
)

// BreakerConfig configures a per-target Breaker.
type BreakerConfig struct {
	// FailureThreshold is consecutive failures required to open the circuit (default 5).
	FailureThreshold int
	// ResetTimeout is how long the circuit stays open before transitioning to half-open (default 30s).
	ResetTimeout time.Duration
	// HalfOpenMaxProbes is max concurrent probes permitted in half-open state (default 1).
	HalfOpenMaxProbes int
	// SuccessThreshold is consecutive half-open probe successes required to close (default 1).
	SuccessThreshold int
	// ShouldTrip classifies whether an error counts as a target failure.
	// Defaults to tripping on all non-nil errors except context.Canceled.
	ShouldTrip func(error) bool
	// Now overrides the clock for deterministic testing; defaults to time.Now.
	Now func() time.Time
}

// Counts snapshots current breaker counters.
type Counts struct {
	ConsecutiveFailures  int
	ConsecutiveSuccesses int
	HalfOpenInFlight     int
}

// Breaker isolates failures for a single downstream target without holding locks across I/O.
type Breaker struct {
	mu               sync.Mutex
	generation       uint64
	state            State
	failures         int
	successes        int
	halfOpenInFlight int
	openedAt         time.Time

	failureThreshold  int
	resetTimeout      time.Duration
	halfOpenMaxProbes int
	successThreshold  int
	shouldTrip        func(error) bool
	now               func() time.Time
}

// NewBreaker constructs a validated per-target circuit breaker.
func NewBreaker(cfg BreakerConfig) (*Breaker, error) {
	if cfg.FailureThreshold < 0 {
		return nil, fmt.Errorf("resilience: failure threshold must be non-negative, got %d", cfg.FailureThreshold)
	}
	if cfg.ResetTimeout < 0 {
		return nil, fmt.Errorf("resilience: reset timeout must be non-negative, got %v", cfg.ResetTimeout)
	}
	if cfg.HalfOpenMaxProbes < 0 {
		return nil, fmt.Errorf("resilience: half-open max probes must be non-negative, got %d", cfg.HalfOpenMaxProbes)
	}
	if cfg.SuccessThreshold < 0 {
		return nil, fmt.Errorf("resilience: success threshold must be non-negative, got %d", cfg.SuccessThreshold)
	}

	ft := cfg.FailureThreshold
	if ft == 0 {
		ft = 5
	}
	rt := cfg.ResetTimeout
	if rt == 0 {
		rt = 30 * time.Second
	}
	hp := cfg.HalfOpenMaxProbes
	if hp == 0 {
		hp = 1
	}
	st := cfg.SuccessThreshold
	if st == 0 {
		st = 1
	}
	shouldTrip := cfg.ShouldTrip
	if shouldTrip == nil {
		shouldTrip = defaultShouldTrip
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Breaker{
		state:             StateClosed,
		failureThreshold:  ft,
		resetTimeout:      rt,
		halfOpenMaxProbes: hp,
		successThreshold:  st,
		shouldTrip:        shouldTrip,
		now:               nowFn,
	}, nil
}

func defaultShouldTrip(err error) bool {
	if err == nil {
		return false
	}
	// Caller-initiated cancellation does not indicate downstream target failure.
	return !errors.Is(err, context.Canceled)
}

// State returns the current breaker state, accounting for ResetTimeout expiration.
func (b *Breaker) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.advanceStateLocked(b.now())
	return b.state
}

// Counts returns a snapshot of the breaker's internal counters.
func (b *Breaker) Counts() Counts {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.advanceStateLocked(b.now())
	return Counts{
		ConsecutiveFailures:  b.failures,
		ConsecutiveSuccesses: b.successes,
		HalfOpenInFlight:     b.halfOpenInFlight,
	}
}

// Reset forces the breaker back to StateClosed and clears failure counters.
func (b *Breaker) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.generation++
	b.state = StateClosed
	b.failures = 0
	b.successes = 0
	b.halfOpenInFlight = 0
	b.openedAt = time.Time{}
}

// Do executes fn if the breaker allows the call, recording the outcome without
// holding any lock while fn runs.
func (b *Breaker) Do(ctx context.Context, fn func(context.Context) error) error {
	if ctx == nil {
		return ErrNilContext
	}
	if fn == nil {
		return ErrNilFunc
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	gen, probe, err := b.beforeCall()
	if err != nil {
		return err
	}

	completed := false
	defer func() {
		if !completed {
			// Ensure a panic inside fn releases the half-open slot and records failure.
			b.afterCall(gen, probe, outcomeFailure)
		}
	}()

	callErr := fn(ctx)
	outcome := classifyOutcome(callErr, b.shouldTrip)
	b.afterCall(gen, probe, outcome)
	completed = true
	return callErr
}

type callOutcome uint8

const (
	outcomeSuccess callOutcome = iota
	outcomeIgnore
	outcomeFailure
)

func classifyOutcome(err error, shouldTrip func(error) bool) callOutcome {
	if err == nil {
		return outcomeSuccess
	}
	if shouldTrip(err) {
		return outcomeFailure
	}
	return outcomeIgnore
}

func (b *Breaker) advanceStateLocked(now time.Time) {
	if b.state == StateOpen && now.Sub(b.openedAt) >= b.resetTimeout {
		b.generation++
		b.state = StateHalfOpen
		b.failures = 0
		b.successes = 0
		b.halfOpenInFlight = 0
	}
}

func (b *Breaker) beforeCall() (gen uint64, isHalfOpenProbe bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.advanceStateLocked(b.now())

	switch b.state {
	case StateClosed:
		return b.generation, false, nil
	case StateOpen:
		return b.generation, false, ErrCircuitOpen
	case StateHalfOpen:
		if b.halfOpenInFlight >= b.halfOpenMaxProbes {
			return b.generation, false, ErrCircuitOpen
		}
		b.halfOpenInFlight++
		return b.generation, true, nil
	default:
		return b.generation, false, ErrCircuitOpen
	}
}

func (b *Breaker) afterCall(gen uint64, isHalfOpenProbe bool, outcome callOutcome) {
	b.mu.Lock()
	defer b.mu.Unlock()

	// Ignore stale completions from prior epochs/transitions (prevents Reset/HalfOpen corruption).
	if b.generation != gen {
		return
	}

	now := b.now()
	if isHalfOpenProbe && b.halfOpenInFlight > 0 {
		b.halfOpenInFlight--
	}

	switch outcome {
	case outcomeFailure:
		b.successes = 0
		switch b.state {
		case StateHalfOpen:
			b.generation++
			b.state = StateOpen
			b.openedAt = now
			b.failures = b.failureThreshold
			b.halfOpenInFlight = 0
		case StateClosed:
			b.failures++
			if b.failures >= b.failureThreshold {
				b.generation++
				b.state = StateOpen
				b.openedAt = now
			}
		}
	case outcomeSuccess:
		switch b.state {
		case StateClosed:
			b.failures = 0
		case StateHalfOpen:
			if isHalfOpenProbe {
				b.successes++
				if b.successes >= b.successThreshold {
					b.generation++
					b.state = StateClosed
					b.failures = 0
					b.successes = 0
					b.halfOpenInFlight = 0
					b.openedAt = time.Time{}
				}
			}
		}
	case outcomeIgnore:
		// Non-tripping error: release any half-open probe slot without mutating failure/success streaks.
	}
}
