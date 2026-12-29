package resilience

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"net/http"
	"time"
)

// JitterMode selects the backoff jitter algorithm.
type JitterMode int

const (
	// JitterFull picks a uniform random delay in [0, min(MaxDelay, BaseDelay*2^attempt)].
	JitterFull JitterMode = iota
	// JitterDecorrelated picks a uniform random delay in [BaseDelay, min(MaxDelay, prevDelay*3)].
	JitterDecorrelated
)

// RetryConfig configures exponential backoff retry behavior.
type RetryConfig struct {
	// MaxAttempts is the total number of invocations including the initial attempt (must be >= 1).
	MaxAttempts int
	// BaseDelay is the initial backoff delay (default 100ms).
	BaseDelay time.Duration
	// MaxDelay caps the backoff delay (default 10s).
	MaxDelay time.Duration
	// Jitter selects full or decorrelated jitter (default JitterFull).
	Jitter JitterMode
	// RandFloat64 optionally supplies a uniform [0.0, 1.0) sample for deterministic tests.
	// Defaults to a crypto/rand-backed generator.
	RandFloat64 func() float64
}

// IsTransientHTTPStatus reports whether statusCode is a standard transient HTTP status
// suitable for retrying idempotent requests (429, 502, 503, 504).
func IsTransientHTTPStatus(statusCode int) bool {
	switch statusCode {
	case http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// Retry invokes fn up to cfg.MaxAttempts times with jittered exponential backoff.
// It retries ONLY when isTransient != nil and isTransient(err) returns true,
// and aborts immediately when ctx is canceled or its deadline expires.
func Retry(ctx context.Context, cfg RetryConfig, isTransient func(error) bool, fn func(context.Context) error) error {
	if ctx == nil {
		return ErrNilContext
	}
	if fn == nil {
		return ErrNilFunc
	}
	if cfg.MaxAttempts < 1 {
		return fmt.Errorf("resilience: MaxAttempts must be >= 1, got %d", cfg.MaxAttempts)
	}
	if cfg.BaseDelay < 0 || cfg.MaxDelay < 0 {
		return fmt.Errorf("resilience: retry delays must be non-negative")
	}

	base := cfg.BaseDelay
	if base == 0 {
		base = 100 * time.Millisecond
	}
	maxDelay := cfg.MaxDelay
	if maxDelay == 0 {
		maxDelay = 10 * time.Second
	}
	if maxDelay < base {
		maxDelay = base
	}
	randFn := cfg.RandFloat64
	if randFn == nil {
		randFn = cryptoRandFloat64
	}

	prevDelay := base
	var lastErr error
	for attempt := 0; attempt < cfg.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		lastErr = fn(ctx)
		if lastErr == nil {
			return nil
		}
		if attempt == cfg.MaxAttempts-1 {
			return lastErr
		}
		if isTransient == nil || !isTransient(lastErr) {
			return lastErr
		}

		var sleep time.Duration
		sleep, prevDelay = nextBackoff(cfg.Jitter, attempt, base, maxDelay, prevDelay, randFn)
		if err := waitContext(ctx, sleep); err != nil {
			return err
		}
	}
	return lastErr
}

func nextBackoff(mode JitterMode, attempt int, base, maxDelay, prev time.Duration, randFn func() float64) (sleep, nextPrev time.Duration) {
	u := clampUnit(randFn())
	switch mode {
	case JitterDecorrelated:
		// upper = min(maxDelay, prev*3) without int64 overflow.
		upper := maxDelay
		if prev <= maxDelay/3 {
			upper = prev * 3
		}
		if upper < base {
			upper = base
		}
		span := upper - base
		scaled := float64(span) * u
		var delta time.Duration
		if scaled >= float64(span) {
			delta = span
		} else if scaled > 0 {
			delta = time.Duration(scaled)
		}
		if delta > maxDelay-base {
			sleep = maxDelay
		} else {
			sleep = base + delta
		}
		if sleep < base {
			sleep = base
		}
		return sleep, sleep
	default:
		// Full jitter: uniform in [0, min(maxDelay, base * 2^attempt)].
		capDelay := expCap(base, maxDelay, attempt)
		scaled := float64(capDelay) * u
		if scaled >= float64(capDelay) {
			sleep = capDelay
		} else if scaled > 0 {
			sleep = time.Duration(scaled)
		}
		if sleep > maxDelay {
			sleep = maxDelay
		}
		return sleep, sleep
	}
}

func expCap(base, maxDelay time.Duration, attempt int) time.Duration {
	if attempt <= 0 {
		return base
	}
	d := base
	for range attempt {
		if d >= maxDelay/2 {
			return maxDelay
		}
		d *= 2
	}
	if d > maxDelay {
		return maxDelay
	}
	return d
}

func clampUnit(u float64) float64 {
	if math.IsNaN(u) || math.IsInf(u, 0) || u <= 0 {
		return 0
	}
	if u >= 1 {
		return math.Nextafter(1.0, 0.0)
	}
	return u
}

func cryptoRandFloat64() float64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0.5
	}
	// Use top 53 bits for exact uniform float64 in [0, 1).
	v := binary.BigEndian.Uint64(b[:]) >> 11
	return float64(v) / (1 << 53)
}

func waitContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
