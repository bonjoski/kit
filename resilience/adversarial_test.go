package resilience_test

import (
	"context"
	"errors"
	"math"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bonjoski/kit/resilience"
	"github.com/bonjoski/kit/testkit"
)

func TestAdversarialBreakerPanicAndNoLockAcrossIO(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	b, err := resilience.NewBreaker(resilience.BreakerConfig{
		FailureThreshold:  1,
		ResetTimeout:      time.Second,
		HalfOpenMaxProbes: 1,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewBreaker: %v", err)
	}

	// Trip breaker, advance to half-open, then panic inside probe.
	_ = b.Do(t.Context(), func(context.Context) error { return errors.New("fail") })
	now = now.Add(2 * time.Second)

	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected panic to propagate")
			}
		}()
		_ = b.Do(t.Context(), func(context.Context) error {
			panic("downstream boom")
		})
	}()

	// Half-open slot must be released and breaker must re-open (not deadlock).
	if b.State() != resilience.StateOpen {
		t.Fatalf("state after half-open panic = %v, want open", b.State())
	}
	if b.Counts().HalfOpenInFlight != 0 {
		t.Fatalf("half-open slot leaked: %d", b.Counts().HalfOpenInFlight)
	}

	// Verify breaker never holds mutex across user fn (re-entrant State() call inside fn must not deadlock).
	b.Reset()
	if err := b.Do(t.Context(), func(context.Context) error {
		_ = b.State()
		_ = b.Counts()
		return nil
	}); err != nil {
		t.Fatalf("re-entrant State() failed: %v", err)
	}
}

func TestAdversarialBreakerConcurrentHalfOpenProbeCap(t *testing.T) {
	t.Parallel()

	var now atomic.Int64
	now.Store(time.Now().UnixNano())
	b, err := resilience.NewBreaker(resilience.BreakerConfig{
		FailureThreshold:  1,
		ResetTimeout:      time.Second,
		HalfOpenMaxProbes: 1,
		Now:               func() time.Time { return time.Unix(0, now.Load()) },
	})
	if err != nil {
		t.Fatalf("NewBreaker: %v", err)
	}
	_ = b.Do(t.Context(), func(context.Context) error { return errors.New("trip") })
	now.Add(int64(2 * time.Second))

	gate := make(chan struct{})
	var admitted atomic.Int32
	var rejected atomic.Int32

	go func() {
		time.Sleep(10 * time.Millisecond)
		close(gate)
	}()

	testkit.RunConcurrent(t, 8, func(_ int) error {
		err := b.Do(t.Context(), func(context.Context) error {
			admitted.Add(1)
			<-gate
			return nil
		})
		if errors.Is(err, resilience.ErrCircuitOpen) {
			rejected.Add(1)
			return nil
		}
		return err
	})

	if admitted.Load() < 1 {
		t.Fatal("expected at least 1 probe admitted")
	}
	if rejected.Load() == 0 {
		t.Fatal("expected concurrent probes to be capped while first probe in flight")
	}
}

func TestAdversarialRetryCancellationAndOverflowAndNonTransient(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		transient := errors.New("transient")
		attempts := 0

		err := resilience.Retry(ctx, resilience.RetryConfig{
			MaxAttempts: 100, // Also stress-tests shift overflow guard.
			BaseDelay:   10 * time.Second,
			MaxDelay:    time.Hour,
			RandFloat64: func() float64 { return math.NaN() }, // Malformed NaN must clamp safely to 0.
		}, func(e error) bool { return errors.Is(e, transient) }, func(context.Context) error {
			attempts++
			if attempts == 2 {
				cancel()
			}
			return transient
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}

		// Nil isTransient MUST fail closed (1 attempt only, never retry).
		calls := 0
		permErr := errors.New("non-idempotent failure")
		err = resilience.Retry(t.Context(), resilience.RetryConfig{MaxAttempts: 5}, nil, func(context.Context) error {
			calls++
			return permErr
		})
		if !errors.Is(err, permErr) || calls != 1 {
			t.Fatalf("nil isTransient retried unexpectedly: err=%v calls=%d", err, calls)
		}
	})
}

func TestRegressionBreakerGenerationIgnoresStaleOutcomes(t *testing.T) {
	t.Parallel()

	var now atomic.Int64
	now.Store(time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC).UnixNano())
	b, err := resilience.NewBreaker(resilience.BreakerConfig{
		FailureThreshold:  1,
		ResetTimeout:      time.Second,
		HalfOpenMaxProbes: 1,
		SuccessThreshold:  1,
		Now:               func() time.Time { return time.Unix(0, now.Load()) },
	})
	if err != nil {
		t.Fatalf("NewBreaker: %v", err)
	}

	// Start a slow failing call in StateClosed (gen 0).
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- b.Do(t.Context(), func(context.Context) error {
			close(started)
			<-release
			return errors.New("stale closed failure")
		})
	}()
	<-started

	// Trip breaker via a second call, then advance to StateHalfOpen (new generation).
	_ = b.Do(t.Context(), func(context.Context) error { return errors.New("trip now") })
	now.Add(int64(2 * time.Second))
	if b.State() != resilience.StateHalfOpen {
		t.Fatalf("expected StateHalfOpen, got %v", b.State())
	}

	// Release stale gen-0 failure; it MUST NOT re-open the StateHalfOpen breaker!
	close(release)
	if staleErr := <-done; staleErr == nil {
		t.Fatal("expected stale failure error returned to caller")
	}
	if b.State() != resilience.StateHalfOpen {
		t.Fatalf("stale generation outcome corrupted StateHalfOpen -> %v", b.State())
	}
}

func TestRegressionDecorrelatedJitterMaxInt64NoWrap(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		transient := errors.New("transient")
		attempts := 0
		err := resilience.Retry(ctx, resilience.RetryConfig{
			MaxAttempts: 3,
			BaseDelay:   10 * time.Second,
			MaxDelay:    time.Duration(math.MaxInt64),
			Jitter:      resilience.JitterDecorrelated,
			RandFloat64: func() float64 { return 0.999999999 },
		}, func(e error) bool { return errors.Is(e, transient) }, func(context.Context) error {
			attempts++
			return transient
		})
		// Must sleep cleanly until ctx timeout (NOT wrap negative and spin through all 3 attempts!).
		if !errors.Is(err, context.DeadlineExceeded) || attempts != 1 {
			t.Fatalf("expected sleep until DeadlineExceeded after 1 attempt (no negative wrap), got err=%v attempts=%d", err, attempts)
		}
	})
}
