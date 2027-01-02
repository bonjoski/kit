package resilience_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bonjoski/kit/resilience"
)

func TestBreakerLifecycle(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	b, err := resilience.NewBreaker(resilience.BreakerConfig{
		FailureThreshold:  2,
		ResetTimeout:      10 * time.Second,
		HalfOpenMaxProbes: 1,
		SuccessThreshold:  1,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewBreaker: %v", err)
	}

	boom := errors.New("upstream 503")
	if err := b.Do(t.Context(), func(context.Context) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("attempt 1 = %v, want boom", err)
	}
	if b.State() != resilience.StateClosed {
		t.Fatalf("state after 1 failure = %v, want closed", b.State())
	}

	if err := b.Do(t.Context(), func(context.Context) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("attempt 2 = %v, want boom", err)
	}
	if b.State() != resilience.StateOpen {
		t.Fatalf("state after 2 failures = %v, want open", b.State())
	}

	// Calls while open must short-circuit with ErrCircuitOpen.
	called := false
	if err := b.Do(t.Context(), func(context.Context) error { called = true; return nil }); !errors.Is(err, resilience.ErrCircuitOpen) {
		t.Fatalf("open call = %v, want ErrCircuitOpen", err)
	}
	if called {
		t.Fatal("callback invoked while circuit open")
	}

	// Advance clock past ResetTimeout -> half-open -> probe succeeds -> closed.
	now = now.Add(11 * time.Second)
	if b.State() != resilience.StateHalfOpen {
		t.Fatalf("state after reset timeout = %v, want half-open", b.State())
	}
	if err := b.Do(t.Context(), func(context.Context) error { return nil }); err != nil {
		t.Fatalf("half-open probe failed: %v", err)
	}
	if b.State() != resilience.StateClosed {
		t.Fatalf("state after probe success = %v, want closed", b.State())
	}
}

func TestRetryFullAndDecorrelatedJitterWithSynctest(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		transient := errors.New("transient 503")
		attempts := 0
		err := resilience.Retry(t.Context(), resilience.RetryConfig{
			MaxAttempts: 4,
			BaseDelay:   100 * time.Millisecond,
			MaxDelay:    1 * time.Second,
			Jitter:      resilience.JitterFull,
			RandFloat64: func() float64 { return 0.5 },
		}, func(e error) bool { return errors.Is(e, transient) }, func(context.Context) error {
			attempts++
			if attempts < 3 {
				return transient
			}
			return nil
		})
		if err != nil {
			t.Fatalf("Retry full jitter failed: %v", err)
		}
		if attempts != 3 {
			t.Fatalf("attempts = %d, want 3", attempts)
		}

		// Decorrelated jitter exhaustion.
		attempts = 0
		err = resilience.Retry(t.Context(), resilience.RetryConfig{
			MaxAttempts: 3,
			BaseDelay:   50 * time.Millisecond,
			MaxDelay:    200 * time.Millisecond,
			Jitter:      resilience.JitterDecorrelated,
			RandFloat64: func() float64 { return 0.75 },
		}, func(e error) bool { return errors.Is(e, transient) }, func(context.Context) error {
			attempts++
			return transient
		})
		if !errors.Is(err, transient) || attempts != 3 {
			t.Fatalf("decorrelated jitter = (%v, attempts=%d), want (transient, 3)", err, attempts)
		}
	})
}

func TestIsTransientHTTPStatus(t *testing.T) {
	t.Parallel()
	for _, code := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		if !resilience.IsTransientHTTPStatus(code) {
			t.Fatalf("expected HTTP %d to be transient", code)
		}
	}
	for _, code := range []int{http.StatusOK, http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		if resilience.IsTransientHTTPStatus(code) {
			t.Fatalf("expected HTTP %d to be non-transient", code)
		}
	}
}

func TestBreaker_HalfOpenNonTrippingErrorDoesNotClose(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	nonTripping := errors.New("policy deny")
	upstreamFail := errors.New("upstream 503")

	b, err := resilience.NewBreaker(resilience.BreakerConfig{
		FailureThreshold:  1,
		ResetTimeout:      10 * time.Second,
		HalfOpenMaxProbes: 1,
		SuccessThreshold:  1,
		ShouldTrip: func(err error) bool {
			return err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, nonTripping)
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewBreaker: %v", err)
	}

	if err := b.Do(t.Context(), func(context.Context) error { return upstreamFail }); !errors.Is(err, upstreamFail) {
		t.Fatalf("initial failure = %v, want upstreamFail", err)
	}
	if b.State() != resilience.StateOpen {
		t.Fatalf("state after failure = %v, want open", b.State())
	}

	now = now.Add(11 * time.Second)
	if b.State() != resilience.StateHalfOpen {
		t.Fatalf("state after reset timeout = %v, want half-open", b.State())
	}

	// Non-tripping context.Canceled probe must release slot without closing breaker.
	if err := b.Do(t.Context(), func(context.Context) error { return context.Canceled }); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled probe = %v, want context.Canceled", err)
	}
	if b.State() != resilience.StateHalfOpen || b.Counts().HalfOpenInFlight != 0 || b.Counts().ConsecutiveSuccesses != 0 {
		t.Fatalf("after canceled probe: state=%v counts=%+v, want half-open with 0 in-flight/successes", b.State(), b.Counts())
	}

	// Custom non-tripping probe error must also leave breaker half-open.
	if err := b.Do(t.Context(), func(context.Context) error { return nonTripping }); !errors.Is(err, nonTripping) {
		t.Fatalf("non-tripping probe = %v, want nonTripping", err)
	}
	if b.State() != resilience.StateHalfOpen || b.Counts().HalfOpenInFlight != 0 || b.Counts().ConsecutiveSuccesses != 0 {
		t.Fatalf("after non-tripping probe: state=%v counts=%+v, want half-open with 0 in-flight/successes", b.State(), b.Counts())
	}

	// Only a real nil success closes the half-open breaker.
	if err := b.Do(t.Context(), func(context.Context) error { return nil }); err != nil {
		t.Fatalf("healthy probe failed: %v", err)
	}
	if b.State() != resilience.StateClosed {
		t.Fatalf("state after healthy probe = %v, want closed", b.State())
	}
}

func TestBreaker_ClosedNonTrippingErrorDoesNotResetFailures(t *testing.T) {
	t.Parallel()

	upstreamFail := errors.New("upstream 503")
	nonTripping := errors.New("policy deny")
	b, err := resilience.NewBreaker(resilience.BreakerConfig{
		FailureThreshold: 2,
		ResetTimeout:     10 * time.Second,
		ShouldTrip: func(err error) bool {
			return err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, nonTripping)
		},
	})
	if err != nil {
		t.Fatalf("NewBreaker: %v", err)
	}

	if err := b.Do(t.Context(), func(context.Context) error { return upstreamFail }); !errors.Is(err, upstreamFail) {
		t.Fatalf("failure 1 = %v, want upstreamFail", err)
	}
	if got := b.Counts().ConsecutiveFailures; got != 1 {
		t.Fatalf("failures after err 1 = %d, want 1", got)
	}

	for _, ignored := range []error{context.Canceled, nonTripping} {
		if err := b.Do(t.Context(), func(context.Context) error { return ignored }); !errors.Is(err, ignored) {
			t.Fatalf("ignored call = %v, want %v", err, ignored)
		}
		if got := b.Counts().ConsecutiveFailures; got != 1 {
			t.Fatalf("failures after ignored %v = %d, want 1", ignored, got)
		}
	}

	if err := b.Do(t.Context(), func(context.Context) error { return upstreamFail }); !errors.Is(err, upstreamFail) {
		t.Fatalf("failure 2 = %v, want upstreamFail", err)
	}
	if b.State() != resilience.StateOpen {
		t.Fatalf("state after 2nd real failure = %v, want open", b.State())
	}
}
