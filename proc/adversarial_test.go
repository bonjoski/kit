package proc

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAdversarialTimeoutKillsProcessGroup(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("unix shell process group test")
	}
	start := time.Now()
	_, err := Run(context.Background(), "sh", []string{"-c", "sleep 30 & wait"}, Options{
		Timeout:   200 * time.Millisecond,
		WaitDelay: 500 * time.Millisecond,
		Setpgid:   true,
	})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("timeout took too long to reap child group: %v", elapsed)
	}
}

func TestAdversarialAmbientSecretEnvStripped(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "SHOULD_NOT_LEAK_12345")
	t.Setenv("MY_SECRET_TOKEN", "SHOULD_NOT_LEAK_67890")
	res, err := Run(context.Background(), "sh", []string{"-c", "env"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Stdout)
	if strings.Contains(out, "SHOULD_NOT_LEAK") || strings.Contains(out, "AWS_SECRET_ACCESS_KEY") {
		t.Fatalf("ambient secrets leaked to subprocess: %q", out)
	}
}

func TestAdversarialInvalidArgsAndOutputCap(t *testing.T) {
	t.Parallel()
	if _, err := Command(context.Background(), "", nil, Options{}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("expected ErrInvalidArg for empty name, got %v", err)
	}
	if _, err := Command(context.Background(), "echo", []string{"bad\x00arg"}, Options{}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("expected ErrInvalidArg for NUL arg, got %v", err)
	}
	if _, err := Command(context.Background(), "echo", nil, Options{ExtraEnv: []string{"NOEQUALS"}}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("expected ErrInvalidArg for bad ExtraEnv, got %v", err)
	}
	if _, err := Command(nil, "echo", nil, Options{}); !errors.Is(err, ErrInvalidArg) { //nolint:staticcheck // intentionally testing nil ctx guard
		t.Fatalf("expected ErrInvalidArg for nil ctx, got %v", err)
	}

	_, err := Run(context.Background(), "sh", []string{"-c", "head -c 4096 /dev/zero | tr '\\0' 'a'"}, Options{
		MaxStdoutBytes: 128,
	})
	if !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("expected ErrOutputTooLarge, got %v", err)
	}
}

func TestAdversarialCommandRejectsIgnoredTimeout(t *testing.T) {
	t.Parallel()
	if _, err := Command(context.Background(), "echo", nil, Options{Timeout: 50 * time.Millisecond}); !errors.Is(err, ErrInvalidArg) {
		t.Fatalf("expected ErrInvalidArg when Timeout set on Command, got %v", err)
	}
}

func TestAdversarialDefaultEnvAllowlistImmutable(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "SHOULD_NOT_LEAK_MUTATION")
	a := DefaultEnvAllowlist()
	a[0] = "AWS_SECRET_ACCESS_KEY"
	res, err := Run(context.Background(), "sh", []string{"-c", "env"}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.Stdout), "SHOULD_NOT_LEAK_MUTATION") {
		t.Fatal("mutating DefaultEnvAllowlist copy leaked secret")
	}
}

func TestAdversarialConcurrentRun(t *testing.T) {
	t.Parallel()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			res, err := Run(context.Background(), "sh", []string{"-c", "echo ok"}, Options{
				Timeout: 5 * time.Second,
				Setpgid: true,
			})
			if err != nil {
				t.Errorf("worker %d: %v", id, err)
				return
			}
			if strings.TrimSpace(string(res.Stdout)) != "ok" {
				t.Errorf("worker %d: got %q", id, res.Stdout)
			}
		}(i)
	}
	wg.Wait()
}
