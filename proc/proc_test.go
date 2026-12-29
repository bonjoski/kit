package proc

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestRunSuccessAndExitCode(t *testing.T) {
	t.Parallel()
	res, err := Run(context.Background(), "sh", []string{"-c", "echo hello; echo warn >&2"}, Options{
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(res.Stdout)) != "hello" || strings.TrimSpace(string(res.Stderr)) != "warn" || res.ExitCode != 0 {
		t.Fatalf("unexpected result: stdout=%q stderr=%q code=%d", res.Stdout, res.Stderr, res.ExitCode)
	}

	res, err = Run(context.Background(), "sh", []string{"-c", "exit 7"}, Options{})
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || res.ExitCode != 7 {
		t.Fatalf("expected exit code 7, got code=%d err=%v", res.ExitCode, err)
	}
}

func TestRunExtraEnvAndEmptyAllowlist(t *testing.T) {
	t.Parallel()
	res, err := Run(context.Background(), "sh", []string{"-c", "echo $CUSTOM"}, Options{
		EnvAllowlist: []string{"PATH"},
		ExtraEnv:     []string{"CUSTOM=ok123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(res.Stdout)) != "ok123" {
		t.Fatalf("got %q, want ok123", res.Stdout)
	}
}
