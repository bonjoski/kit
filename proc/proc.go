// Package proc provides hardened exec.CommandContext builders and runners with
// graceful SIGTERM/WaitDelay cancellation, optional process-group teardown,
// allowlisted environments, NUL-byte validation, and bounded stdout/stderr capture.
package proc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	// DefaultWaitDelay is the grace period between Cancel (SIGTERM) and SIGKILL.
	DefaultWaitDelay = 5 * time.Second
	// DefaultMaxOutputBytes caps captured stdout or stderr at 10 MiB.
	DefaultMaxOutputBytes int64 = 10 << 20
)

var (
	// ErrOutputTooLarge is returned when stdout or stderr exceeds the configured byte limit.
	ErrOutputTooLarge = errors.New("proc: output exceeds byte limit")
	// ErrInvalidArg is returned when command name, args, or ExtraEnv contain invalid values.
	ErrInvalidArg = errors.New("proc: invalid argument")
)

var defaultEnvAllowlist = []string{"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ"}

// DefaultEnvAllowlist returns a defensive copy of the minimal safe environment
// variables forwarded when Options.EnvAllowlist is nil.
func DefaultEnvAllowlist() []string {
	out := make([]string, len(defaultEnvAllowlist))
	copy(out, defaultEnvAllowlist)
	return out
}

// Options configures a hardened subprocess invocation.
type Options struct {
	Dir            string
	EnvAllowlist   []string // nil uses DefaultEnvAllowlist; empty non-nil slice forwards none
	ExtraEnv       []string // explicit KEY=VALUE entries appended after allowlist
	Timeout        time.Duration
	WaitDelay      time.Duration // defaults to DefaultWaitDelay
	Setpgid        bool
	MaxStdoutBytes int64 // defaults to DefaultMaxOutputBytes
	MaxStderrBytes int64 // defaults to DefaultMaxOutputBytes
	Stdin          io.Reader
}

// Result captures bounded output and exit status from Run.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Command builds a hardened *exec.Cmd bound to ctx without starting it.
func Command(ctx context.Context, name string, args []string, opts Options) (*exec.Cmd, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrInvalidArg)
	}
	if opts.Timeout > 0 {
		return nil, fmt.Errorf("%w: Timeout is only supported by Run; wrap ctx with context.WithTimeout for Command", ErrInvalidArg)
	}
	if name == "" || strings.ContainsRune(name, '\x00') {
		return nil, fmt.Errorf("%w: empty or NUL command name", ErrInvalidArg)
	}
	for i, a := range args {
		if strings.ContainsRune(a, '\x00') {
			return nil, fmt.Errorf("%w: arg[%d] contains NUL byte", ErrInvalidArg, i)
		}
	}
	for i, kv := range opts.ExtraEnv {
		if strings.ContainsRune(kv, '\x00') || !strings.Contains(kv, "=") {
			return nil, fmt.Errorf("%w: ExtraEnv[%d] must be KEY=VALUE without NUL", ErrInvalidArg, i)
		}
	}

	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- caller specifies executable; args/env validated above
	cmd.Dir = opts.Dir
	cmd.Stdin = opts.Stdin
	cmd.Env = buildEnv(opts.EnvAllowlist, opts.ExtraEnv)

	waitDelay := opts.WaitDelay
	if waitDelay <= 0 {
		waitDelay = DefaultWaitDelay
	}
	cmd.WaitDelay = waitDelay
	configurePlatformCancel(cmd, opts.Setpgid)
	return cmd, nil
}

// Run executes name with args under ctx and captures bounded stdout and stderr.
func Run(ctx context.Context, name string, args []string, opts Options) (Result, error) {
	runCtx := ctx
	var cancel context.CancelFunc
	if opts.Timeout > 0 {
		if ctx == nil {
			return Result{}, fmt.Errorf("%w: nil context", ErrInvalidArg)
		}
		runCtx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}

	cmdOpts := opts
	cmdOpts.Timeout = 0
	cmd, err := Command(runCtx, name, args, cmdOpts)
	if err != nil {
		return Result{}, err
	}

	maxOut := opts.MaxStdoutBytes
	if maxOut <= 0 {
		maxOut = DefaultMaxOutputBytes
	}
	maxErr := opts.MaxStderrBytes
	if maxErr <= 0 {
		maxErr = DefaultMaxOutputBytes
	}

	stdout := &boundedBuffer{max: maxOut}
	stderr := &boundedBuffer{max: maxErr}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	runErr := cmd.Run()
	res := Result{
		Stdout:   stdout.buf.Bytes(),
		Stderr:   stderr.buf.Bytes(),
		ExitCode: cmd.ProcessState.ExitCode(),
	}
	if stdout.overflow || stderr.overflow {
		return res, ErrOutputTooLarge
	}
	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return res, fmt.Errorf("proc: %s timed out: %w", name, context.DeadlineExceeded)
		}
		if errors.Is(runCtx.Err(), context.Canceled) {
			return res, fmt.Errorf("proc: %s canceled: %w", name, context.Canceled)
		}
		return res, runErr
	}
	return res, nil
}

func buildEnv(allowlist, extra []string) []string {
	if allowlist == nil {
		allowlist = defaultEnvAllowlist
	}
	allowed := make(map[string]struct{}, len(allowlist))
	for _, k := range allowlist {
		allowed[k] = struct{}{}
	}
	env := make([]string, 0, len(allowlist)+len(extra))
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, keep := allowed[k]; keep {
			env = append(env, kv)
		}
	}
	env = append(env, extra...)
	return env
}

type boundedBuffer struct {
	buf      bytes.Buffer
	max      int64
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	remaining := b.max - int64(b.buf.Len())
	if remaining <= 0 {
		b.overflow = true
		return 0, ErrOutputTooLarge
	}
	if int64(len(p)) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.overflow = true
		return int(remaining), ErrOutputTooLarge
	}
	return b.buf.Write(p)
}
