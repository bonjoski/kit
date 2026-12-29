package ux

import (
	"errors"
	"io"
)

// IOStreams holds standard streams injected into a testable runCLI function.
type IOStreams struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// ExitCodeFromError maps err to a process exit code: 0 for nil, FixForwardError.ExitCode
// when non-zero (via errors.As), or 1 otherwise.
func ExitCodeFromError(err error) int {
	if err == nil {
		return 0
	}
	var ferr *FixForwardError
	if errors.As(err, &ferr) && ferr != nil && ferr.ExitCode > 0 {
		return ferr.ExitCode
	}
	return 1
}
