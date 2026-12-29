//go:build !unix

package uds

import (
	"context"
	"os"
)

func acquireFlock(_ context.Context, _ *os.File, _ LockOptions) error {
	return ErrUnsupportedPlatform
}

func releaseFlock(_ *os.File) error {
	return nil
}
