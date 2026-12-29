//go:build unix

package uds

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func acquireFlock(ctx context.Context, f *os.File, opts LockOptions) error {
	fd, err := safeFD(f)
	if err != nil {
		return err
	}
	mode := unix.LOCK_EX
	if opts.Shared {
		mode = unix.LOCK_SH
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = defaultFlockPollInterval
	}

	for {
		err := unix.Flock(fd, mode|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			if opts.NonBlocking {
				return ErrLockBusy
			}
			timer := time.NewTimer(poll)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
				continue
			}
		}
		return fmt.Errorf("uds: flock: %w", err)
	}
}

func releaseFlock(f *os.File) error {
	fd, err := safeFD(f)
	if err != nil {
		return err
	}
	if err := unix.Flock(fd, unix.LOCK_UN); err != nil {
		return fmt.Errorf("uds: funlock: %w", err)
	}
	return nil
}

func safeFD(f *os.File) (int, error) {
	if f == nil {
		return -1, errors.New("uds: nil file")
	}
	raw := f.Fd()
	if raw > math.MaxInt {
		return -1, errors.New("uds: file descriptor out of range")
	}
	return int(raw), nil
}
