package uds

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const defaultFlockPollInterval = 10 * time.Millisecond

// ErrLockBusy is returned when NonBlocking is true and the flock is already held.
var ErrLockBusy = errors.New("uds: advisory file lock is currently held")

// LockOptions configures LockFile behavior.
type LockOptions struct {
	// Shared acquires a shared (LOCK_SH) lock instead of exclusive (LOCK_EX).
	Shared bool
	// NonBlocking fails immediately with ErrLockBusy if the lock cannot be acquired.
	NonBlocking bool
	// PollInterval controls retry cadence when waiting for a contended lock with ctx (default 10ms).
	PollInterval time.Duration
}

// FileLock holds an os.OpenRoot-confined advisory flock on a regular 0600 lock file.
type FileLock struct {
	mu       sync.Mutex
	root     *os.Root
	file     *os.File
	unlocked bool
}

// LockFile opens or creates a regular 0600 lock file inside an os.OpenRoot-confined
// 0700 parent directory and acquires an advisory flock respecting ctx cancellation.
func LockFile(ctx context.Context, path string, opts LockOptions) (*FileLock, error) {
	if ctx == nil {
		return nil, errors.New("uds: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return nil, errors.New("uds: invalid lock file path")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("uds: resolve lock path: %w", err)
	}
	clean := filepath.Clean(abs)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("uds: invalid lock filename %q", path)
	}

	root, err := openConfinedDir0700(dir, true)
	if err != nil {
		return nil, err
	}

	var preStat os.FileInfo
	if fi, lErr := root.Lstat(base); lErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			_ = root.Close()
			return nil, fmt.Errorf("%w: %s", ErrSymlink, clean)
		}
		if !fi.Mode().IsRegular() {
			_ = root.Close()
			return nil, fmt.Errorf("uds: lock path %s is not a regular file", clean)
		}
		preStat = fi
	} else if !errors.Is(lErr, os.ErrNotExist) {
		_ = root.Close()
		return nil, fmt.Errorf("uds: lstat lock file %s: %w", clean, lErr)
	}

	f, err := root.OpenFile(base, os.O_CREATE|os.O_RDWR|nonBlockOpenFlag|noFollowOpenFlag, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("uds: open lock file %s: %w", clean, err)
	}

	ffi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("uds: fstat lock file %s: %w", clean, err)
	}
	if !ffi.Mode().IsRegular() {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("uds: lock path %s is not a regular file", clean)
	}
	if preStat != nil && !os.SameFile(preStat, ffi) {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("%w: lock file identity changed during open", ErrSymlink)
	}
	if ffi.Mode().Perm()&^0o600 != 0 {
		_ = f.Close()
		_ = root.Close()
		return nil, fmt.Errorf("%w: lock file %s has mode %04o", ErrPermTooOpen, clean, ffi.Mode().Perm())
	}

	if err := acquireFlock(ctx, f, opts); err != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, err
	}

	return &FileLock{
		root: root,
		file: f,
	}, nil
}

// Unlock releases the advisory lock and closes the underlying file and os.Root handle.
func (l *FileLock) Unlock() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.unlocked {
		return nil
	}
	l.unlocked = true

	var firstErr error
	if l.file != nil {
		if err := releaseFlock(l.file); err != nil {
			firstErr = err
		}
		if err := l.file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		l.file = nil
	}
	if l.root != nil {
		if err := l.root.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		l.root = nil
	}
	return firstErr
}
