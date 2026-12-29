//go:build !windows

package fsconfine

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestAdversarialFIFORejectedWithoutBlocking(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadRegularBounded(dir, "pipe", 64)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("expected ErrNotRegular for FIFO, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ReadRegularBounded blocked on FIFO")
	}
}
