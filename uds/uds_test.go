//go:build unix

package uds_test

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/kit/uds"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ku-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestListenPeerCredServerAndFrameIO(t *testing.T) {
	t.Parallel()

	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "sub", "daemon.sock")

	ln, err := uds.Listen(t.Context(), sockPath)
	if err != nil {
		t.Fatalf("uds.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	// Verify parent dir is 0700 and socket is 0600.
	dirStat, err := os.Lstat(filepath.Dir(sockPath))
	if err != nil || dirStat.Mode().Perm() != 0o700 {
		t.Fatalf("parent dir perm = %04o (err=%v), want 0700", dirStat.Mode().Perm(), err)
	}
	sockStat, err := os.Lstat(sockPath)
	if err != nil || sockStat.Mode().Perm() != 0o600 {
		t.Fatalf("socket perm = %04o (err=%v), want 0600", sockStat.Mode().Perm(), err)
	}

	srv, err := uds.NewServer(uds.ServerConfig{
		MaxConns:     4,
		FrameTimeout: 2 * time.Second,
		Handler: func(_ context.Context, conn net.Conn, cred *uds.PeerCred) {
			if cred == nil || cred.PID != os.Getpid() {
				return
			}
			br := bufio.NewReader(conn)
			line, rErr := uds.ReadFrameLine(conn, br, time.Second, 1024)
			if rErr != nil {
				return
			}
			_ = uds.WriteFrameLine(conn, time.Second, []byte("echo:"+strings.TrimSpace(string(line))))
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx, ln)
	}()

	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "unix", sockPath)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	if wErr := uds.WriteFrameLine(conn, time.Second, []byte("hello")); wErr != nil {
		t.Fatalf("WriteFrameLine: %v", wErr)
	}
	reply, err := uds.ReadFrameLine(conn, nil, time.Second, 1024)
	_ = conn.Close()
	if err != nil || strings.TrimSpace(string(reply)) != "echo:hello" {
		t.Fatalf("reply = (%q, %v), want echo:hello", reply, err)
	}

	cancel()
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve exit err: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("Listener.Close: %v", err)
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket unlinked on Close, stat err=%v", err)
	}
}

func TestFlockExclusiveAndNonBlocking(t *testing.T) {
	t.Parallel()

	lockPath := filepath.Join(shortTempDir(t), "state.lock")
	l1, err := uds.LockFile(t.Context(), lockPath, uds.LockOptions{})
	if err != nil {
		t.Fatalf("LockFile 1: %v", err)
	}

	// Second non-blocking exclusive lock MUST fail with ErrLockBusy.
	if _, nbErr := uds.LockFile(t.Context(), lockPath, uds.LockOptions{NonBlocking: true}); nbErr == nil {
		t.Fatal("expected ErrLockBusy on contended flock")
	}

	// Context timeout while waiting MUST respect ctx cancellation.
	waitCtx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, waitErr := uds.LockFile(waitCtx, lockPath, uds.LockOptions{PollInterval: 5 * time.Millisecond}); waitErr == nil {
		t.Fatal("expected context deadline exceeded while lock held")
	}

	if uErr := l1.Unlock(); uErr != nil {
		t.Fatalf("Unlock 1: %v", uErr)
	}

	// Re-acquire after unlock succeeds.
	l2, err := uds.LockFile(t.Context(), lockPath, uds.LockOptions{NonBlocking: true})
	if err != nil {
		t.Fatalf("LockFile 2 after unlock: %v", err)
	}
	if err := l2.Unlock(); err != nil {
		t.Fatalf("Unlock 2: %v", err)
	}
}
