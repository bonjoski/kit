//go:build unix

package uds_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bonjoski/kit/uds"
)

func TestAdversarialSocketPathLenSymlinkRegularAndActiveGuard(t *testing.T) {
	t.Parallel()

	// 1. >= 104 byte socket path MUST fail closed with ErrPathTooLong.
	longPath := "/tmp/" + strings.Repeat("a", 100) + ".sock"
	if _, err := uds.Listen(t.Context(), longPath); !errors.Is(err, uds.ErrPathTooLong) {
		t.Fatalf("expected ErrPathTooLong, got %v", err)
	}

	// 2. Pre-planted symlink at socket path MUST fail closed.
	dir := shortTempDir(t)
	outside := filepath.Join(shortTempDir(t), "target")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	symSock := filepath.Join(dir, "sym.sock")
	if err := os.Symlink(outside, symSock); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := uds.Listen(t.Context(), symSock); !errors.Is(err, uds.ErrSymlink) {
		t.Fatalf("expected ErrSymlink for symlink socket, got %v", err)
	}

	// 3. Pre-existing regular file at socket path MUST NOT be unlinked.
	regFile := filepath.Join(dir, "reg.sock")
	if err := os.WriteFile(regFile, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := uds.Listen(t.Context(), regFile); !errors.Is(err, uds.ErrNotSocket) {
		t.Fatalf("expected ErrNotSocket for regular file, got %v", err)
	}
	if data, err := os.ReadFile(regFile); err != nil || string(data) != "keep-me" {
		t.Fatalf("regular file was modified or deleted: %q err=%v", data, err)
	}

	// 4. Active live socket MUST fail with ErrSocketInUse (must not clobber live daemon).
	livePath := filepath.Join(dir, "live.sock")
	ln1, err := uds.Listen(t.Context(), livePath)
	if err != nil {
		t.Fatalf("Listen live: %v", err)
	}
	defer func() { _ = ln1.Close() }()
	if _, liveErr := uds.Listen(t.Context(), livePath); !errors.Is(liveErr, uds.ErrSocketInUse) {
		t.Fatalf("expected ErrSocketInUse for active socket, got %v", liveErr)
	}

	// 5. Stale socket (left behind without listener) MUST be safely unlinked and re-bound.
	stalePath := filepath.Join(dir, "stale.sock")
	rawLn, err := net.Listen("unix", stalePath)
	if err != nil {
		t.Fatalf("raw listen: %v", err)
	}
	if ul, ok := rawLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = rawLn.Close()
	ln2, err := uds.Listen(t.Context(), stalePath)
	if err != nil {
		t.Fatalf("Listen over stale socket failed: %v", err)
	}
	_ = ln2.Close()

	// 6. os.SameFile Close guard: if socket was replaced by a different file, Close MUST NOT unlink replacement!
	swapPath := filepath.Join(dir, "swap.sock")
	ln3, err := uds.Listen(t.Context(), swapPath)
	if err != nil {
		t.Fatalf("Listen swap: %v", err)
	}
	_ = os.Remove(swapPath)
	if err := os.WriteFile(swapPath, []byte("new-owner"), 0o600); err != nil {
		t.Fatalf("write replacement: %v", err)
	}
	_ = ln3.Close()
	if data, err := os.ReadFile(swapPath); err != nil || string(data) != "new-owner" {
		t.Fatalf("Close unlinked replaced file despite os.SameFile guard! data=%q err=%v", data, err)
	}

	// 7. Symlink lock file MUST fail closed.
	symLock := filepath.Join(dir, "sym.lock")
	_ = os.Symlink(outside, symLock)
	if _, err := uds.LockFile(t.Context(), symLock, uds.LockOptions{NonBlocking: true}); !errors.Is(err, uds.ErrSymlink) {
		t.Fatalf("expected ErrSymlink for symlink lock file, got %v", err)
	}
}

func TestAdversarialConnSemaphoreAndOversizedFrameAndWrongUID(t *testing.T) {
	t.Parallel()

	// Wrong UID rejected by RequireSameUID.
	if err := uds.RequireSameUID(&uds.PeerCred{PID: os.Getpid(), UID: ^uint32(0)}); !errors.Is(err, uds.ErrUnauthorizedPeer) {
		t.Fatalf("expected ErrUnauthorizedPeer for foreign UID, got %v", err)
	}

	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "cap.sock")
	ln, err := uds.Listen(t.Context(), sockPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var active atomic.Int32
	var maxSeen atomic.Int32
	release := make(chan struct{})

	srv, err := uds.NewServer(uds.ServerConfig{
		MaxConns:     2,
		FrameTimeout: time.Second,
		Handler: func(_ context.Context, conn net.Conn, _ *uds.PeerCred) {
			cur := active.Add(1)
			for {
				prev := maxSeen.Load()
				if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer active.Add(-1)
			// Verify oversized frame rejection on first conn.
			_, _ = uds.ReadFrameLine(conn, nil, 200*time.Millisecond, 16)
			<-release
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var d net.Dialer
			c, dErr := d.DialContext(t.Context(), "unix", sockPath)
			if dErr != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = c.Write([]byte(strings.Repeat("X", 64) + "\n"))
			time.Sleep(50 * time.Millisecond)
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	cancel()
	if serveErr := <-done; serveErr != nil {
		t.Fatalf("Serve error: %v", serveErr)
	}

	if maxSeen.Load() > 2 {
		t.Fatalf("connection semaphore breached: maxSeen=%d > 2", maxSeen.Load())
	}
}

func TestRegressionRefuseSharedSystemDir(t *testing.T) {
	t.Parallel()

	// Directly creating sockets or locks inside world-writable /tmp (with no 0700 subdir)
	// MUST fail closed on both macOS and Linux.
	if _, err := uds.Listen(t.Context(), "/tmp/kit-shared-dir-reject.sock"); !errors.Is(err, uds.ErrPermTooOpen) {
		t.Fatalf("expected ErrPermTooOpen for direct /tmp socket, got %v", err)
	}
	if _, err := uds.LockFile(t.Context(), "/tmp/kit-shared-dir-reject.lock", uds.LockOptions{NonBlocking: true}); !errors.Is(err, uds.ErrPermTooOpen) {
		t.Fatalf("expected ErrPermTooOpen for direct /tmp lock file, got %v", err)
	}
}

func TestRegressionNonRefusedDialPreservesSocket(t *testing.T) {
	t.Parallel()

	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "preserve.sock")
	rawLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("raw listen: %v", err)
	}
	if ul, ok := rawLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = rawLn.Close()

	// Pre-canceled context causes dial probe to fail with context.Canceled (NOT ECONNREFUSED);
	// removeStaleSocket MUST fail closed with ErrSocketInUse and preserve the existing socket.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, lErr := uds.Listen(canceledCtx, sockPath); !errors.Is(lErr, uds.ErrSocketInUse) {
		t.Fatalf("expected ErrSocketInUse on non-ECONNREFUSED probe error, got %v", lErr)
	}
	if _, statErr := os.Lstat(sockPath); statErr != nil {
		t.Fatalf("socket file was erroneously unlinked on non-ECONNREFUSED dial error: %v", statErr)
	}
}

func TestRegressionConfinedSocketChmod0600AndPeerCred(t *testing.T) {
	t.Parallel()

	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "confined.sock")
	ln, err := uds.Listen(t.Context(), sockPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	st, err := os.Lstat(sockPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected strict 0600 socket via root.Chmod, got %04o (err=%v)", st.Mode().Perm(), err)
	}

	accepted := make(chan *uds.PeerCred, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			accepted <- nil
			return
		}
		defer func() { _ = c.Close() }()
		cred, pErr := uds.GetPeerCred(c)
		if pErr != nil {
			accepted <- nil
			return
		}
		accepted <- cred
	}()

	var d net.Dialer
	cli, err := d.DialContext(t.Context(), "unix", sockPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = cli.Close() }()

	cred := <-accepted
	if cred == nil || cred.PID != os.Getpid() || uds.RequireSameUID(cred) != nil {
		t.Fatalf("unexpected peer cred: %+v", cred)
	}
}

func TestRegRefuseStickyAndVarTmpDirs(t *testing.T) {
	t.Parallel()

	// Shared /var/tmp and /private/tmp MUST fail closed across Unix OSes.
	for _, p := range []string{"/var/tmp/kit-reject.sock", "/private/tmp/kit-reject.sock"} {
		if _, err := uds.Listen(t.Context(), p); !errors.Is(err, uds.ErrPermTooOpen) {
			t.Errorf("expected ErrPermTooOpen for %s, got %v", p, err)
		}
	}

	// Sticky-bit directory owned by current user MUST also fail closed.
	stickyDir := filepath.Join(shortTempDir(t), "sticky")
	if err := os.Mkdir(stickyDir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := os.Chmod(stickyDir, os.ModeSticky|0o700); err != nil {
		t.Fatalf("Chmod sticky: %v", err)
	}
	if _, err := uds.Listen(t.Context(), filepath.Join(stickyDir, "s.sock")); !errors.Is(err, uds.ErrPermTooOpen) {
		t.Fatalf("expected ErrPermTooOpen for sticky-bit dir, got %v", err)
	}
}
