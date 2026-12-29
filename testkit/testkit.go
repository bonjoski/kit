// Package testkit provides reusable adversarial test assertions for symlinks,
// oversized HTTP bodies, Slowloris timeouts, stdout purity, and concurrent race stress.
package testkit

import (
	"bytes"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// AssertSymlinkEscapeBlocked creates a symlink pointing to an external secret file
// and asserts that fn returns a non-nil error when invoked on the symlink path.
func AssertSymlinkEscapeBlocked(t *testing.T, fn func(path string) error) {
	t.Helper()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("sentinel"), 0o600); err != nil {
		t.Fatalf("testkit: write outside file: %v", err)
	}
	link := filepath.Join(t.TempDir(), "escape.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("testkit: create symlink: %v", err)
	}
	if err := fn(link); err == nil {
		t.Fatalf("testkit: expected symlink escape %s to be blocked, got nil error", link)
	}
}

// AssertOversizedBodyRejected sends an HTTP request with body size limit+1 bytes
// and verifies handler responds with a 4xx status (400 or 413 preferred).
func AssertOversizedBodyRejected(t *testing.T, handler http.Handler, method, target string, limit int64) {
	t.Helper()
	if limit < 0 || limit >= math.MaxInt {
		t.Fatalf("testkit: limit out of range: %d", limit)
	}
	payload := bytes.Repeat([]byte("A"), int(limit+1))
	req := httptest.NewRequestWithContext(t.Context(), method, target, bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code < 400 || rec.Code >= 500 {
		t.Fatalf("testkit: expected 4xx rejection for %d-byte body (limit %d), got HTTP %d", len(payload), limit, rec.Code)
	}
}

// AssertSlowlorisTimedOut starts srv on an ephemeral loopback listener, sends an
// incomplete HTTP request header, and asserts the server closes the connection
// within maxWait.
func AssertSlowlorisTimedOut(t *testing.T, srv *http.Server, maxWait time.Duration) {
	t.Helper()
	lc := net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("testkit: listen: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
		if serveErr := <-errCh; serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			t.Errorf("testkit: server exited unexpectedly: %v", serveErr)
		}
	})

	dialer := net.Dialer{Timeout: time.Second}
	conn, err := dialer.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("testkit: dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n"); err != nil {
		t.Fatalf("testkit: write partial headers: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(maxWait)); err != nil {
		t.Fatalf("testkit: set read deadline: %v", err)
	}
	var buf [256]byte
	for {
		n, readErr := conn.Read(buf[:])
		if readErr != nil {
			var netErr net.Error
			if errors.As(readErr, &netErr) && netErr.Timeout() {
				t.Fatalf("testkit: Slowloris connection stayed open past %v", maxWait)
			}
			// Connection closed by server (EOF/reset) within maxWait.
			return
		}
		if n == 0 {
			continue
		}
	}
}

// AssertStdoutPure executes fn with buffered stdout/stderr and validates stdout
// using validate. Fails if fn returns an error or validate rejects stdout.
func AssertStdoutPure(t *testing.T, fn func(stdout, stderr io.Writer) error, validate func(stdout []byte) error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if err := fn(&stdout, &stderr); err != nil {
		t.Fatalf("testkit: fn returned error: %v (stderr=%q)", err, stderr.String())
	}
	if validate != nil {
		if err := validate(stdout.Bytes()); err != nil {
			t.Fatalf("testkit: stdout validation failed: %v (stdout=%q, stderr=%q)", err, stdout.String(), stderr.String())
		}
	}
}

// RunConcurrent runs fn across workers goroutines concurrently and fails the test
// on any returned error. Intended to be executed under go test -race.
func RunConcurrent(t *testing.T, workers int, fn func(workerID int) error) {
	t.Helper()
	if workers <= 0 {
		t.Fatalf("testkit: workers must be positive, got %d", workers)
	}
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for id := range workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			if err := fn(w); err != nil {
				errCh <- err
			}
		}(id)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("testkit: concurrent worker error: %v", err)
	}
}
