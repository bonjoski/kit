package testkit

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestAssertSymlinkEscapeBlocked(t *testing.T) {
	t.Parallel()
	AssertSymlinkEscapeBlocked(t, func(path string) error {
		return errors.New("blocked: " + path)
	})
}

func TestAssertOversizedBodyRejected(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 16)
		if _, err := io.ReadAll(r.Body); err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	AssertOversizedBodyRejected(t, h, http.MethodPost, "/upload", 16)
}

func TestAssertSlowlorisTimedOut(t *testing.T) {
	t.Parallel()
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		ReadHeaderTimeout: 150 * time.Millisecond,
		ReadTimeout:       300 * time.Millisecond,
		WriteTimeout:      300 * time.Millisecond,
		IdleTimeout:       time.Second,
		MaxHeaderBytes:    4096,
	}
	AssertSlowlorisTimedOut(t, srv, 2*time.Second)

	// Confirm draining checks for actual close rather than passing on a single byte.
	lc := net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "X")
		time.Sleep(50 * time.Millisecond)
	}()
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	var buf [16]byte
	if _, err := io.ReadFull(c, buf[:]); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected server close after 1 byte, got %v", err)
	}
}

func TestAssertStdoutPure(t *testing.T) {
	t.Parallel()
	AssertStdoutPure(t, func(stdout, stderr io.Writer) error {
		_, _ = io.WriteString(stderr, "debug log line\n")
		_, err := io.WriteString(stdout, `{"jsonrpc":"2.0","result":"ok"}`)
		return err
	}, func(stdout []byte) error {
		var obj map[string]any
		return json.Unmarshal(stdout, &obj)
	})
}

func TestRunConcurrentAndSynctest(t *testing.T) {
	t.Parallel()
	var count atomic.Int64
	RunConcurrent(t, 8, func(_ int) error {
		count.Add(1)
		return nil
	})
	if count.Load() != 8 {
		t.Fatalf("got %d, want 8", count.Load())
	}

	synctest.Test(t, func(t *testing.T) {
		done := make(chan struct{})
		go func() {
			time.Sleep(5 * time.Second)
			close(done)
		}()
		synctest.Wait()
		<-done
	})
}
