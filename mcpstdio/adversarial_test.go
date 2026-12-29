package mcpstdio_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/kit/mcpstdio"
	"github.com/bonjoski/kit/testkit"
)

func TestAdversarialOversizedLineAndInvalidFrames(t *testing.T) {
	t.Parallel()

	// Oversized line MUST emit CodeMessageTooLarge and fail closed with ErrLineTooLong.
	huge := `{"jsonrpc":"2.0","id":1,"method":"echo","params":"` + strings.Repeat("A", 512) + "\"}\n"
	var stdout bytes.Buffer
	tr, err := mcpstdio.NewTransport(mcpstdio.Config{
		Stdin:        strings.NewReader(huge),
		Stdout:       &stdout,
		MaxLineBytes: 128,
	})
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	if err := tr.Serve(t.Context(), func(context.Context, *mcpstdio.Request) (any, error) {
		t.Error("handler must not be called on oversized frame")
		return nil, nil
	}); !errors.Is(err, mcpstdio.ErrLineTooLong) {
		t.Fatalf("expected ErrLineTooLong, got %v", err)
	}
	var resp mcpstdio.Response
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &resp); err != nil || resp.Error == nil || resp.Error.Code != mcpstdio.CodeMessageTooLarge {
		t.Fatalf("expected CodeMessageTooLarge envelope, got %q (err=%v)", stdout.String(), err)
	}

	// Malformed JSON, wrong jsonrpc version, unknown field, invalid id type -> pure JSON-RPC error envelopes on stdout.
	badInputs := strings.Join([]string{
		`{not-json}`,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":{"bad":true},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping","extra":"nope"}`,
	}, "\n") + "\n"

	testkit.AssertStdoutPure(t, func(out, errOut io.Writer) error {
		logger := slog.New(slog.NewJSONHandler(errOut, nil))
		tr2, err := mcpstdio.NewTransport(mcpstdio.Config{
			Stdin:  strings.NewReader(badInputs),
			Stdout: out,
			Logger: logger,
		})
		if err != nil {
			return err
		}
		return tr2.Serve(t.Context(), func(context.Context, *mcpstdio.Request) (any, error) {
			return nil, errors.New("should not invoke handler for invalid requests")
		})
	}, func(rawOut []byte) error {
		lines := strings.Split(strings.TrimSpace(string(rawOut)), "\n")
		if len(lines) != 4 {
			return errors.New("expected 4 JSON-RPC error lines")
		}
		for _, ln := range lines {
			var r mcpstdio.Response
			if err := json.Unmarshal([]byte(ln), &r); err != nil || r.Error == nil {
				return errors.New("stdout contained non-JSON-RPC line")
			}
		}
		return nil
	})
}

func TestAdversarialInterruptibleStdinShutdown(t *testing.T) {
	t.Parallel()

	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()

	var stdout bytes.Buffer
	tr, err := mcpstdio.NewTransport(mcpstdio.Config{
		Stdin:              pr,
		Stdout:             &stdout,
		CloseStdinOnCancel: true,
	})
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- tr.Serve(ctx, func(context.Context, *mcpstdio.Request) (any, error) {
			return "ok", nil
		})
	}()

	// Cancel while stdin blocks waiting for bytes.
	cancel()
	select {
	case serveErr := <-done:
		if !errors.Is(serveErr, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", serveErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mcpstdio Serve hung on blocking stdin after context cancel")
	}
}

func TestAdversarialConcurrentWritesNoInterleaving(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	tr, err := mcpstdio.NewTransport(mcpstdio.Config{
		Stdin:  strings.NewReader(""),
		Stdout: &stdout,
	})
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}

	testkit.RunConcurrent(t, 8, func(id int) error {
		return tr.WriteNotification("progress", map[string]int{"worker": id})
	})

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 8 {
		t.Fatalf("expected 8 cleanly separated JSON lines, got %d", len(lines))
	}
	for _, ln := range lines {
		if !json.Valid([]byte(ln)) {
			t.Fatalf("corrupted/interleaved JSON line: %q", ln)
		}
	}
}

type nonPollableBlockingReader struct {
	unblock chan struct{}
}

func (r *nonPollableBlockingReader) Read([]byte) (int, error) {
	<-r.unblock
	return 0, io.EOF
}

func (r *nonPollableBlockingReader) SetReadDeadline(time.Time) error {
	return os.ErrNoDeadline
}

func TestRegressionNonPollableDeadlineNoHangAndDuplicateKeys(t *testing.T) {
	t.Parallel()

	// 1. Reader whose SetReadDeadline returns os.ErrNoDeadline MUST NOT deadlock Serve on cancel.
	reader := &nonPollableBlockingReader{unblock: make(chan struct{})}
	defer close(reader.unblock)

	var stdout bytes.Buffer
	tr, err := mcpstdio.NewTransport(mcpstdio.Config{
		Stdin:  reader,
		Stdout: &stdout,
	})
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- tr.Serve(ctx, func(context.Context, *mcpstdio.Request) (any, error) { return nil, nil })
	}()
	cancel()
	select {
	case sErr := <-done:
		if !errors.Is(sErr, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", sErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve deadlocked waiting on non-pollable stdin after SetReadDeadline failed")
	}

	// 2. Duplicate JSON keys in JSON-RPC request MUST be rejected with CodeParseError.
	var dupOut bytes.Buffer
	dupTr, err := mcpstdio.NewTransport(mcpstdio.Config{
		Stdin:  strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"a","method":"b"}` + "\n"),
		Stdout: &dupOut,
	})
	if err != nil {
		t.Fatalf("NewTransport dup: %v", err)
	}
	if sErr := dupTr.Serve(t.Context(), func(context.Context, *mcpstdio.Request) (any, error) {
		t.Error("handler must not execute for duplicate-key JSON-RPC message")
		return nil, nil
	}); sErr != nil {
		t.Fatalf("Serve dup: %v", sErr)
	}
	var resp mcpstdio.Response
	if uErr := json.Unmarshal(bytes.TrimSpace(dupOut.Bytes()), &resp); uErr != nil || resp.Error == nil || resp.Error.Code != mcpstdio.CodeParseError {
		t.Fatalf("expected CodeParseError for duplicate keys, got %q (err=%v)", dupOut.String(), uErr)
	}

	// 3. Case-folded duplicate keys ("method" + "Method") MUST also be rejected with CodeParseError.
	var foldOut bytes.Buffer
	foldTr, err := mcpstdio.NewTransport(mcpstdio.Config{
		Stdin:  strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping","Method":"evil"}` + "\n"),
		Stdout: &foldOut,
	})
	if err != nil {
		t.Fatalf("NewTransport fold: %v", err)
	}
	if sErr := foldTr.Serve(t.Context(), func(context.Context, *mcpstdio.Request) (any, error) {
		t.Error("handler must not execute for case-folded duplicate keys")
		return nil, nil
	}); sErr != nil {
		t.Fatalf("Serve fold: %v", sErr)
	}
	var foldResp mcpstdio.Response
	if uErr := json.Unmarshal(bytes.TrimSpace(foldOut.Bytes()), &foldResp); uErr != nil || foldResp.Error == nil || foldResp.Error.Code != mcpstdio.CodeParseError {
		t.Fatalf("expected CodeParseError for case-folded duplicate keys, got %q (err=%v)", foldOut.String(), uErr)
	}
}
