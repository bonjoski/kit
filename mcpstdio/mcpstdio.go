// Package mcpstdio provides line-capped JSON-RPC 2.0 stdio framing,
// interruptible stdin shutdown, and structured error envelopes for MCP servers.
package mcpstdio

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// JSONRPCVersion is the required JSON-RPC protocol version.
	JSONRPCVersion = "2.0"

	// DefaultMaxLineBytes caps incoming JSON-RPC frames at 1 MiB.
	DefaultMaxLineBytes = 1 << 20
	// HardMaxLineBytes caps configurable MaxLineBytes at 16 MiB.
	HardMaxLineBytes = 16 << 20

	// Standard JSON-RPC 2.0 error codes.
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	// Server-defined JSON-RPC error codes.
	CodeMessageTooLarge = -32001
	CodeRateLimited     = -32002
)

var (
	// ErrLineTooLong is returned when a stdin frame exceeds MaxLineBytes.
	ErrLineTooLong = errors.New("mcpstdio: incoming frame exceeds maximum line size")
	// ErrInvalidFrame is returned when an outbound frame cannot be serialized safely as single-line JSON.
	ErrInvalidFrame = errors.New("mcpstdio: invalid single-line JSON frame")
)

// Request represents a JSON-RPC 2.0 request or notification message.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// IsNotification reports whether req omits the id field (per JSON-RPC 2.0,
// servers MUST NOT emit a response for notifications).
func (r *Request) IsNotification() bool {
	if r == nil {
		return true
	}
	return len(bytes.TrimSpace(r.ID)) == 0
}

// RPCError is a structured JSON-RPC 2.0 error object that also satisfies error.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// Error implements the error interface.
func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("jsonrpc error %d: %s", e.Code, e.Message)
}

// Response represents a JSON-RPC 2.0 response envelope.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// NewResultResponse builds a JSON-RPC 2.0 success response for id.
func NewResultResponse(id json.RawMessage, result any) Response {
	if len(bytes.TrimSpace(id)) == 0 {
		id = json.RawMessage("null")
	}
	return Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Result:  result,
	}
}

// NewErrorResponse builds a structured JSON-RPC 2.0 error envelope.
func NewErrorResponse(id json.RawMessage, code int, message string, data any) Response {
	if len(bytes.TrimSpace(id)) == 0 {
		id = json.RawMessage("null")
	}
	return Response{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: message,
			Data:    data,
		},
	}
}

// Handler processes a validated JSON-RPC 2.0 request. Returning an *RPCError maps
// directly to a structured JSON-RPC error envelope; any other error is sanitized as
// CodeInternalError so internal stack/secret details never leak to stdout.
type Handler func(ctx context.Context, req *Request) (any, error)

// Config configures a JSON-RPC 2.0 stdio Transport.
type Config struct {
	Stdin  io.Reader
	Stdout io.Writer
	// Logger optionally logs operational diagnostics (MUST be routed to stderr, never stdout).
	Logger *slog.Logger
	// MaxLineBytes bounds each incoming JSON-RPC line (default DefaultMaxLineBytes, max HardMaxLineBytes).
	MaxLineBytes int
	// CloseStdinOnCancel closes Stdin (if it implements io.Closer) when ctx cancels,
	// guaranteeing prompt reader goroutine exit on blocking pipes.
	CloseStdinOnCancel bool
}

// Transport implements bounded, concurrency-safe JSON-RPC 2.0 stdio framing
// with interruptible shutdown on context cancellation.
type Transport struct {
	stdin              io.Reader
	stdout             io.Writer
	logger             *slog.Logger
	maxLineBytes       int
	closeStdinOnCancel bool

	writeMu sync.Mutex
}

// NewTransport constructs a validated stdio JSON-RPC 2.0 Transport.
func NewTransport(cfg Config) (*Transport, error) {
	if cfg.Stdin == nil {
		return nil, errors.New("mcpstdio: stdin reader is required")
	}
	if cfg.Stdout == nil {
		return nil, errors.New("mcpstdio: stdout writer is required")
	}
	if cfg.MaxLineBytes < 0 {
		return nil, errors.New("mcpstdio: MaxLineBytes must be non-negative")
	}
	maxLine := cfg.MaxLineBytes
	if maxLine == 0 {
		maxLine = DefaultMaxLineBytes
	}
	if maxLine > HardMaxLineBytes {
		return nil, fmt.Errorf("mcpstdio: MaxLineBytes %d exceeds hard cap %d", maxLine, HardMaxLineBytes)
	}
	return &Transport{
		stdin:              cfg.Stdin,
		stdout:             cfg.Stdout,
		logger:             cfg.Logger,
		maxLineBytes:       maxLine,
		closeStdinOnCancel: cfg.CloseStdinOnCancel,
	}, nil
}

// WriteMessage serializes msg as compact single-line JSON terminated by '\n' and writes
// it atomically to stdout under writeMu.
func (t *Transport) WriteMessage(msg any) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("%w: marshal: %w", ErrInvalidFrame, err)
	}
	if bytes.ContainsAny(raw, "\r\n") {
		var compact bytes.Buffer
		if cErr := json.Compact(&compact, raw); cErr != nil {
			return fmt.Errorf("%w: compact: %w", ErrInvalidFrame, cErr)
		}
		raw = compact.Bytes()
		if bytes.ContainsAny(raw, "\r\n") {
			return fmt.Errorf("%w: embedded newline", ErrInvalidFrame)
		}
	}
	raw = append(raw, '\n')

	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_, err = t.stdout.Write(raw)
	return err
}

// WriteNotification emits a JSON-RPC 2.0 server notification on stdout.
func (t *Transport) WriteNotification(method string, params any) error {
	if strings.TrimSpace(method) == "" {
		return errors.New("mcpstdio: notification method is required")
	}
	msg := struct {
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{
		JSONRPC: JSONRPCVersion,
		Method:  method,
		Params:  params,
	}
	return t.WriteMessage(msg)
}

type readResult struct {
	line []byte
	err  error
}

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

// Serve reads bounded JSON-RPC 2.0 lines from stdin and dispatches them to handler
// until EOF, an oversized frame error (fail-closed), or ctx cancellation.
func (t *Transport) Serve(ctx context.Context, handler Handler) error {
	if ctx == nil {
		return errors.New("mcpstdio: nil context")
	}
	if handler == nil {
		return errors.New("mcpstdio: nil handler")
	}

	br := bufio.NewReaderSize(t.stdin, min(64<<10, t.maxLineBytes+1))
	resCh := make(chan readResult, 1)
	stopCh := make(chan struct{})
	var readerWG sync.WaitGroup

	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		defer close(resCh)
		for {
			line, err := readCappedLine(br, t.maxLineBytes)
			select {
			case resCh <- readResult{line: line, err: err}:
			case <-stopCh:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	interruptStdin := func() bool {
		interrupted := false
		if dl, ok := t.stdin.(readDeadliner); ok {
			if err := dl.SetReadDeadline(time.Now()); err == nil {
				interrupted = true
			}
		}
		if t.closeStdinOnCancel {
			if c, ok := t.stdin.(io.Closer); ok {
				if err := c.Close(); err == nil {
					interrupted = true
				}
			}
		}
		return interrupted
	}

	readerExited := false
	defer func() {
		close(stopCh)
		interrupted := interruptStdin()
		// Wait for reader only when stdin was successfully interrupted or already exited.
		if readerExited || interrupted {
			readerWG.Wait()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case res, ok := <-resCh:
			if !ok {
				readerExited = true
				return nil
			}
			if res.err != nil {
				readerExited = true
				if errors.Is(res.err, io.EOF) {
					if len(bytes.TrimSpace(res.line)) > 0 {
						if wErr := t.dispatchLine(ctx, res.line, handler); wErr != nil {
							return wErr
						}
					}
					return nil
				}
				if errors.Is(res.err, ErrLineTooLong) {
					_ = t.WriteMessage(NewErrorResponse(nil, CodeMessageTooLarge, "message exceeds maximum line size", map[string]int{
						"max_bytes": t.maxLineBytes,
					}))
					return ErrLineTooLong
				}
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return res.err
			}

			if len(bytes.TrimSpace(res.line)) == 0 {
				continue
			}
			if err := t.dispatchLine(ctx, res.line, handler); err != nil {
				return err
			}
		}
	}
}

func (t *Transport) dispatchLine(ctx context.Context, line []byte, handler Handler) error {
	if err := rejectDuplicateJSONKeys(line, 64); err != nil {
		return t.WriteMessage(NewErrorResponse(nil, CodeParseError, "parse error", nil))
	}
	var req Request
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return t.WriteMessage(NewErrorResponse(nil, CodeParseError, "parse error", nil))
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return t.WriteMessage(NewErrorResponse(nil, CodeParseError, "trailing data in JSON-RPC message", nil))
	}

	if req.JSONRPC != JSONRPCVersion || strings.TrimSpace(req.Method) == "" {
		if req.IsNotification() {
			return t.WriteMessage(NewErrorResponse(nil, CodeInvalidRequest, "invalid JSON-RPC 2.0 request", nil))
		}
		return t.WriteMessage(NewErrorResponse(req.ID, CodeInvalidRequest, "invalid JSON-RPC 2.0 request", nil))
	}

	if !req.IsNotification() && !isValidID(req.ID) {
		return t.WriteMessage(NewErrorResponse(nil, CodeInvalidRequest, "invalid JSON-RPC id type", nil))
	}

	result, err := handler(ctx, &req)
	if req.IsNotification() {
		return nil
	}
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			return t.WriteMessage(NewErrorResponse(req.ID, rpcErr.Code, rpcErr.Message, rpcErr.Data))
		}
		if t.logger != nil {
			t.logger.Error("mcpstdio handler error", "method", req.Method, "err", err)
		}
		return t.WriteMessage(NewErrorResponse(req.ID, CodeInternalError, "internal error", nil))
	}
	return t.WriteMessage(NewResultResponse(req.ID, result))
}

func isValidID(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		return true
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&n); err == nil {
		// Ensure it is a JSON number (not bool/array/object).
		c := trimmed[0]
		return (c >= '0' && c <= '9') || c == '-'
	}
	return false
}

func readCappedLine(br *bufio.Reader, maxLine int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > maxLine {
			return nil, ErrLineTooLong
		}
		buf = append(buf, frag...)
		if err == nil {
			return buf, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, err
	}
}

func rejectDuplicateJSONKeys(data []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := walkJSONValue(dec, 0, maxDepth); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON token")
	}
	return nil
}

func walkJSONValue(dec *json.Decoder, depth, maxDepth int) error {
	if depth > maxDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		seenFold := make(map[string]struct{})
		for dec.More() {
			keyTok, kErr := dec.Token()
			if kErr != nil {
				return kErr
			}
			key, isStr := keyTok.(string)
			if !isStr {
				return errors.New("expected string key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate key %q", key)
			}
			fk := canonicalFoldKey(key)
			if _, dup := seenFold[fk]; dup {
				return fmt.Errorf("case-folded duplicate key %q", key)
			}
			seen[key] = struct{}{}
			seenFold[fk] = struct{}{}
			if vErr := walkJSONValue(dec, depth+1, maxDepth); vErr != nil {
				return vErr
			}
		}
		_, err = dec.Token()
		return err
	case '[':
		for dec.More() {
			if vErr := walkJSONValue(dec, depth+1, maxDepth); vErr != nil {
				return vErr
			}
		}
		_, err = dec.Token()
		return err
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
}

func canonicalFoldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		minR := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < minR {
				minR = f
			}
		}
		b.WriteRune(minR)
	}
	return b.String()
}
