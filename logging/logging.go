// Package logging provides structured log/slog builders with default secret redaction,
// stdio-MCP-safe stderr logging, and correlation ID context propagation.
package logging

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/bonjoski/kit/redact"
)

type ctxKey int

const (
	sessionIDKey ctxKey = iota
	requestIDKey
	loggerKey
)

const (
	maxScrubDepth        = 8
	maxErrorScanBytes    = 4096
	maxErrorPreviewBytes = 64
)

// Supported structured log formats.
const (
	FormatJSON = "json"
	FormatText = "text"
)

var (
	// ErrInvalidFormat is returned when a log format is not "json" or "text".
	ErrInvalidFormat = errors.New("logging: invalid log format")
	// ErrInvalidLevel is returned when a log level is not "debug", "info", "warn", or "error".
	ErrInvalidLevel = errors.New("logging: invalid log level")
)

func truncateUTF8(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end], true
}

func safeErrorValue(raw string) string {
	if len(raw) > maxErrorScanBytes {
		return fmt.Sprintf("[TRUNCATED:%dB]", len(raw))
	}
	scrubbed := redact.ScrubString(raw)
	preview, prevTrunc := truncateUTF8(scrubbed, maxErrorPreviewBytes)
	if prevTrunc {
		return preview + "..."
	}
	return preview
}

// ParseFormat validates a structured log format string against the strict
// allowlist ("json", "text"), matching case-insensitively after trimming space.
// Empty strings, whitespace-only values, and any other value fail closed with
// ErrInvalidFormat.
func ParseFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case FormatJSON:
		return FormatJSON, nil
	case FormatText:
		return FormatText, nil
	default:
		return "", fmt.Errorf("%w: %q (allowed: json, text)", ErrInvalidFormat, safeErrorValue(raw))
	}
}

// ParseLevel validates a structured log level string against the strict
// allowlist ("debug", "info", "warn", "error"), matching case-insensitively
// after trimming space. Empty strings, aliases such as "warning", and numeric
// slog level offsets such as "info+4" fail closed with ErrInvalidLevel.
func ParseLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("%w: %q (allowed: debug, info, warn, error)", ErrInvalidLevel, safeErrorValue(raw))
	}
}

// Config configures a structured slog.Logger.
// Secret redaction is enabled by default; set DisableRedaction only for trusted non-sensitive diagnostics.
type Config struct {
	Format           string // "json" (default) or "text"
	Level            slog.Leveler
	Writer           io.Writer // defaults to os.Stderr
	AddSource        bool
	DisableRedaction bool
	Patterns         []redact.SecretPattern // appended to redact.DefaultPatterns()
}

// NewLogger constructs a slog.Logger from cfg. Writer defaults to os.Stderr,
// Format defaults to "json", and RedactingHandler is enabled unless DisableRedaction is true.
func NewLogger(cfg Config) *slog.Logger {
	w := cfg.Writer
	if w == nil {
		w = os.Stderr
	}
	lvl := cfg.Level
	if lvl == nil {
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{
		Level:     lvl,
		AddSource: cfg.AddSource,
	}
	var handler slog.Handler
	if strings.EqualFold(cfg.Format, FormatText) {
		handler = slog.NewTextHandler(w, opts)
	} else {
		handler = slog.NewJSONHandler(w, opts)
	}
	if !cfg.DisableRedaction {
		handler = NewRedactingHandler(handler, cfg.Patterns...)
	}
	return slog.New(handler)
}

// NewStdioMCPLogger returns a JSON slog.Logger strictly bound to os.Stderr with
// redaction enabled so stdio MCP JSON-RPC traffic on os.Stdout is never corrupted.
func NewStdioMCPLogger(level slog.Leveler) *slog.Logger {
	return NewLogger(Config{
		Format: FormatJSON,
		Level:  level,
		Writer: os.Stderr,
	})
}

// RedactingHandler wraps a slog.Handler and scrubs secrets from record messages,
// group names, attribute keys, and all attribute values (including errors, byte slices,
// slices, maps, and structs after resolving slog.LogValuer).
type RedactingHandler struct {
	next     slog.Handler
	patterns []redact.SecretPattern
}

// NewRedactingHandler wraps next with automatic credential scrubbing using
// redact.DefaultPatterns() extended with any extraPatterns.
func NewRedactingHandler(next slog.Handler, extraPatterns ...redact.SecretPattern) *RedactingHandler {
	base := redact.DefaultPatterns()
	combined := make([]redact.SecretPattern, 0, len(base)+len(extraPatterns))
	combined = append(combined, base...)
	combined = append(combined, extraPatterns...)
	return &RedactingHandler{
		next:     next,
		patterns: combined,
	}
}

func (h *RedactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *RedactingHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, redact.ScrubString(r.Message, h.patterns...), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(h.scrubAttr(a, 0))
		return true
	})
	return h.next.Handle(ctx, clean)
}

func (h *RedactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	scrubbed := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		scrubbed[i] = h.scrubAttr(a, 0)
	}
	return &RedactingHandler{
		next:     h.next.WithAttrs(scrubbed),
		patterns: h.patterns,
	}
}

func (h *RedactingHandler) WithGroup(name string) slog.Handler {
	return &RedactingHandler{
		next:     h.next.WithGroup(redact.ScrubString(name, h.patterns...)),
		patterns: h.patterns,
	}
}

func (h *RedactingHandler) scrubAttr(a slog.Attr, depth int) slog.Attr {
	key := redact.ScrubString(a.Key, h.patterns...)
	if depth > maxScrubDepth {
		return slog.String(key, "[REDACTED:DEPTH_LIMIT]")
	}
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(key, redact.ScrubString(v.String(), h.patterns...))
	case slog.KindGroup:
		orig := v.Group()
		cleaned := make([]slog.Attr, len(orig))
		for i, sub := range orig {
			cleaned[i] = h.scrubAttr(sub, depth+1)
		}
		return slog.Attr{Key: key, Value: slog.GroupValue(cleaned...)}
	case slog.KindBool, slog.KindDuration, slog.KindFloat64, slog.KindInt64, slog.KindTime, slog.KindUint64:
		return slog.Attr{Key: key, Value: v}
	default:
		return slog.Attr{Key: key, Value: h.scrubAny(v.Any(), depth+1)}
	}
}

func (h *RedactingHandler) scrubAny(val any, depth int) slog.Value {
	if val == nil {
		return slog.AnyValue(nil)
	}
	if depth > maxScrubDepth {
		return slog.StringValue("[REDACTED:DEPTH_LIMIT]")
	}
	switch x := val.(type) {
	case error:
		return slog.StringValue(redact.ScrubString(x.Error(), h.patterns...))
	case []byte:
		return slog.StringValue(redact.ScrubString(string(x), h.patterns...))
	case string:
		return slog.StringValue(redact.ScrubString(x, h.patterns...))
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = redact.ScrubString(s, h.patterns...)
		}
		return slog.AnyValue(out)
	case []any:
		out := make([]any, len(x))
		for i, elem := range x {
			out[i] = h.scrubAny(elem, depth+1).Any()
		}
		return slog.AnyValue(out)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, mv := range x {
			out[redact.ScrubString(k, h.patterns...)] = h.scrubAny(mv, depth+1).Any()
		}
		return slog.AnyValue(out)
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, mv := range x {
			out[redact.ScrubString(k, h.patterns...)] = redact.ScrubString(mv, h.patterns...)
		}
		return slog.AnyValue(out)
	case fmt.Stringer:
		return slog.StringValue(redact.ScrubString(x.String(), h.patterns...))
	default:
		return slog.StringValue(redact.ScrubString(fmt.Sprintf("%+v", x), h.patterns...))
	}
}

// WithSessionID stores a session correlation ID on ctx.
func WithSessionID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, sessionIDKey, id)
}

// SessionID retrieves the session correlation ID from ctx, if present.
func SessionID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(sessionIDKey).(string)
	return id
}

// WithRequestID stores a request correlation ID on ctx.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey, id)
}

// RequestID retrieves the request correlation ID from ctx, if present.
func RequestID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(requestIDKey).(string)
	return id
}

// ContextAttrs extracts non-empty correlation ID attributes from ctx.
func ContextAttrs(ctx context.Context) []slog.Attr {
	var attrs []slog.Attr
	if sid := SessionID(ctx); sid != "" {
		attrs = append(attrs, slog.String("session_id", sid))
	}
	if rid := RequestID(ctx); rid != "" {
		attrs = append(attrs, slog.String("request_id", rid))
	}
	return attrs
}

// WithContext stores logger on ctx.
func WithContext(ctx context.Context, logger *slog.Logger) context.Context {
	return context.WithValue(ctx, loggerKey, logger)
}

// FromContext retrieves a logger stored on ctx, falling back to slog.Default().
func FromContext(ctx context.Context) *slog.Logger {
	if ctx != nil {
		if l, ok := ctx.Value(loggerKey).(*slog.Logger); ok && l != nil {
			return l
		}
	}
	return slog.Default()
}
