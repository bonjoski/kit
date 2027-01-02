package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestNewLoggerFormats(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	l := NewLogger(Config{Format: "json", Level: slog.LevelDebug, Writer: &buf})
	l.Info("hello", "count", 3)
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("expected JSON log line, got %q: %v", buf.String(), err)
	}
	if rec["msg"] != "hello" {
		t.Fatalf("unexpected msg: %v", rec["msg"])
	}

	buf.Reset()
	tl := NewLogger(Config{Format: "text", Level: slog.LevelInfo, Writer: &buf})
	tl.Info("text-msg")
	if !strings.Contains(buf.String(), "msg=text-msg") {
		t.Fatalf("unexpected text log: %q", buf.String())
	}
}

func TestContextHelpers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ctx = WithSessionID(ctx, "sess-123")
	ctx = WithRequestID(ctx, "req-456")
	if SessionID(ctx) != "sess-123" || RequestID(ctx) != "req-456" {
		t.Fatal("unexpected correlation IDs")
	}
	if len(ContextAttrs(ctx)) != 2 {
		t.Fatalf("expected 2 attrs, got %d", len(ContextAttrs(ctx)))
	}
	var buf bytes.Buffer
	custom := NewLogger(Config{Writer: &buf})
	ctx = WithContext(ctx, custom)
	FromContext(ctx).Info("ctx-log")
	if !strings.Contains(buf.String(), "ctx-log") {
		t.Fatalf("expected custom logger output, got %q", buf.String())
	}
	if FromContext(nil) != slog.Default() { //nolint:staticcheck // intentionally testing nil ctx fallback
		t.Fatal("expected slog.Default on nil ctx")
	}
}

func TestParseFormat(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{"json", FormatJSON},
		{"JSON", FormatJSON},
		{"  Json\t", FormatJSON},
		{"text", FormatText},
		{"TEXT", FormatText},
		{" text ", FormatText},
	}
	for _, tc := range cases {
		got, err := ParseFormat(tc.in)
		if err != nil {
			t.Fatalf("ParseFormat(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ParseFormat(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseLevel(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"DEBUG", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"INFO", slog.LevelInfo},
		{" warn ", slog.LevelWarn},
		{"WARN", slog.LevelWarn},
		{"Error", slog.LevelError},
		{"\terror\n", slog.LevelError},
	}
	for _, tc := range cases {
		got, err := ParseLevel(tc.in)
		if err != nil {
			t.Fatalf("ParseLevel(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ParseLevel(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
