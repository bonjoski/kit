package ux

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestFixForwardErrorRenderTextAndWhy(t *testing.T) {
	t.Parallel()
	ferr := &FixForwardError{
		Code:           "DEMO_CONFIG_ERR",
		Summary:        "config missing",
		RemediationCmd: "demo init",
		WhyOneLiner:    "Explicit config prevents drift.",
		DeepWhy:        "Detailed rationale line 1.\nLine 2.",
		References:     []string{"https://example.com/docs"},
		ExitCode:       3,
	}

	var buf bytes.Buffer
	if err := ferr.Render(&buf, false, false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "⚠ cli: config missing") {
		t.Fatalf("expected default tool 'cli', got %q", out)
	}
	if !strings.Contains(out, "Fix:  demo init") || !strings.Contains(out, "cli explain demo_config_err") {
		t.Fatalf("unexpected render output: %q", out)
	}
	if strings.Contains(out, "Deep Dive") {
		t.Fatalf("did not expect Deep Dive without showWhy: %q", out)
	}

	buf.Reset()
	if err := ferr.Render(&buf, false, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Deep Dive (--why):") || !strings.Contains(buf.String(), "Ref:  https://example.com/docs") {
		t.Fatalf("expected Deep Dive and Ref, got %q", buf.String())
	}
}

func TestFixForwardErrorRenderJSON(t *testing.T) {
	t.Parallel()
	ferr := &FixForwardError{
		Tool:           "app",
		Code:           "APP_ERR",
		Summary:        "bad <tag>\nline2",
		RemediationCmd: "app fix",
		WhyOneLiner:    "Keep it safe",
		References:     []string{"https://example.com/a?x=1&y=2"},
		ExitCode:       2,
	}
	var buf bytes.Buffer
	if err := ferr.Render(&buf, true, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `\u003c`) {
		t.Fatalf("expected SetEscapeHTML(false), got %s", buf.String())
	}
	var decoded FixForwardError
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if decoded.Summary != "bad <tag> line2" || decoded.ExitCode != 2 {
		t.Fatalf("unexpected decoded error: %+v", decoded)
	}
}

func TestExitCodeFromError(t *testing.T) {
	t.Parallel()
	if got := ExitCodeFromError(nil); got != 0 {
		t.Fatalf("got %d, want 0", got)
	}
	if got := ExitCodeFromError(errors.New("plain")); got != 1 {
		t.Fatalf("got %d, want 1", got)
	}
	wrapped := fmt.Errorf("wrap: %w", &FixForwardError{Summary: "bad", ExitCode: 42})
	if got := ExitCodeFromError(wrapped); got != 42 {
		t.Fatalf("got %d, want 42", got)
	}
	if got := ExitCodeFromError(&FixForwardError{Summary: "zero"}); got != 1 {
		t.Fatalf("got %d, want 1", got)
	}
}

func TestNilFixForwardError(t *testing.T) {
	t.Parallel()
	var ferr *FixForwardError
	if ferr.Error() != "" {
		t.Fatal("expected empty string")
	}
	var buf bytes.Buffer
	if err := ferr.Render(&buf, false, false); err != nil || buf.Len() != 0 {
		t.Fatalf("expected nil render no-op, err=%v len=%d", err, buf.Len())
	}
}
