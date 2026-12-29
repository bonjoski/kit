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
	if !strings.Contains(out, "Fix:  demo init") || !strings.Contains(out, "re-run with --why for details") {
		t.Fatalf("unexpected render output: %q", out)
	}
	if strings.Contains(out, "explain") {
		t.Fatalf("did not expect explain hint when SupportsExplain is false: %q", out)
	}
	if strings.Contains(out, "Deep Dive") {
		t.Fatalf("did not expect Deep Dive without showWhy: %q", out)
	}

	ferrNoWhy := *ferr
	ferrNoWhy.WhyOneLiner = ""
	buf.Reset()
	if err := ferrNoWhy.Render(&buf, false, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Re-run with --why for details.") || strings.Contains(buf.String(), "explain") {
		t.Fatalf("unexpected no-why render output without SupportsExplain: %q", buf.String())
	}

	ferrExplain := *ferr
	ferrExplain.SupportsExplain = true
	buf.Reset()
	if err := ferrExplain.Render(&buf, false, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "cli explain demo_config_err") {
		t.Fatalf("expected explain hint when SupportsExplain is true, got %q", buf.String())
	}

	ferrExplainNoWhy := ferrExplain
	ferrExplainNoWhy.WhyOneLiner = ""
	buf.Reset()
	if err := ferrExplainNoWhy.Render(&buf, false, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Run `cli explain demo_config_err` (or re-run with --why) for details.") {
		t.Fatalf("expected explain line when SupportsExplain is true without WhyOneLiner, got %q", buf.String())
	}

	ferrUnsafeCode := ferrExplain
	ferrUnsafeCode.Code = "bad;id"
	buf.Reset()
	if err := ferrUnsafeCode.Render(&buf, false, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "explain") || strings.Contains(buf.String(), "bad;id") {
		t.Fatalf("expected unsafe code arg to suppress explain hint, got %q", buf.String())
	}
	if got := SanitizeTerminalText("a\u200bb\ufeffc\u2060d\u00ade"); got != "abcde" {
		t.Fatalf("expected Cf format chars stripped, got %q", got)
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
		Tool:            "app",
		Code:            "APP_ERR",
		Summary:         "bad <tag>\nline2",
		RemediationCmd:  "app fix",
		WhyOneLiner:     "Keep it safe",
		References:      []string{"https://example.com/a?x=1&y=2"},
		ExitCode:        2,
		SupportsExplain: true,
	}
	var buf bytes.Buffer
	if err := ferr.Render(&buf, true, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `\u003c`) {
		t.Fatalf("expected SetEscapeHTML(false), got %s", buf.String())
	}
	if strings.Contains(strings.ToLower(buf.String()), "supportsexplain") || strings.Contains(strings.ToLower(buf.String()), "supports_explain") {
		t.Fatalf("expected SupportsExplain omitted from JSON output, got %s", buf.String())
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
