package ux

import (
	"bytes"
	"strings"
	"testing"
)

func TestAdversarialTerminalInjectionStripped(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   string
		ban  []string
	}{
		{"csi-color", "\x1b[31mred\x1b[0m", []string{"\x1b", "[31m"}},
		{"osc-title", "\x1b]0;evil\x07ok", []string{"\x1b", "evil", "\x07"}},
		{"osc-st", "\x1b]52;c;ZXZpbA==\x1b\\ok", []string{"\x1b", "ZXZpbA=="}},
		{"dcs", "\x1bP1$rbad\x1b\\clean", []string{"\x1b", "bad"}},
		{"c1-csi", "\u009b31mred", []string{"\u009b", "31m"}},
		{"c1-osc", "\u009d0;evil\u009cclean", []string{"\u009d", "evil", "\u009c"}},
		{"bidi-trojan", "safe\u202eevil\u2066override\u2069", []string{"\u202e", "\u2066", "\u2069"}},
		{"bidi-marks-ls-ps", "safe\u200e\u200f\u061c\u2028\u2029end", []string{"\u200e", "\u200f", "\u061c", "\u2028", "\u2029"}},
		{"dangling-esc", "ok\x1b", []string{"\x1b"}},
		{"del-c0", "a\x00b\x08c\x7fd", []string{"\x00", "\x08", "\x7f"}},
	}
	for _, tc := range cases {
		got := SanitizeTerminalText(tc.in)
		for _, b := range tc.ban {
			if strings.Contains(got, b) {
				t.Errorf("%s: sanitized %q still contains %q", tc.name, got, b)
			}
		}
		var buf bytes.Buffer
		ferr := &FixForwardError{Tool: "t", Code: "C", Summary: tc.in, RemediationCmd: tc.in, WhyOneLiner: tc.in}
		if err := ferr.Render(&buf, false, false); err != nil {
			t.Fatal(err)
		}
		for _, b := range tc.ban {
			if strings.Contains(buf.String(), b) {
				t.Errorf("%s: rendered output %q still contains %q", tc.name, buf.String(), b)
			}
		}
	}
}

func TestAdversarialValidateRemediationToken(t *testing.T) {
	t.Parallel()
	valid := []string{"@scope/pkg", "github.com/org/repo", "foo_bar-1.2.3", "path/to/file.go"}
	for _, tok := range valid {
		if !ValidateRemediationToken(tok) {
			t.Errorf("expected valid token %q", tok)
		}
	}
	invalid := []string{
		"",
		"-rf",
		"--exec=sh",
		"/etc/passwd",
		"dir/",
		"a/../b",
		"a//b",
		"foo;rm -rf /",
		"foo$(id)",
		"foo`id`",
		"foo|cat",
		"foo bar",
		"foo\nbar",
		"p\u0430ckage", // Cyrillic 'a' homoglyph
		strings.Repeat("a", 215),
	}
	for _, tok := range invalid {
		if ValidateRemediationToken(tok) {
			t.Errorf("expected invalid token %q to be rejected", tok)
		}
	}
}
