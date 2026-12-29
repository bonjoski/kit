// Package ux provides structured, terminal-injection-safe CLI errors and testable I/O streams.
package ux

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
)

// FixForwardError represents a structured CLI failure with calm summary,
// copy-pasteable remediation command, and optional progressive-disclosure context.
type FixForwardError struct {
	Tool            string   `json:"tool"`
	Code            string   `json:"code"`
	EnvVar          string   `json:"env_var,omitempty"`
	Field           string   `json:"field,omitempty"`
	Summary         string   `json:"summary"`
	RemediationCmd  string   `json:"remediation_cmd"`
	WhyOneLiner     string   `json:"why"`
	DeepWhy         string   `json:"deep_why,omitempty"`
	References      []string `json:"references,omitempty"`
	ExitCode        int      `json:"exit_code"`
	SupportsExplain bool     `json:"-"`
}

func (e *FixForwardError) Error() string {
	if e == nil {
		return ""
	}
	return sanitizeSingleLine(e.Summary)
}

// Render writes machine-readable single-line JSON (asJSON=true), a calm <=3-line default message,
// or progressive-disclosure details (showWhy=true). All fields are ANSI/control/bidi sanitized.
func (e *FixForwardError) Render(w io.Writer, asJSON bool, showWhy bool) error {
	if e == nil {
		return nil
	}
	if asJSON {
		sanitized := FixForwardError{
			Tool:           sanitizeSingleLine(e.Tool),
			Code:           sanitizeSingleLine(e.Code),
			EnvVar:         sanitizeSingleLine(e.EnvVar),
			Field:          sanitizeSingleLine(e.Field),
			Summary:        sanitizeSingleLine(e.Summary),
			RemediationCmd: sanitizeSingleLine(e.RemediationCmd),
			WhyOneLiner:    sanitizeSingleLine(e.WhyOneLiner),
			DeepWhy:        sanitizeTerminalText(e.DeepWhy),
			ExitCode:       e.ExitCode,
		}
		if len(e.References) > 0 {
			sanitized.References = make([]string, len(e.References))
			for i, ref := range e.References {
				sanitized.References[i] = sanitizeSingleLine(ref)
			}
		}
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		return enc.Encode(&sanitized)
	}

	tool := sanitizeSingleLine(e.Tool)
	if tool == "" {
		tool = "cli"
	}
	summary := sanitizeSingleLine(e.Summary)
	fix := sanitizeSingleLine(e.RemediationCmd)
	why := sanitizeSingleLine(e.WhyOneLiner)
	deepWhy := strings.TrimSpace(sanitizeTerminalText(e.DeepWhy))

	if _, err := fmt.Fprintf(w, "⚠ %s: %s\n", tool, summary); err != nil {
		return err
	}
	if fix != "" {
		if _, err := fmt.Fprintf(w, "  Fix:  %s\n", fix); err != nil {
			return err
		}
	}
	if why != "" || (!showWhy && deepWhy != "") {
		whyLine := why
		if !showWhy && deepWhy != "" {
			codeArg := sanitizeSingleLine(strings.ToLower(e.Code))
			isUsageErr := e.ExitCode == 2 || strings.Contains(codeArg, "unknown_flag") || strings.Contains(codeArg, "usage") || strings.Contains(codeArg, "conflicting_flags")
			if !isUsageErr {
				canExplain := e.SupportsExplain && ValidateRemediationToken(tool) && ValidateRemediationToken(codeArg)
				hint := "re-run with --why for details"
				if canExplain {
					hint = fmt.Sprintf("re-run with --why or `%s explain %s` for details", tool, codeArg)
				}
				if whyLine != "" {
					whyLine = fmt.Sprintf("%s (%s)", whyLine, hint)
				} else if canExplain {
					whyLine = fmt.Sprintf("Run `%s explain %s` (or re-run with --why) for details.", tool, codeArg)
				} else {
					whyLine = "Re-run with --why for details."
				}
			}
		}
		if whyLine != "" {
			if _, err := fmt.Fprintf(w, "  Why:  %s\n", whyLine); err != nil {
				return err
			}
		}
	}
	if showWhy && deepWhy != "" {
		if _, err := fmt.Fprintf(w, "\n  Deep Dive (--why):\n  %s\n", strings.ReplaceAll(deepWhy, "\n", "\n  ")); err != nil {
			return err
		}
		for _, ref := range e.References {
			cleanRef := sanitizeSingleLine(ref)
			if cleanRef != "" {
				if _, err := fmt.Fprintf(w, "  Ref:  %s\n", cleanRef); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

var remediationTokenRe = regexp.MustCompile(`^[a-zA-Z0-9@._/-]+$`)

// ValidateRemediationToken allowlists tokens interpolated into RemediationCmd so untrusted
// values cannot smuggle shell metacharacters, flags, path traversal, or homoglyphs.
func ValidateRemediationToken(token string) bool {
	if token == "" || len(token) > 214 {
		return false
	}
	if !remediationTokenRe.MatchString(token) {
		return false
	}
	if strings.HasPrefix(token, "-") || strings.HasPrefix(token, "/") || strings.HasSuffix(token, "/") {
		return false
	}
	if strings.Contains(token, "..") || strings.Contains(token, "//") {
		return false
	}
	return true
}

// SanitizeTerminalText strips ESC, CSI, OSC, DCS/SOS/PM/APC, C0/C1 control chars, DEL,
// and Unicode bidi override characters to prevent terminal injection and clipboard hijacking.
func SanitizeTerminalText(s string) string {
	return sanitizeTerminalText(s)
}

// SanitizeSingleLine strips terminal control sequences and collapses newlines/tabs to spaces.
func SanitizeSingleLine(s string) string {
	return sanitizeSingleLine(s)
}

func sanitizeSingleLine(s string) string {
	clean := sanitizeTerminalText(s)
	clean = strings.ReplaceAll(clean, "\n", " ")
	clean = strings.ReplaceAll(clean, "\t", " ")
	clean = strings.ReplaceAll(clean, "\u2028", " ")
	clean = strings.ReplaceAll(clean, "\u2029", " ")
	return strings.TrimSpace(clean)
}

func sanitizeTerminalText(s string) string {
	runes := []rune(s)
	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(runes); i++ {
		r := runes[i]

		if r == 0x1b {
			if i+1 >= len(runes) {
				break
			}
			next := runes[i+1]
			switch next {
			case '[':
				i += 2
				for i < len(runes) {
					c := runes[i]
					if c >= 0x40 && c <= 0x7e {
						break
					}
					i++
				}
			case ']', 'P', 'X', '^', '_':
				i += 2
				for i < len(runes) {
					if runes[i] == 0x07 || runes[i] == 0x9c {
						break
					}
					if runes[i] == 0x1b && i+1 < len(runes) && runes[i+1] == '\\' {
						i++
						break
					}
					i++
				}
			default:
				i++
				for i < len(runes) && runes[i] >= 0x20 && runes[i] <= 0x2f {
					i++
				}
			}
			continue
		}

		if r == 0x9b {
			i++
			for i < len(runes) {
				c := runes[i]
				if c >= 0x40 && c <= 0x7e {
					break
				}
				i++
			}
			continue
		}

		if r == 0x9d || r == 0x90 || r == 0x98 || r == 0x9e || r == 0x9f {
			i++
			for i < len(runes) {
				if runes[i] == 0x07 || runes[i] == 0x9c {
					break
				}
				if runes[i] == 0x1b && i+1 < len(runes) && runes[i+1] == '\\' {
					i++
					break
				}
				i++
			}
			continue
		}

		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 {
			continue
		}
		if unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
