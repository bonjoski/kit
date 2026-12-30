package redact

import (
	"regexp"
	"strings"
)

// SecretPattern defines a credential detection rule paired with an identification label.
// If Regex defines capture group 1, ScrubString replaces only group 1 with [REDACTED];
// otherwise it replaces the entire match.
type SecretPattern struct {
	Name    string
	Regex   *regexp.Regexp
	MinLen  int
	Entropy float64
}

// defaultPatterns holds immutable-by-convention built-in credential detection rules.
// Access copies via DefaultPatterns() so callers cannot weaken global scrubbing.
var defaultPatterns = []SecretPattern{
	{
		Name:  "AWS Access Key ID",
		Regex: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		Name:  "Anthropic API Key",
		Regex: regexp.MustCompile(`(?:^|[^a-zA-Z0-9])(sk-ant-[a-zA-Z0-9_\-]{20,})\b`),
	},
	{
		Name:  "OpenAI API Key",
		Regex: regexp.MustCompile(`(?:^|[^a-zA-Z0-9])(sk-(?:proj-|svcacct-|admin-)?[a-zA-Z0-9_\-]{20,})\b`),
	},
	{
		Name:  "Google API Key",
		Regex: regexp.MustCompile(`(?:^|[^a-zA-Z0-9])(AIza[0-9A-Za-z\-_]{35})\b`),
	},
	{
		Name:  "GitHub Personal or App Token",
		Regex: regexp.MustCompile(`(?:^|[^a-zA-Z0-9])(gh[pousr]_[a-zA-Z0-9]{36,255})\b`),
	},
	{
		Name:  "GitHub Fine-Grained Token",
		Regex: regexp.MustCompile(`(?:^|[^a-zA-Z0-9])(github_pat_[a-zA-Z0-9_]{22,255})\b`),
	},
	{
		Name:  "Slack Token",
		Regex: regexp.MustCompile(`(?:^|[^a-zA-Z0-9])(xox[baprs]-[0-9a-zA-Z\-]{10,128})\b`),
	},
	{
		// RFC 3986 authority boundary: allow delimiters (,;)}]) and '@' inside passwords
		// while stopping at whitespace, quotes, or '/'. Stop host at delimiter chars so
		// pathless delimited URI lists do not swallow subsequent URIs. Unencoded quotes/slashes
		// in passwords should be percent-encoded or handled via TokenMap.
		Name:  "Database Connection URI",
		Regex: regexp.MustCompile(`\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s/]+:([^\s"'` + "`" + `/]+)@[^@\s/"'\\,;)}\]]+`),
	},
	{
		Name:  "Private Key Block",
		Regex: regexp.MustCompile(`-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519) )?PRIVATE KEY-----[\s\S]+?-----END (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519) )?PRIVATE KEY-----`),
	},
	{
		Name:  "Private Key Header",
		Regex: regexp.MustCompile(`-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519) )?PRIVATE KEY-----[^\r\n]*[\r\n]+[A-Za-z0-9+/=\r\n\s]{16,}`),
	},
	{
		Name:  "JSON Web Token",
		Regex: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b`),
	},
	{
		Name:  "Bearer Authorization Token",
		Regex: regexp.MustCompile(`(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{12,}=*)`),
	},
	{
		Name:  "Generic Double-Quoted Key Assignment",
		Regex: regexp.MustCompile(`(?i)(?:api[_-]?key|secret(?:[_-]?key)?|password|passwd|pwd|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|token|bearer|credential)\s*[:=]\s*"([^"\r\n]{8,})"`),
	},
	{
		Name:  "Generic Single-Quoted Key Assignment",
		Regex: regexp.MustCompile(`(?i)(?:api[_-]?key|secret(?:[_-]?key)?|password|passwd|pwd|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|token|bearer|credential)\s*[:=]\s*'([^'\r\n]{8,})'`),
	},
	{
		// Deliberately stops at ,;)}] delimiters to isolate multi-pair assignments (e.g.
		// k1=v1,k2=v2) and avoid false positives on short literals like password=false,retries=3.
		// Unquoted values containing literal delimiters should be quoted.
		// Put \[REDACTED\]... first (RE2 leftmost-first) so short suffixes after [REDACTED] still match.
		Name:  "Unquoted Key Assignment",
		Regex: regexp.MustCompile(`(?i)\b(?:[a-z0-9_.-]*[_.-])?(?:api[_-]?key|secret(?:[_-]?key)?|password|passwd|pwd|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|token|credential)\s*[:=]\s*(\[REDACTED\][^\s"'` + "`" + `,;)}\]]+|[^\s"'` + "`" + `,;)}\]]{8,})`),
	},
}

// DefaultPatterns returns a defensive copy of the built-in credential detection patterns.
func DefaultPatterns() []SecretPattern {
	out := make([]SecretPattern, len(defaultPatterns))
	copy(out, defaultPatterns)
	return out
}

// ScrubString replaces matches of patterns (or DefaultPatterns when none are provided)
// with [REDACTED]. When a pattern defines capture group 1, only group 1 is replaced.
func ScrubString(s string, patterns ...SecretPattern) string {
	if s == "" {
		return s
	}
	if len(patterns) == 0 {
		patterns = defaultPatterns
	}
	out := s
	for _, p := range patterns {
		if p.Regex == nil {
			continue
		}
		out = applyPattern(out, p)
	}
	return out
}

// HasSecret reports whether s matches any pattern in patterns (or DefaultPatterns when empty).
func HasSecret(s string, patterns ...SecretPattern) bool {
	if s == "" {
		return false
	}
	if len(patterns) == 0 {
		patterns = defaultPatterns
	}
	for _, p := range patterns {
		if p.Regex == nil {
			continue
		}
		indices := p.Regex.FindAllStringSubmatchIndex(s, -1)
		for _, idx := range indices {
			start, end := idx[0], idx[1]
			if len(idx) >= 4 && idx[2] >= 0 && idx[3] >= 0 {
				start, end = idx[2], idx[3]
			}
			if isAlreadyRedacted(s, start, end) {
				continue
			}
			candidate := s[start:end]
			if p.MinLen > 0 && len(candidate) < p.MinLen {
				continue
			}
			if p.Entropy > 0 && ShannonEntropy(candidate) < p.Entropy {
				continue
			}
			return true
		}
	}
	return false
}

var (
	tokenMapPlaceholderRe = regexp.MustCompile(`^\[REDACTED:[A-Z0-9_]+:(?:[0-9a-f]{16}:[0-9]+|OVERFLOW)$`)
)

func isBracketedPlaceholderAt(s string, end int, candidate string) bool {
	if (candidate == "[REDACTED_SECRET" || tokenMapPlaceholderRe.MatchString(candidate)) && end < len(s) && s[end] == ']' {
		after := end + 1
		if after == len(s) {
			return true
		}
		switch s[after] {
		case ' ', '\t', '\r', '\n', ',', ';', ')', '}', ']', '"', '\'', '`':
			return true
		}
	}
	return false
}

func isAlreadyRedacted(s string, start, end int) bool {
	candidate := s[start:end]
	if candidate == redactedPlaceholder {
		return true
	}
	if isBracketedPlaceholderAt(s, end, candidate) {
		return true
	}
	if candidate == "[REDACTED" && strings.HasPrefix(s[start:], redactedPlaceholder) {
		after := start + len(redactedPlaceholder)
		if after == len(s) {
			return true
		}
		switch s[after] {
		case ' ', '\t', '\r', '\n', ',', ';', ')', '}', ']', '"', '\'', '`':
			return true
		}
	}
	return false
}

func applyPattern(s string, p SecretPattern) string {
	indices := p.Regex.FindAllStringSubmatchIndex(s, -1)
	if len(indices) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, idx := range indices {
		start, end := idx[0], idx[1]
		if len(idx) >= 4 && idx[2] >= 0 && idx[3] >= 0 {
			start, end = idx[2], idx[3]
		}
		if isAlreadyRedacted(s, start, end) {
			continue
		}
		candidate := s[start:end]
		if p.MinLen > 0 && len(candidate) < p.MinLen {
			continue
		}
		if p.Entropy > 0 && ShannonEntropy(candidate) < p.Entropy {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(redactedPlaceholder)
		last = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}
