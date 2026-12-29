package redact

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestAdversarialBuiltinPatternsScrubbed(t *testing.T) {
	t.Parallel()
	samples := []struct {
		name   string
		input  string
		secret string
	}{
		{"aws", "key=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"anthropic", "sk-ant-api03-1234567890abcdefghijklmnop", "sk-ant-api03-1234567890abcdefghijklmnop"},
		{"openai", "sk-proj-1234567890abcdefghijklmnop", "sk-proj-1234567890abcdefghijklmnop"},
		{"google", "AIzaSyA12345678901234567890123456789012", "AIzaSyA12345678901234567890123456789012"},
		{"github-pat", "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234", "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234"},
		{"github-fg", "github_pat_11AAABBBCCCDDDEEEFFFGGG_12345", "github_pat_11AAABBBCCCDDDEEEFFFGGG_12345"},
		{"slack", "xoxb-1234567890-1234567890-abcdefghij", "xoxb-1234567890-1234567890-abcdefghij"},
		{"db-uri", "postgres://admin:S3cr3tP4ss!@db.local:5432/app", "S3cr3tP4ss!"},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig12345678", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig12345678"},
		{"bearer", "Authorization: Bearer mySuperLongBearerToken12345", "mySuperLongBearerToken12345"},
		{"quoted-assign", `api_key="my-very-secret-value"`, "my-very-secret-value"},
		{"unquoted-assign", "app_password=myVerySecretPass123", "myVerySecretPass123"},
		{"pem", "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIJKL1234567890abcdef\n-----END EC PRIVATE KEY-----", "MHcCAQEEIJKL1234567890abcdef"},
	}
	for _, tc := range samples {
		if !HasSecret(tc.input) {
			t.Errorf("%s: HasSecret returned false for %q", tc.name, tc.input)
		}
		scrubbed := ScrubString(tc.input)
		if strings.Contains(scrubbed, tc.secret) {
			t.Errorf("%s: ScrubString leaked secret: %q", tc.name, scrubbed)
		}
		if !strings.Contains(scrubbed, redactedPlaceholder) {
			t.Errorf("%s: ScrubString did not insert placeholder: %q", tc.name, scrubbed)
		}
		// Idempotency: already-redacted strings should not trigger HasSecret.
		if HasSecret(scrubbed) {
			t.Errorf("%s: HasSecret triggered on already-scrubbed string %q", tc.name, scrubbed)
		}
	}
}

func TestAdversarialPatternDelimiterAndPrefixBypasses(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{"redacted-prefix", "api_key=[REDACTED]SuperSecretPassword123", "SuperSecretPassword123"},
		{"bracket-in-unquoted", "api_key=ab]SuperSecretPassword123", "SuperSecretPassword123"},
		{"comma-in-unquoted", "api_key=ab,SuperSecretPassword123", "SuperSecretPassword123"},
		{"apostrophe-in-dquoted", `api_key="ab'SuperSecretPassword123"`, "SuperSecretPassword123"},
		{"at-in-db-uri", "postgres://admin:S3cr3t@P4ss!@db.local:5432/app", "P4ss!"},
	}
	for _, tc := range cases {
		scrubbed := ScrubString(tc.input)
		if strings.Contains(scrubbed, tc.secret) {
			t.Errorf("%s: ScrubString(%q) leaked %q -> %q", tc.name, tc.input, tc.secret, scrubbed)
		}
	}
}

func TestAdversarialDatabaseURIDoesNotOverRedactFollowingEmail(t *testing.T) {
	t.Parallel()
	in := `postgres://admin:S3cr3t@P4ss!@db.local:5432/app contact=alice@example.com`
	got := ScrubString(in)
	if strings.Contains(got, "S3cr3t") || strings.Contains(got, "P4ss!") {
		t.Fatalf("password leaked: %q", got)
	}
	if !strings.Contains(got, "@db.local:5432/app") || !strings.Contains(got, "contact=alice@example.com") {
		t.Fatalf("over-redacted following content: %q", got)
	}
	jsonIn := `{"dsn":"postgres://admin:pass@db.local/app","email":"alice@example.com"}`
	jsonGot := ScrubString(jsonIn)
	if !strings.Contains(jsonGot, `"email":"alice@example.com"`) || !strings.Contains(jsonGot, "@db.local/app") {
		t.Fatalf("JSON log line corrupted: %q", jsonGot)
	}
}

func TestAdversarialTokenPatternsRejectMidWordFalsePositives(t *testing.T) {
	t.Parallel()
	safeWords := []string{
		"task-management-service-endpoint",
		"disk-encryption-key-rotation-job",
		"risk-assessment-policy-engine",
		"flask-session-storage-backend",
	}
	for _, w := range safeWords {
		if HasSecret(w) {
			t.Errorf("false positive HasSecret(%q)", w)
		}
		if got := ScrubString(w); got != w {
			t.Errorf("false positive ScrubString(%q) -> %q", w, got)
		}
	}
	embedded := "grp_sk-proj-1234567890abcdefghijklmnop"
	if !HasSecret(embedded) || strings.Contains(ScrubString(embedded), "1234567890") {
		t.Fatalf("failed to scrub underscore-prefixed token: %q", ScrubString(embedded))
	}
}

func TestAdversarialAlreadyRedactedBracketIdempotent(t *testing.T) {
	t.Parallel()
	in := "api_key=[REDACTED]]"
	if HasSecret(in) {
		t.Fatalf("HasSecret triggered on %q", in)
	}
	if got := ScrubString(in); got != in {
		t.Fatalf("ScrubString mutated %q -> %q", in, got)
	}
}

func TestAdversarialTokenMapConcurrentRace(t *testing.T) {
	t.Parallel()
	tm := NewTokenMap()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 50 {
				sec := fmt.Sprintf("secret-%d-%d", id, j)
				tok := tm.Redact(sec, "KEY")
				if got := tm.Restore("val=" + tok); got != "val="+sec {
					t.Errorf("worker %d: restore mismatch got %q want %q", id, got, "val="+sec)
				}
			}
		}(i)
	}
	wg.Wait()
}
