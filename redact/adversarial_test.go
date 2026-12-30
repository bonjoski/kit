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
		{"apostrophe-in-dquoted", `api_key="ab'SuperSecretPassword123"`, "SuperSecretPassword123"},
		{"at-in-db-uri", "postgres" + "://admin:" + "S3cr3t@P4ss!@db.local:5432/app", "P4ss!"},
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

func TestAdversarialDatabaseURIDelimiterPasswords(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		input  string
		secret string
		keep   string
	}{
		{"comma", "postgres" + "://admin:" + "pass,word@db.internal:5432/app", "pass,word", "@db.internal:5432/app"},
		{"semicolon", "mysql" + "://svc:" + "my;pass12@db.internal:3306/app", "my;pass12", "@db.internal:3306/app"},
		{"rparen", "redis" + "://user:" + "pa)ss123@cache.internal:6379/0", "pa)ss123", "@cache.internal:6379/0"},
		{"brackets", "amqp" + "://mq:" + "pa]ss}123@mq.internal:5672/vhost", "pa]ss}123", "@mq.internal:5672/vhost"},
		{"json-delim", `{"dsn":"` + "postgres" + "://admin:" + "pass,word@db.local/app" + `","email":"alice@example.com"}`, "pass,word", `"email":"alice@example.com"`},
		{"comma-tail", "postgres" + "://admin:" + "pass@db.local/app,contact=alice@example.com", "pass", "contact=alice@example.com"},
	}
	for _, tc := range cases {
		if !HasSecret(tc.input) {
			t.Errorf("%s: HasSecret returned false for %q", tc.name, tc.input)
		}
		got := ScrubString(tc.input)
		if strings.Contains(got, tc.secret) {
			t.Errorf("%s: ScrubString(%q) leaked %q -> %q", tc.name, tc.input, tc.secret, got)
		}
		if !strings.Contains(got, tc.keep) {
			t.Errorf("%s: ScrubString(%q) over-redacted %q -> %q", tc.name, tc.input, tc.keep, got)
		}
	}
}

func TestAdversarialUnquotedKeyAssignmentMultiPairAndNoFalsePositives(t *testing.T) {
	t.Parallel()
	leaks := []struct {
		name   string
		input  string
		secret string
	}{
		{"secret-ref-comma", "api_key=[SECRET_REF_0123456789abcdef],password=hunter22", "hunter22"},
		{"envvar-comma", "token=${API_TOKEN},password=myDbPass123", "myDbPass123"},
		{"redacted-secret-semi", "token=[REDACTED_SECRET];password=secret123", "secret123"},
		{"redacted-comma", "api_key=[REDACTED],password=hunter22", "hunter22"},
	}
	var unquoted SecretPattern
	for _, p := range DefaultPatterns() {
		if p.Name == "Unquoted Key Assignment" {
			unquoted = p
			break
		}
	}
	if unquoted.Regex == nil {
		t.Fatal("Unquoted Key Assignment pattern not found")
	}
	for _, tc := range leaks {
		matches := unquoted.Regex.FindAllStringSubmatch(tc.input, -1)
		if len(matches) != 2 {
			t.Errorf("%s: expected 2 separate assignment matches, got %d (%q)", tc.name, len(matches), tc.input)
		}
		got := ScrubString(tc.input, unquoted)
		if strings.Contains(got, tc.secret) {
			t.Errorf("%s: ScrubString(%q) leaked %q -> %q", tc.name, tc.input, tc.secret, got)
		}
	}

	safe := []string{
		"password=false,retries=3",
		"token=none,user=alice",
		"password=short,foo=bar",
	}
	for _, s := range safe {
		if HasSecret(s) {
			t.Errorf("false positive HasSecret(%q)", s)
		}
		if got := ScrubString(s); got != s {
			t.Errorf("false positive ScrubString(%q) -> %q", s, got)
		}
	}

	// Bracketed TokenMap and [REDACTED_SECRET] placeholders must remain intact without emitting "]]".
	placeholders := []string{
		"api_key=[REDACTED:DB_PASSWORD:0123456789abcdef:1]",
		"api_key=[REDACTED:DB_PASSWORD:OVERFLOW]",
		"token=[REDACTED_SECRET];password=false",
	}
	for _, p := range placeholders {
		got := ScrubString(p)
		if got != p || strings.Contains(got, "]]") {
			t.Errorf("placeholder corrupted by ScrubString(%q) -> %q", p, got)
		}
	}
	// Forged non-canonical [REDACTED_...]/[REDACTED:...] secrets MUST still be detected and scrubbed.
	forged := []struct {
		input  string
		secret string
	}{
		{"api_key=[REDACTED_myActualSecret123]", "myActualSecret123"},
		{"api_key=[REDACTED:myActualSecret123]", "myActualSecret123"},
	}
	for _, tc := range forged {
		if !HasSecret(tc.input) {
			t.Errorf("forged placeholder bypassed HasSecret(%q)", tc.input)
		}
		if got := ScrubString(tc.input); strings.Contains(got, tc.secret) {
			t.Errorf("forged placeholder leaked %q in ScrubString(%q) -> %q", tc.secret, tc.input, got)
		}
	}
}

func TestAdversarialUnquotedKeyAssignmentRedactedShortSuffix(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{"single-char", "api_key=[REDACTED]x", "x"},
		{"seven-char", "api_key=[REDACTED]pass123", "pass123"},
		{"at-prefix", "api_key=[REDACTED]@pw", "@pw"},
		{"comma-short", "api_key=[REDACTED]ab,SuperSecret", "ab"},
	}
	for _, tc := range cases {
		if !HasSecret(tc.input) {
			t.Errorf("%s: HasSecret returned false for %q", tc.name, tc.input)
		}
		got := ScrubString(tc.input)
		if strings.Contains(got, tc.secret) || strings.Contains(got, "]]") {
			t.Errorf("%s: ScrubString(%q) leaked %q or emitted ']]' -> %q", tc.name, tc.input, tc.secret, got)
		}
		if HasSecret(got) {
			t.Errorf("%s: ScrubString(%q) not idempotent -> %q", tc.name, tc.input, got)
		}
	}
}

func TestAdversarialDatabaseURIDelimitedList(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		input   string
		secrets []string
	}{
		{"comma", "postgres" + "://a:pass1@db1:5432,mysql" + "://b:s3cr3t@db2:3306", []string{"pass1", "s3cr3t"}},
		{"semicolon", "postgres" + "://a:pass1@db1:5432;redis" + "://b:s3cr3t@db2:6379", []string{"pass1", "s3cr3t"}},
		{"rparen", "postgres" + "://a:pass1@db1:5432),mysql" + "://b:s3cr3t@db2:3306", []string{"pass1", "s3cr3t"}},
		{"first-redacted", "postgres" + "://a:[REDACTED]@db1:5432;mysql" + "://b:s3cr3t@db2:3306", []string{"s3cr3t"}},
	}
	for _, tc := range cases {
		if !HasSecret(tc.input) {
			t.Errorf("%s: HasSecret returned false for %q", tc.name, tc.input)
		}
		got := ScrubString(tc.input)
		for _, sec := range tc.secrets {
			if strings.Contains(got, sec) {
				t.Errorf("%s: ScrubString(%q) leaked %q -> %q", tc.name, tc.input, sec, got)
			}
		}
		if HasSecret(got) {
			t.Errorf("%s: HasSecret still true after ScrubString(%q) -> %q", tc.name, tc.input, got)
		}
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
