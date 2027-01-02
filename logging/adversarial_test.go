package logging

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/kit/redact"
)

func TestAdversarialStdioMCPLoggerNeverWritesStdout(t *testing.T) {
	origOut := os.Stdout
	origErr := os.Stderr
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = outW
	os.Stderr = errW
	defer func() {
		os.Stdout = origOut
		os.Stderr = origErr
	}()

	l := NewStdioMCPLogger(slog.LevelInfo)
	secret := "sk-proj-1234567890abcdefghijklmnop"
	l.Info("mcp event "+secret, "token", redact.NewSecret(secret))

	_ = outW.Close()
	_ = errW.Close()
	stdoutBytes, _ := io.ReadAll(outR)
	stderrBytes, _ := io.ReadAll(errR)
	_ = outR.Close()
	_ = errR.Close()

	if len(stdoutBytes) != 0 {
		t.Fatalf("NewStdioMCPLogger polluted stdout: %q", stdoutBytes)
	}
	if !strings.Contains(string(stderrBytes), "mcp event") {
		t.Fatalf("expected log line on stderr, got %q", stderrBytes)
	}
	if strings.Contains(string(stderrBytes), secret) {
		t.Fatalf("stderr leaked secret: %q", stderrBytes)
	}
}

func TestAdversarialRedactingHandlerNestedAndWithAttrs(t *testing.T) {
	t.Parallel()
	const secret = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234"
	var buf bytes.Buffer
	l := NewLogger(Config{Format: "json", Level: slog.LevelInfo, Writer: &buf})
	l = l.With("auth", "Bearer "+secret).WithGroup("nested")
	l.Info("call with "+secret,
		"raw", secret,
		"wrapped", redact.NewSecret(secret),
		slog.Group("deep", slog.String("pat", secret)),
	)
	out := buf.String()
	if strings.Contains(out, secret) {
		t.Fatalf("log output leaked secret: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in output: %s", out)
	}
}

func TestAdversarialConcurrentLoggingRace(t *testing.T) {
	t.Parallel()
	var buf syncBuffer
	l := NewLogger(Config{Format: "json", Level: slog.LevelInfo, Writer: &buf})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 25 {
				l.Info("msg", "worker", id, "iter", j, "tok", redact.NewSecret("sk-proj-1234567890abcdefghijklmnop"))
			}
		}(i)
	}
	wg.Wait()
	if strings.Contains(buf.String(), "sk-proj-1234567890") {
		t.Fatal("leaked secret under concurrency")
	}
}

func TestAdversarialRedactingHandlerScrubsErrorAndAnyValues(t *testing.T) {
	t.Parallel()
	const uriSecret = "S3cr3tP4ss!"
	const pat = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234"
	var buf bytes.Buffer
	l := NewStdioMCPLogger(slog.LevelInfo)
	_ = l
	l = NewLogger(Config{Format: "json", Level: slog.LevelInfo, Writer: &buf})
	l.WithGroup("grp_"+pat).Error("connect failed",
		"err", errors.New("postgres://admin:"+uriSecret+"@db.local:5432/app"),
		"raw_bytes", []byte(pat),
		"slice", []string{pat},
		"any_slice", []any{errors.New(pat)},
		"map_any", map[string]any{"k_" + pat: pat},
		"map_str", map[string]string{"s": pat},
		"key_"+pat, "ok",
		"stringer", testStringer(pat),
		"struct", struct{ Tok string }{Tok: pat},
	)
	out := buf.String()
	for _, secret := range []string{uriSecret, pat} {
		if strings.Contains(out, secret) {
			t.Fatalf("output leaked %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in output: %s", out)
	}
}

func TestAdversarialDefaultConfigAndCustomPatternPreserveRedaction(t *testing.T) {
	t.Parallel()
	const pat = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234"
	var buf bytes.Buffer
	l := NewLogger(Config{Writer: &buf})
	l.Info("k", "tok", pat)
	if strings.Contains(buf.String(), pat) {
		t.Fatalf("default Config failed to redact: %s", buf.String())
	}

	buf.Reset()
	custom := redact.SecretPattern{Name: "Custom", Regex: regexp.MustCompile(`CUSTOM_[0-9]+`)}
	hl := slog.New(NewRedactingHandler(slog.NewJSONHandler(&buf, nil), custom))
	hl.Info("both", "pat", pat, "custom", "CUSTOM_12345")
	if strings.Contains(buf.String(), pat) || strings.Contains(buf.String(), "CUSTOM_12345") {
		t.Fatalf("custom pattern disabled builtin redaction: %s", buf.String())
	}
}

func TestAdversarialParseFormatAndLevel(t *testing.T) {
	t.Parallel()

	badFormats := []string{"", "   ", "\t\n", "yaml", "plain", "json\x00", "json\u200b", "text\njson", "json\x1b[31m"}
	for _, raw := range badFormats {
		got, err := ParseFormat(raw)
		if !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("ParseFormat(%q) = (%q, %v), want ErrInvalidFormat", raw, got, err)
		}
		if got != "" {
			t.Fatalf("ParseFormat(%q) returned non-empty format %q on error", raw, got)
		}
		if strings.ContainsAny(err.Error(), "\x00\x1b\n\r") {
			t.Fatalf("ParseFormat(%q) error contains raw control byte: %q", raw, err.Error())
		}
	}

	badLevels := []string{
		"", "   ", "\t\n",
		"warning", "trace", "fatal",
		"info+4", "INFO+4", "error+999", "0", "-4",
		"info\x00", "info\u200b", "info\x1b[31m", "warn\nerror",
	}
	for _, raw := range badLevels {
		got, err := ParseLevel(raw)
		if !errors.Is(err, ErrInvalidLevel) {
			t.Fatalf("ParseLevel(%q) = (%v, %v), want ErrInvalidLevel", raw, got, err)
		}
		if got != slog.LevelInfo {
			t.Fatalf("ParseLevel(%q) returned %v on error, want slog.LevelInfo fallback", raw, got)
		}
		if strings.ContainsAny(err.Error(), "\x00\x1b\n\r") {
			t.Fatalf("ParseLevel(%q) error contains raw control byte: %q", raw, err.Error())
		}
	}

	secrets := []struct {
		raw    string
		leaked string
	}{
		{"ghp_1234567890abcdefghijklmnopqrstuvwxyz1234", "1234567890abcdef"},
		{"sk-proj-1234567890abcdefghijklmnop", "1234567890abcdef"},
		// >256B secrets whose trailing delimiters would be lost if truncated before ScrubString.
		{"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ" + strings.Repeat("e", 217) + ".sig12345678", "eyJhbGci"},
		{`api_key="` + strings.Repeat("A", 300) + `"`, "AAAAAAAAAAAAAAAA"},
		{"postgres://admin:" + strings.Repeat("p", 260) + "@db.local:5432/app", "pppppppppppppppp"},
	}
	for _, tc := range secrets {
		_, fmtErr := ParseFormat(tc.raw)
		if !errors.Is(fmtErr, ErrInvalidFormat) || strings.Contains(fmtErr.Error(), tc.leaked) || !strings.Contains(fmtErr.Error(), "[REDACTED]") {
			t.Fatalf("ParseFormat failed to redact secret: %v", fmtErr)
		}
		_, lvlErr := ParseLevel(tc.raw)
		if !errors.Is(lvlErr, ErrInvalidLevel) || strings.Contains(lvlErr.Error(), tc.leaked) || !strings.Contains(lvlErr.Error(), "[REDACTED]") {
			t.Fatalf("ParseLevel failed to redact secret: %v", lvlErr)
		}
	}

	// >maxErrorScanBytes input with a secret prefix must never leak its prefix.
	oversizedJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ" + strings.Repeat("e", 5000) + ".sig12345678"
	_, ovErr := ParseFormat(oversizedJWT)
	if !errors.Is(ovErr, ErrInvalidFormat) || strings.Contains(ovErr.Error(), "eyJhbGci") || !strings.Contains(ovErr.Error(), "[TRUNCATED:") {
		t.Fatalf("ParseFormat oversized JWT leaked prefix or missed truncation marker: %v", ovErr)
	}

	huge := strings.Repeat("a", 1<<20)
	_, fmtHugeErr := ParseFormat(huge)
	if !errors.Is(fmtHugeErr, ErrInvalidFormat) || len(fmtHugeErr.Error()) >= 256 || !strings.Contains(fmtHugeErr.Error(), "[TRUNCATED:") {
		t.Fatalf("ParseFormat oversized error not bounded properly (len=%d): %v", len(fmtHugeErr.Error()), fmtHugeErr)
	}
	_, lvlHugeErr := ParseLevel(huge)
	if !errors.Is(lvlHugeErr, ErrInvalidLevel) || len(lvlHugeErr.Error()) >= 256 || !strings.Contains(lvlHugeErr.Error(), "[TRUNCATED:") {
		t.Fatalf("ParseLevel oversized error not bounded properly (len=%d): %v", len(lvlHugeErr.Error()), lvlHugeErr)
	}

	// Ensure multi-byte UTF-8 boundary truncation produces valid UTF-8.
	multi := strings.Repeat("é", 400)
	_, utfErr := ParseFormat(multi)
	if !errors.Is(utfErr, ErrInvalidFormat) || strings.Contains(utfErr.Error(), `\xff`) || !strings.Contains(utfErr.Error(), `..."`) {
		t.Fatalf("ParseFormat UTF-8 truncation malformed: %v", utfErr)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				_, _ = ParseFormat("json")
				_, _ = ParseFormat("sk-proj-1234567890abcdefghijklmnop")
				_, _ = ParseLevel("warn")
				_, _ = ParseLevel("info+4")
			}
		}()
	}
	wg.Wait()
}

type testStringer string

func (s testStringer) String() string { return string(s) }

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
