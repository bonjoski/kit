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
