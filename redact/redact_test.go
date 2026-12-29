package redact

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestSecretRedaction(t *testing.T) {
	t.Parallel()
	const raw = "super-secret-value-998877"
	s := NewSecret(raw)
	if s.Reveal() != raw || s.IsEmpty() {
		t.Fatal("unexpected Reveal/IsEmpty")
	}
	if got := fmt.Sprintf("%s %v %#v", s, s, s); strings.Contains(got, raw) {
		t.Fatalf("fmt leaked secret: %q", got)
	}
	if got := s.LogValue(); got.Kind() != slog.KindString || got.String() != redactedPlaceholder {
		t.Fatalf("unexpected LogValue: %v", got)
	}
	tb, err := s.MarshalText()
	if err != nil || string(tb) != redactedPlaceholder {
		t.Fatalf("unexpected MarshalText: %q %v", tb, err)
	}
	jb, err := json.Marshal(struct {
		Token Secret[string] `json:"token"`
		Key   Secret[[]byte] `json:"key"`
	}{Token: s, Key: NewSecret([]byte(raw))})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(jb), raw) || string(jb) != `{"token":"[REDACTED]","key":"[REDACTED]"}` {
		t.Fatalf("unexpected JSON: %s", jb)
	}
	if !NewSecret("").IsEmpty() {
		t.Fatal("expected empty secret")
	}
}

func TestZeroBytesAndEntropy(t *testing.T) {
	t.Parallel()
	buf := []byte("top-secret-key-bytes")
	ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte %d not zeroed: %d", i, b)
		}
	}
	ZeroBytes(nil)

	if got := ShannonEntropy(""); got != 0 {
		t.Fatalf("empty entropy = %f, want 0", got)
	}
	if got := ShannonEntropy("aaaa"); got != 0 {
		t.Fatalf("constant entropy = %f, want 0", got)
	}
	if got := ShannonEntropy("abcd"); got < 1.99 || got > 2.01 {
		t.Fatalf("uniform 4-char entropy = %f, want 2.0", got)
	}
}

func TestTokenMapRoundTrip(t *testing.T) {
	t.Parallel()
	tm := NewTokenMap()
	tok1 := tm.Redact("alpha-secret", "api key")
	tok2 := tm.Redact("alpha-secret", "api key")
	tok3 := tm.Redact("beta-secret", "")
	if tok1 != tok2 || !strings.HasPrefix(tok1, "[REDACTED:API_KEY:") || !strings.HasSuffix(tok1, ":1]") {
		t.Fatalf("unexpected tokens: %q %q", tok1, tok2)
	}
	if !strings.HasPrefix(tok3, "[REDACTED:SECRET:") || !strings.HasSuffix(tok3, ":1]") {
		t.Fatalf("unexpected default category token: %q", tok3)
	}
	restored := tm.Restore("a=" + tok1 + " b=" + tok3)
	if restored != "a=alpha-secret b=beta-secret" {
		t.Fatalf("unexpected restore: %q", restored)
	}
	tm.Reset()
	if got := tm.Restore(tok1); got != tok1 {
		t.Fatalf("expected no restore after Reset, got %q", got)
	}
}
