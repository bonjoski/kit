package redact

import (
	"fmt"
	"strings"
	"testing"
)

func TestTokenMapRestoreRejectsGuessedSequentialPlaceholder(t *testing.T) {
	t.Parallel()
	tm := NewTokenMap()
	_ = tm.Redact("sk-live-secret", "API_KEY")
	guessed := "echo [REDACTED:API_KEY:1]"
	if got := tm.Restore(guessed); got != guessed {
		t.Fatalf("Restore substituted guessed placeholder: got %q", got)
	}
}

func TestTokenMapCapacityBound(t *testing.T) {
	t.Parallel()
	tm := NewTokenMap()
	var overflowTok string
	for i := range DefaultMaxTokenMapEntries + 5 {
		tok := tm.Redact(fmt.Sprintf("secret-%d", i), "KEY")
		if i == DefaultMaxTokenMapEntries {
			overflowTok = tok
		}
	}
	if overflowTok != "[REDACTED:KEY:OVERFLOW]" {
		t.Fatalf("expected overflow placeholder, got %q", overflowTok)
	}
	if got := tm.Restore(overflowTok); strings.Contains(got, "secret-") {
		t.Fatalf("overflow placeholder must not restore: %q", got)
	}
}

func TestDefaultPatternsReturnsCopy(t *testing.T) {
	t.Parallel()
	p := DefaultPatterns()
	if len(p) == 0 {
		t.Fatal("expected non-empty default patterns")
	}
	p[0].Name = "MUTATED"
	if DefaultPatterns()[0].Name == "MUTATED" {
		t.Fatal("DefaultPatterns leaked mutable backing slice")
	}
}
