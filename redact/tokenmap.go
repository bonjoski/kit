package redact

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// DefaultMaxTokenMapEntries caps stored secret mappings to prevent unbounded growth.
const DefaultMaxTokenMapEntries = 10000

// TokenMap maps sensitive values to opaque per-instance placeholders
// ([REDACTED:<CATEGORY>:<NONCE>:<N>]) and supports restoring placeholders back to
// originals. Safe for concurrent use.
type TokenMap struct {
	mu          sync.RWMutex
	nonce       string
	maxEntries  int
	bySecret    map[string]string
	byToken     map[string]string
	countsByCat map[string]int
}

// NewTokenMap returns an initialized TokenMap with a random per-instance nonce
// and DefaultMaxTokenMapEntries capacity.
func NewTokenMap() *TokenMap {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		// Fall back to zero only if OS CSPRNG fails catastrophically; callers should check environment health.
		clear(raw[:])
	}
	return &TokenMap{
		nonce:       hex.EncodeToString(raw[:]),
		maxEntries:  DefaultMaxTokenMapEntries,
		bySecret:    make(map[string]string),
		byToken:     make(map[string]string),
		countsByCat: make(map[string]int),
	}
}

// Redact returns a deterministic placeholder for secret under category.
// Empty secrets are returned unchanged. When capacity is reached, a non-restorable
// overflow placeholder is returned so the secret is never leaked or retained unboundedly.
func (tm *TokenMap) Redact(secret, category string) string {
	if secret == "" {
		return ""
	}
	cat := sanitizeCategory(category)
	tm.mu.Lock()
	defer tm.mu.Unlock()

	if tok, ok := tm.bySecret[secret]; ok {
		return tok
	}
	if len(tm.bySecret) >= tm.maxEntries {
		return fmt.Sprintf("[REDACTED:%s:OVERFLOW]", cat)
	}
	tm.countsByCat[cat]++
	tok := fmt.Sprintf("[REDACTED:%s:%s:%d]", cat, tm.nonce, tm.countsByCat[cat])
	tm.bySecret[secret] = tok
	tm.byToken[tok] = secret
	return tok
}

// Restore replaces known placeholders in text with their original secret values.
func (tm *TokenMap) Restore(text string) string {
	if text == "" {
		return ""
	}
	tm.mu.RLock()
	if len(tm.byToken) == 0 {
		tm.mu.RUnlock()
		return text
	}
	tokens := make([]string, 0, len(tm.byToken))
	pairs := make(map[string]string, len(tm.byToken))
	for tok, secret := range tm.byToken {
		tokens = append(tokens, tok)
		pairs[tok] = secret
	}
	tm.mu.RUnlock()

	sort.Slice(tokens, func(i, j int) bool {
		if len(tokens[i]) != len(tokens[j]) {
			return len(tokens[i]) > len(tokens[j])
		}
		return tokens[i] < tokens[j]
	})
	oldnew := make([]string, 0, len(tokens)*2)
	for _, tok := range tokens {
		oldnew = append(oldnew, tok, pairs[tok])
	}
	return strings.NewReplacer(oldnew...).Replace(text)
}

// Reset clears all stored mappings and counters.
func (tm *TokenMap) Reset() {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	clear(tm.bySecret)
	clear(tm.byToken)
	clear(tm.countsByCat)
}

func sanitizeCategory(cat string) string {
	upper := strings.ToUpper(strings.TrimSpace(cat))
	if upper == "" {
		return "SECRET"
	}
	var b strings.Builder
	for _, r := range upper {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
