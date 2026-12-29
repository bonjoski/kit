package auditlog_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/bonjoski/kit/auditlog"
)

func TestAuditLogAppendReopenAndVerify(t *testing.T) {
	t.Parallel()

	logPath := filepath.Join(t.TempDir(), "state", "audit.jsonl")
	w, err := auditlog.Open(logPath, auditlog.Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	e1, err := w.Append(t.Context(), auditlog.Record{
		Timestamp: time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC),
		EventType: "auth",
		Actor:     "spiffe://example.local/worker",
		Action:    "token.issue",
		Resource:  "secret/db",
		Outcome:   "allow",
		Metadata: map[string]any{
			"ttl_sec": 300,
			"nested":  map[string]any{"b": 2, "a": 1},
		},
	})
	if err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	if e1.Seq != 1 || e1.PrevHash != auditlog.GenesisHash || len(e1.Hash) != 128 {
		t.Fatalf("unexpected entry 1: %+v", e1)
	}

	e2, err := w.Append(t.Context(), auditlog.Record{
		EventType: "auth",
		Actor:     "spiffe://example.local/worker",
		Action:    "token.revoke",
		Outcome:   "allow",
	})
	if err != nil {
		t.Fatalf("Append 2: %v", err)
	}
	if e2.Seq != 2 || e2.PrevHash != e1.Hash {
		t.Fatalf("unexpected chain link on entry 2: %+v", e2)
	}
	if closeErr := w.Close(); closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}

	// Re-open existing log and append entry 3.
	w2, err := auditlog.Open(logPath, auditlog.Options{})
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	e3, err := w2.Append(t.Context(), auditlog.Record{
		EventType: "policy",
		Actor:     "operator",
		Action:    "reload",
		Outcome:   "allow",
	})
	if err != nil {
		t.Fatalf("Append 3: %v", err)
	}
	if e3.Seq != 3 || e3.PrevHash != e2.Hash {
		t.Fatalf("unexpected entry 3: %+v", e3)
	}
	if closeErr := w2.Close(); closeErr != nil {
		t.Fatalf("Close 2: %v", closeErr)
	}

	res, err := auditlog.VerifyFile(logPath, auditlog.Options{})
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if res.Count != 3 || res.LastSeq != 3 || res.LastHash != e3.Hash {
		t.Fatalf("unexpected VerifyResult: %+v", res)
	}
}
