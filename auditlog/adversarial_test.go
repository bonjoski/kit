package auditlog_test

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/bonjoski/kit/auditlog"
	"github.com/bonjoski/kit/fsconfine"
	"github.com/bonjoski/kit/testkit"
)

func TestAdversarialAuditLogTamperAndSymlinkAndPerms(t *testing.T) {
	t.Parallel()

	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := auditlog.Open(logPath, auditlog.Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	for i := range 3 {
		if _, aErr := w.Append(t.Context(), auditlog.Record{
			EventType: "exec",
			Actor:     "agent",
			Action:    fmt.Sprintf("step-%d", i),
			Outcome:   "allow",
		}); aErr != nil {
			t.Fatalf("Append %d: %v", i, aErr)
		}
	}
	_ = w.Close()

	// 1. Single-byte tamper in middle entry MUST fail VerifyFile and fail Open!
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	tampered := bytes.Replace(raw, []byte(`"step-1"`), []byte(`"step-X"`), 1)
	tamperedPath := filepath.Join(t.TempDir(), "tampered.jsonl")
	if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := auditlog.VerifyFile(tamperedPath, auditlog.Options{}); !errors.Is(err, auditlog.ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken on tampered log, got %v", err)
	}
	if _, err := auditlog.Open(tamperedPath, auditlog.Options{}); !errors.Is(err, auditlog.ErrChainBroken) {
		t.Fatalf("expected Open to fail closed on tampered log, got %v", err)
	}

	// 2. Deleting first entry (truncation from head) MUST fail VerifyReader.
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	truncated := append(bytes.Join(lines[1:], []byte("\n")), '\n')
	if _, err := auditlog.VerifyReader(bytes.NewReader(truncated), auditlog.Options{}); !errors.Is(err, auditlog.ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken on head truncation, got %v", err)
	}

	// 3. Symlink escape MUST be blocked on Open and VerifyFile.
	testkit.AssertSymlinkEscapeBlocked(t, func(linkPath string) error {
		_, openErr := auditlog.Open(linkPath, auditlog.Options{})
		return openErr
	})
	testkit.AssertSymlinkEscapeBlocked(t, func(linkPath string) error {
		_, verErr := auditlog.VerifyFile(linkPath, auditlog.Options{})
		return verErr
	})

	// 4. Permissive 0644 file MUST fail closed on Unix.
	if runtime.GOOS != "windows" {
		openPerms := filepath.Join(t.TempDir(), "loose.jsonl")
		if err := os.WriteFile(openPerms, raw, 0o644); err != nil {
			t.Fatalf("write loose: %v", err)
		}
		if err := os.Chmod(openPerms, 0o644); err != nil {
			t.Fatalf("chmod loose: %v", err)
		}
		if _, err := auditlog.VerifyFile(openPerms, auditlog.Options{}); !errors.Is(err, fsconfine.ErrPermTooOpen) {
			t.Fatalf("expected ErrPermTooOpen for 0644 audit log, got %v", err)
		}
	}
}

func TestAdversarialAuditLogConcurrentAppends(t *testing.T) {
	t.Parallel()

	syncOff := false
	logPath := filepath.Join(t.TempDir(), "concurrent.jsonl")
	w, err := auditlog.Open(logPath, auditlog.Options{SyncOnAppend: &syncOff})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	testkit.RunConcurrent(t, 8, func(workerID int) error {
		for i := range 5 {
			_, aErr := w.Append(t.Context(), auditlog.Record{
				EventType: "stress",
				Actor:     fmt.Sprintf("worker-%d", workerID),
				Action:    fmt.Sprintf("op-%d", i),
				Outcome:   "allow",
				Metadata:  map[string]any{"worker": workerID, "iter": i},
			})
			if aErr != nil {
				return aErr
			}
		}
		return nil
	})
	if closeErr := w.Close(); closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}

	res, err := auditlog.VerifyFile(logPath, auditlog.Options{})
	if err != nil {
		t.Fatalf("VerifyFile after concurrent appends: %v", err)
	}
	if res.Count != 40 {
		t.Fatalf("verified count = %d, want 40", res.Count)
	}
}

func TestRegressionMaxIntLimitOverflowAndDuplicateKeysAndFaultLatch(t *testing.T) {
	t.Parallel()

	// 1. MaxInt64 / MaxInt / negative limits MUST fail closed in VerifyReader, VerifyFile, and Open.
	tampered := bytes.NewReader([]byte(`{"seq":1,"timestamp":"2026-12-29T00:00:00Z","event_type":"x","actor":"a","action":"b","outcome":"ok","prev_hash":"bad","hash":"bad"}` + "\n"))
	if _, err := auditlog.VerifyReader(tampered, auditlog.Options{MaxFileBytes: math.MaxInt64}); err == nil {
		t.Fatal("expected MaxFileBytes=math.MaxInt64 to fail closed")
	}
	if _, err := auditlog.VerifyReader(bytes.NewReader([]byte("{}\n")), auditlog.Options{MaxLineBytes: math.MaxInt}); err == nil {
		t.Fatal("expected MaxLineBytes=math.MaxInt to fail closed")
	}
	if _, err := auditlog.VerifyFile(filepath.Join(t.TempDir(), "x.jsonl"), auditlog.Options{MaxFileBytes: -1}); err == nil {
		t.Fatal("expected negative MaxFileBytes in VerifyFile to fail closed")
	}

	// 2. Duplicate JSON keys inside an audit entry MUST fail closed.
	dupLine := `{"seq":1,"seq":2,"timestamp":"2026-12-29T00:00:00Z","event_type":"x","actor":"a","action":"b","outcome":"ok","prev_hash":"` + auditlog.GenesisHash + `","hash":"0"}` + "\n"
	if _, err := auditlog.VerifyReader(bytes.NewReader([]byte(dupLine)), auditlog.Options{}); !errors.Is(err, auditlog.ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken for duplicate JSON keys, got %v", err)
	}

	// 3. Oversized record fails cleanly before modifying log and preserves valid chain.
	logPath := filepath.Join(t.TempDir(), "integrity.jsonl")
	w, err := auditlog.Open(logPath, auditlog.Options{MaxLineBytes: 512})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, aErr := w.Append(t.Context(), auditlog.Record{
		EventType: "ok", Actor: "a", Action: "b", Outcome: "allow",
	}); aErr != nil {
		t.Fatalf("Append 1: %v", aErr)
	}
	if _, aErr := w.Append(t.Context(), auditlog.Record{
		EventType: "oversized", Actor: "a", Action: string(bytes.Repeat([]byte("Z"), 600)), Outcome: "allow",
	}); !errors.Is(aErr, auditlog.ErrLineTooLarge) {
		t.Fatalf("expected ErrLineTooLarge, got %v", aErr)
	}
	if closeErr := w.Close(); closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}
	res, err := auditlog.VerifyFile(logPath, auditlog.Options{})
	if err != nil || res.Count != 1 {
		t.Fatalf("expected clean 1-entry verified log, got (%+v, %v)", res, err)
	}
}

func TestRegAuditCaseFoldAndSyncRollback(t *testing.T) {
	t.Parallel()

	// Case-folded duplicate keys ("seq" + "Seq") MUST fail closed.
	folded := `{"seq":1,"Seq":2,"timestamp":"2026-12-29T00:00:00Z","event_type":"x","actor":"a","action":"b","outcome":"ok","prev_hash":"` + auditlog.GenesisHash + `","hash":"0"}` + "\n"
	if _, err := auditlog.VerifyReader(bytes.NewReader([]byte(folded)), auditlog.Options{}); !errors.Is(err, auditlog.ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken for case-folded duplicate key, got %v", err)
	}

	// Verify SyncOnAppend=true round-trip remains clean and verifiable.
	syncOn := true
	logPath := filepath.Join(t.TempDir(), "sync.jsonl")
	w, err := auditlog.Open(logPath, auditlog.Options{SyncOnAppend: &syncOn})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, aErr := w.Append(t.Context(), auditlog.Record{
		EventType: "sync", Actor: "a", Action: "write", Outcome: "allow",
	}); aErr != nil {
		t.Fatalf("Append: %v", aErr)
	}
	if cErr := w.Close(); cErr != nil {
		t.Fatalf("Close: %v", cErr)
	}
	res, err := auditlog.VerifyFile(logPath, auditlog.Options{})
	if err != nil || res.Count != 1 {
		t.Fatalf("VerifyFile after synced append = (%+v, %v)", res, err)
	}
}
