package dsse_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/bonjoski/kit/dsse"
	"github.com/bonjoski/kit/integrity"
	"github.com/bonjoski/kit/pqc"
)

func TestPAEFormat(t *testing.T) {
	t.Parallel()
	got := string(dsse.ComputePAE("http://example.com/HelloWorld", []byte("hello world")))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got != want {
		t.Fatalf("ComputePAE = %q, want %q", got, want)
	}
}

func TestMLDSA87AndEd25519SignVerifyAndBLPRReceipt(t *testing.T) {
	t.Parallel()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	vk, err := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
	if err != nil {
		t.Fatalf("VerifyingKeyFromMLDSA87: %v", err)
	}

	digests := integrity.HashBytes([]byte("compiled-binary-payload"))
	stmt, err := dsse.NewBLPRStatement(
		[]dsse.ResourceDescriptor{
			{
				Name:   "mytool",
				Digest: digests.DigestMap(),
			},
		},
		dsse.BLPRPredicate{
			ReceiptID: "rcpt_01abcXYZ",
			Timestamp: time.Now().UTC(),
			Session: dsse.BLPRSessionLineage{
				SessionID:       "sess_01abcXYZ",
				ActorMode:       "sdlc",
				WorktreeHeadSHA: "dfe3836",
			},
			Producer: dsse.BLPRProducer{
				Tool:    "mytool",
				Version: "0.1.0",
				Stage:   "testing_validation",
			},
			Verdict: dsse.VerdictAllow,
			Proven:  true,
			Claims:  json.RawMessage(`{"tests_passed":true}`),
		},
	)
	if err != nil {
		t.Fatalf("NewBLPRStatement: %v", err)
	}

	env, err := dsse.SignStatementMLDSA87(stmt, priv, "")
	if err != nil {
		t.Fatalf("SignStatementMLDSA87: %v", err)
	}

	dir := t.TempDir()
	if wErr := dsse.WriteReceiptAtomic(dir, "rcpt.jsonl", env, 0o600); wErr != nil {
		t.Fatalf("WriteReceiptAtomic: %v", wErr)
	}

	gotStmt, verified, err := dsse.ReadAndVerifyReceipt(dir, "rcpt.jsonl", dsse.VerifyOptions{
		TrustedKeys: []pqc.VerifyingKey{vk},
		StrictCNSA2: true,
	})
	if err != nil {
		t.Fatalf("ReadAndVerifyReceipt: %v", err)
	}
	if verified.Algorithm != pqc.AlgMLDSA87 || verified.MatchedKeyID != vk.KeyID() {
		t.Fatalf("unexpected verified metadata: %+v", verified)
	}
	pred, err := dsse.ParseBLPRPredicate(gotStmt)
	if err != nil {
		t.Fatalf("ParseBLPRPredicate: %v", err)
	}
	if pred.ReceiptID != "rcpt_01abcXYZ" || pred.Verdict != dsse.VerdictAllow {
		t.Fatalf("unexpected BLPR predicate: %+v", pred)
	}

	// Ed25519 transition sign/verify works non-strict and fails closed strict.
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	edVK, err := pqc.VerifyingKeyFromEd25519(edPub)
	if err != nil {
		t.Fatalf("VerifyingKeyFromEd25519: %v", err)
	}
	edEnv, err := dsse.SignStatementEd25519(stmt, edPriv, "")
	if err != nil {
		t.Fatalf("SignStatementEd25519: %v", err)
	}
	if _, err := dsse.Verify(edEnv, dsse.VerifyOptions{TrustedKeys: []pqc.VerifyingKey{edVK}}); err != nil {
		t.Fatalf("non-strict Ed25519 Verify failed: %v", err)
	}
	if _, err := dsse.Verify(edEnv, dsse.VerifyOptions{TrustedKeys: []pqc.VerifyingKey{edVK}, StrictCNSA2: true}); !errors.Is(err, pqc.ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict, got %v", err)
	}
	_ = filepath.Join(dir, "rcpt.jsonl")
}
