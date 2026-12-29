package dsse_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"math"
	"path/filepath"
	"testing"

	"github.com/bonjoski/kit/dsse"
	"github.com/bonjoski/kit/pqc"
	"github.com/bonjoski/kit/testkit"
)

func TestAdversarialDSSESmugglingAndDowngradeAndSymlink(t *testing.T) {
	t.Parallel()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	vk, _ := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())

	env, err := dsse.SignMLDSA87(dsse.PayloadTypeInToto, []byte(`{"ok":true}`), priv, "spiffe://example.local/session/sess_1")
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	jsonl, err := env.MarshalJSONL()
	if err != nil {
		t.Fatalf("MarshalJSONL: %v", err)
	}

	// Multi-line JSONL smuggling MUST fail closed.
	smuggled := append(append([]byte(nil), jsonl...), jsonl...)
	if _, err := dsse.VerifyJSON(smuggled, dsse.VerifyOptions{TrustedKeys: []pqc.VerifyingKey{vk}}); !errors.Is(err, dsse.ErrMultipleLines) {
		t.Fatalf("expected ErrMultipleLines, got %v", err)
	}

	// PayloadType substitution attack MUST fail PAE verification.
	tampered := *env
	tampered.PayloadType = "application/json"
	if _, err := dsse.Verify(&tampered, dsse.VerifyOptions{TrustedKeys: []pqc.VerifyingKey{vk}}); !errors.Is(err, dsse.ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed on payloadType swap, got %v", err)
	}

	// Payload tampering MUST fail verification.
	tamperedPayload := *env
	tamperedPayload.Payload = base64.StdEncoding.EncodeToString([]byte(`{"ok":false}`))
	if _, err := dsse.Verify(&tamperedPayload, dsse.VerifyOptions{TrustedKeys: []pqc.VerifyingKey{vk}}); !errors.Is(err, dsse.ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed on payload tamper, got %v", err)
	}

	// Signature amplification (>MaxSignatures) MUST fail closed.
	flood := *env
	flood.Signatures = make([]dsse.Signature, dsse.DefaultMaxSignatures+1)
	for i := range flood.Signatures {
		flood.Signatures[i] = env.Signatures[0]
	}
	if _, err := dsse.Verify(&flood, dsse.VerifyOptions{TrustedKeys: []pqc.VerifyingKey{vk}}); !errors.Is(err, dsse.ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for >MaxSignatures, got %v", err)
	}

	// Unknown JSON field injection in envelope MUST fail closed.
	unknownField := bytes.Replace(jsonl, []byte(`"payloadType"`), []byte(`"evil":true,"payloadType"`), 1)
	if _, err := dsse.VerifyJSON(unknownField, dsse.VerifyOptions{TrustedKeys: []pqc.VerifyingKey{vk}}); !errors.Is(err, dsse.ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for unknown JSON field, got %v", err)
	}

	// RequiredKeyID mismatch MUST fail closed against cryptographic pub.KeyID().
	if _, err := dsse.Verify(env, dsse.VerifyOptions{
		TrustedKeys:   []pqc.VerifyingKey{vk},
		RequiredKeyID: "spiffe://example.local/session/sess_other",
	}); !errors.Is(err, dsse.ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed on keyID mismatch, got %v", err)
	}

	// Symlink escape on WriteReceiptAtomic and ReadAndVerifyReceipt MUST be blocked.
	testkit.AssertSymlinkEscapeBlocked(t, func(linkPath string) error {
		return dsse.WriteReceiptAtomic(filepath.Dir(linkPath), filepath.Base(linkPath), env, 0o600)
	})
	testkit.AssertSymlinkEscapeBlocked(t, func(linkPath string) error {
		_, _, rErr := dsse.ReadAndVerifyReceipt(filepath.Dir(linkPath), filepath.Base(linkPath), dsse.VerifyOptions{
			TrustedKeys: []pqc.VerifyingKey{vk},
		})
		return rErr
	})
}

func TestRegressionKeyIDSpoofingBlocked(t *testing.T) {
	t.Parallel()

	privA, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87 A: %v", err)
	}
	privB, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87 B: %v", err)
	}
	vkA, _ := pqc.VerifyingKeyFromMLDSA87(privA.PublicKey())
	vkB, _ := pqc.VerifyingKeyFromMLDSA87(privB.PublicKey())

	// Sign with keyB, spoof entry.KeyID = keyA.KeyID() — MUST be rejected when RequiredKeyID == keyA.KeyID().
	spoofedEnv, err := dsse.SignMLDSA87(dsse.PayloadTypeInToto, []byte(`{"spoof":true}`), privB, vkA.KeyID())
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	if _, vErr := dsse.Verify(spoofedEnv, dsse.VerifyOptions{
		TrustedKeys:   []pqc.VerifyingKey{vkA, vkB},
		RequiredKeyID: vkA.KeyID(),
	}); !errors.Is(vErr, dsse.ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed on spoofed RequiredKeyID, got %v", vErr)
	}

	// TrustedKeysByID also blocks keyB spoofing keyA's symbolic SPIFFE ID.
	spiffeEnv, err := dsse.SignMLDSA87(dsse.PayloadTypeInToto, []byte(`{"spoof":true}`), privB, "spiffe://example.local/keyA")
	if err != nil {
		t.Fatalf("SignMLDSA87 spiffe: %v", err)
	}
	if _, vErr := dsse.Verify(spiffeEnv, dsse.VerifyOptions{
		TrustedKeysByID: map[string]pqc.VerifyingKey{
			"spiffe://example.local/keyA": vkA,
			"spiffe://example.local/keyB": vkB,
		},
		RequiredKeyID: "spiffe://example.local/keyA",
	}); !errors.Is(vErr, dsse.ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed on TrustedKeysByID spoof, got %v", vErr)
	}

	// Legitimate keyA with RequiredKeyID == vkA.KeyID() succeeds.
	validEnv, err := dsse.SignMLDSA87(dsse.PayloadTypeInToto, []byte(`{"ok":true}`), privA, vkA.KeyID())
	if err != nil {
		t.Fatalf("SignMLDSA87 valid: %v", err)
	}
	if got, vErr := dsse.Verify(validEnv, dsse.VerifyOptions{
		TrustedKeys:   []pqc.VerifyingKey{vkA, vkB},
		RequiredKeyID: vkA.KeyID(),
	}); vErr != nil || got.MatchedKeyID != vkA.KeyID() {
		t.Fatalf("expected valid keyA verification, got (%+v, %v)", got, vErr)
	}
}

func TestRegressionDuplicateJSONKeysRejected(t *testing.T) {
	t.Parallel()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	vk, _ := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())

	dupEnvelope := []byte(`{"payloadType":"a","payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"sig":"AA=="}]}`)
	if _, vErr := dsse.VerifyJSON(dupEnvelope, dsse.VerifyOptions{TrustedKeys: []pqc.VerifyingKey{vk}}); !errors.Is(vErr, dsse.ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for duplicate JSON keys, got %v", vErr)
	}

	dupStmt := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"sha256":"` + string(bytes.Repeat([]byte("a"), 64)) + `","sha256":"` + string(bytes.Repeat([]byte("b"), 64)) + `"}}],"predicateType":"x","predicate":{}}`)
	if _, pErr := dsse.ParseStatement(dupStmt); pErr == nil {
		t.Fatal("expected ParseStatement to reject duplicate nested digest keys")
	}
}

func TestRegressionPreDecodeBase64SizeCaps(t *testing.T) {
	t.Parallel()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	vk, _ := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())

	oversizedPayload := &dsse.Envelope{
		PayloadType: dsse.PayloadTypeInToto,
		Payload:     string(bytes.Repeat([]byte("A"), 2048)),
		Signatures:  []dsse.Signature{{Sig: "AAAA"}},
	}
	if _, vErr := dsse.Verify(oversizedPayload, dsse.VerifyOptions{
		TrustedKeys:      []pqc.VerifyingKey{vk},
		MaxEnvelopeBytes: 64,
	}); !errors.Is(vErr, dsse.ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for pre-decode oversized payload, got %v", vErr)
	}

	oversizedSig := &dsse.Envelope{
		PayloadType: dsse.PayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString([]byte(`{"ok":true}`)),
		Signatures:  []dsse.Signature{{Sig: string(bytes.Repeat([]byte("A"), 16384))}},
	}
	if _, vErr := dsse.Verify(oversizedSig, dsse.VerifyOptions{
		TrustedKeys: []pqc.VerifyingKey{vk},
	}); !errors.Is(vErr, dsse.ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed for oversized base64 signature, got %v", vErr)
	}
}

func TestRegDSSETrustedMapNoFallback(t *testing.T) {
	t.Parallel()

	privA, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87 A: %v", err)
	}
	privB, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87 B: %v", err)
	}
	vkA, _ := pqc.VerifyingKeyFromMLDSA87(privA.PublicKey())
	vkB, _ := pqc.VerifyingKeyFromMLDSA87(privB.PublicKey())

	// Even when TrustedKeys also contains vkB and RequiredKeyID is empty,
	// setting TrustedKeysByID MUST NOT fall through to TrustedKeys when keyA fails.
	spoofed, err := dsse.SignMLDSA87(dsse.PayloadTypeInToto, []byte(`{"x":1}`), privB, "spiffe://example.local/keyA")
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	if _, vErr := dsse.Verify(spoofed, dsse.VerifyOptions{
		TrustedKeys:     []pqc.VerifyingKey{vkA, vkB},
		TrustedKeysByID: map[string]pqc.VerifyingKey{"spiffe://example.local/keyA": vkA},
	}); !errors.Is(vErr, dsse.ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed without fallback to TrustedKeys, got %v", vErr)
	}
}

func TestRegDSSECaseFoldAndMaxBytes(t *testing.T) {
	t.Parallel()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	vk, _ := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())

	// Case-folded duplicate JSON keys MUST be rejected.
	folded := []byte(`{"payloadType":"bad","PayloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"sig":"AA=="}]}`)
	if _, vErr := dsse.VerifyJSON(folded, dsse.VerifyOptions{TrustedKeys: []pqc.VerifyingKey{vk}}); !errors.Is(vErr, dsse.ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for case-folded duplicate key, got %v", vErr)
	}

	// Overflowing or negative MaxEnvelopeBytes MUST fail closed.
	env, _ := dsse.SignMLDSA87(dsse.PayloadTypeInToto, []byte(`{"ok":true}`), priv, "")
	if _, vErr := dsse.Verify(env, dsse.VerifyOptions{
		TrustedKeys:      []pqc.VerifyingKey{vk},
		MaxEnvelopeBytes: math.MaxInt,
	}); !errors.Is(vErr, dsse.ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for MaxEnvelopeBytes=MaxInt, got %v", vErr)
	}
	if _, vErr := dsse.Verify(env, dsse.VerifyOptions{
		TrustedKeys:      []pqc.VerifyingKey{vk},
		MaxEnvelopeBytes: -1,
	}); !errors.Is(vErr, dsse.ErrInvalidEnvelope) {
		t.Fatalf("expected ErrInvalidEnvelope for negative MaxEnvelopeBytes, got %v", vErr)
	}
}
