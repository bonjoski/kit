package pqc_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/bonjoski/kit/pqc"
	"github.com/bonjoski/kit/testkit"
)

func TestAdversarialSignatureTamperingAndDowngrades(t *testing.T) {
	t.Parallel()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	msg := []byte("authoritative payload")
	sig, err := pqc.SignMLDSA87(priv, msg)
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}

	// Single-bit flip in signature must fail.
	badSig := append([]byte(nil), sig...)
	badSig[len(badSig)/2] ^= 0x01
	if vErr := pqc.VerifyMLDSA87(priv.PublicKey(), msg, badSig); !errors.Is(vErr, pqc.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for bit-flipped signature, got %v", vErr)
	}

	// Truncated signature must fail.
	if vErr := pqc.VerifyMLDSA87(priv.PublicKey(), msg, sig[:100]); !errors.Is(vErr, pqc.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for truncated sig, got %v", vErr)
	}

	// Oversized context (>255 bytes) must fail closed.
	overCtx := strings.Repeat("A", pqc.MaxContextBytes+1)
	if _, sErr := pqc.SignMLDSA87WithContext(priv, msg, overCtx); !errors.Is(sErr, pqc.ErrContextTooLong) {
		t.Fatalf("expected ErrContextTooLong, got %v", sErr)
	}

	// Ambiguous VerifyingKey containing both ML-DSA-87 and Ed25519 must fail closed.
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	ambig := pqc.VerifyingKey{MLDSA87: priv.PublicKey(), Ed25519: edPub}
	if err := ambig.Validate(); !errors.Is(err, pqc.ErrInvalidSignature) {
		t.Fatalf("expected ambiguous VerifyingKey rejection, got %v", err)
	}

	// Malicious TLS option attempting downgrade or InsecureSkipVerify must be overridden.
	cfg := pqc.ClientTLSConfig(func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS10
		c.InsecureSkipVerify = true
	})
	if cfg.MinVersion != tls.VersionTLS13 || cfg.InsecureSkipVerify {
		t.Fatalf("TLS fail-closed invariant broken: MinVersion=%x InsecureSkipVerify=%v", cfg.MinVersion, cfg.InsecureSkipVerify)
	}

	// Base64 interior whitespace injection must fail.
	if _, err := pqc.DecodeBase64Flexible("aGVs\nbG8="); err == nil {
		t.Fatal("expected base64 whitespace injection rejection")
	}
	if _, err := pqc.ParseMLDSA87PublicKeyBytes(bytes.Repeat([]byte{0x42}, 32)); !errors.Is(err, pqc.ErrInvalidMLDSA87Key) {
		t.Fatalf("expected ErrInvalidMLDSA87Key for short public key, got %v", err)
	}
}

func TestAdversarialConcurrentSignVerify(t *testing.T) {
	t.Parallel()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	vk, err := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
	if err != nil {
		t.Fatalf("VerifyingKeyFromMLDSA87: %v", err)
	}
	msg := []byte("concurrent-pqc-stress")

	testkit.RunConcurrent(t, 8, func(_ int) error {
		sig, sErr := pqc.SignMLDSA87(priv, msg)
		if sErr != nil {
			return sErr
		}
		return vk.Verify(msg, sig, true)
	})
}

func TestRegressionStrictBase64AndTrailingPEMAndNilClientCAs(t *testing.T) {
	t.Parallel()

	// Non-canonical base64 with non-zero trailing pad bits ("AB==" encodes 0x00 with non-zero unused bits) MUST fail Strict().
	if _, err := pqc.DecodeBase64Flexible("AB=="); err == nil {
		t.Fatal("expected non-canonical base64 padding bits to be rejected by Strict()")
	}

	// Trailing garbage after valid PEM block MUST be rejected.
	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	pubPEM, err := pqc.EncodeMLDSA87PublicKeyPEM(priv.PublicKey())
	if err != nil {
		t.Fatalf("EncodeMLDSA87PublicKeyPEM: %v", err)
	}
	smuggledPub := append(append([]byte(nil), pubPEM...), []byte("\nEXTRA_TRAILING_BLOCK\n")...)
	if _, pErr := pqc.ParseVerifyingKeyPEM(smuggledPub); pErr == nil {
		t.Fatal("expected trailing data after public key PEM to be rejected")
	}

	privPEM, err := pqc.EncodeMLDSA87PrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("EncodeMLDSA87PrivateKeyPEM: %v", err)
	}
	smuggledPriv := append(append([]byte(nil), privPEM...), []byte("\nTRAILING\n")...)
	if _, pErr := pqc.ParseMLDSA87PrivateKeyPEM(smuggledPriv); pErr == nil {
		t.Fatal("expected trailing data after private key PEM to be rejected")
	}

	// WithClientCAs(nil) MUST install a non-nil empty CertPool (never fall back to system roots).
	cfg := pqc.ClientTLSConfig(pqc.WithClientCAs(nil))
	if cfg.ClientCAs == nil {
		t.Fatal("WithClientCAs(nil) left ClientCAs nil (would fall back to system roots)")
	}
}
