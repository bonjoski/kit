// Package pqc provides CNSA 2.0 TLS 1.3 configuration builders and Go 1.27+
// FIPS 204 ML-DSA-87 post-quantum signing and verification primitives.
package pqc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

const (
	// AlgMLDSA87 identifies NIST FIPS 204 ML-DSA-87 (CNSA 2.0 Level 5).
	AlgMLDSA87 = "ML-DSA-87"
	// AlgEd25519 identifies classical Ed25519 (supported for non-strict verification).
	AlgEd25519 = "Ed25519"

	// MLDSA87SeedSize is the exact 32-byte FIPS 204 seed length for ML-DSA-87.
	MLDSA87SeedSize = mldsa.PrivateKeySize
	// MLDSA87PublicKeySize is the exact 2,592-byte encoded public key length for ML-DSA-87.
	MLDSA87PublicKeySize = mldsa.MLDSA87PublicKeySize
	// MLDSA87SignatureSize is the exact 4,627-byte signature length for ML-DSA-87.
	MLDSA87SignatureSize = mldsa.MLDSA87SignatureSize

	// MaxContextBytes is the FIPS 204 maximum domain separation context length.
	MaxContextBytes = 255
)

var (
	// ErrInvalidMLDSA87Key indicates a malformed or non-ML-DSA-87 key.
	ErrInvalidMLDSA87Key = errors.New("pqc: invalid ML-DSA-87 key")
	// ErrInvalidSignature indicates cryptographic signature verification failed.
	ErrInvalidSignature = errors.New("pqc: signature verification failed")
	// ErrLegacyRejectedStrict indicates a legacy classical key was rejected under strict CNSA 2.0 mode.
	ErrLegacyRejectedStrict = errors.New("pqc: legacy classical algorithm rejected in CNSA 2.0 strict mode")
	// ErrFIPSModuleIncompatible indicates Go FIPS 140-3 module v1.0.0 does not support crypto/mldsa.
	ErrFIPSModuleIncompatible = errors.New("pqc: Go FIPS 140-3 module v1.0.0 does not support crypto/mldsa")
	// ErrContextTooLong indicates an ML-DSA context string exceeds FIPS 204's 255-byte limit.
	ErrContextTooLong = errors.New("pqc: ML-DSA context exceeds 255 bytes")
)

// VerifyingKey represents a trusted public key pinned to exactly one algorithm:
// ML-DSA-87 (preferred CNSA 2.0) or Ed25519 (non-strict transition verification).
type VerifyingKey struct {
	MLDSA87 *mldsa.PublicKey
	Ed25519 ed25519.PublicKey
}

// VerifyingKeyFromMLDSA87 wraps a validated ML-DSA-87 public key.
func VerifyingKeyFromMLDSA87(pub *mldsa.PublicKey) (VerifyingKey, error) {
	if pub == nil {
		return VerifyingKey{}, fmt.Errorf("%w: nil public key", ErrInvalidMLDSA87Key)
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return VerifyingKey{}, fmt.Errorf("%w: parameter set is %s, want ML-DSA-87", ErrInvalidMLDSA87Key, pub.Parameters())
	}
	return VerifyingKey{MLDSA87: pub}, nil
}

// VerifyingKeyFromEd25519 wraps a validated Ed25519 public key (copied defensively).
func VerifyingKeyFromEd25519(pub ed25519.PublicKey) (VerifyingKey, error) {
	if len(pub) != ed25519.PublicKeySize {
		return VerifyingKey{}, fmt.Errorf("%w: invalid Ed25519 public key length %d", ErrInvalidSignature, len(pub))
	}
	cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(cp, pub)
	return VerifyingKey{Ed25519: cp}, nil
}

// IsZero reports whether no key material is populated.
func (k VerifyingKey) IsZero() bool {
	return k.MLDSA87 == nil && len(k.Ed25519) == 0
}

// Validate checks that k holds exactly one valid key matching exact algorithm bounds.
func (k VerifyingKey) Validate() error {
	hasMLDSA := k.MLDSA87 != nil
	hasEd := len(k.Ed25519) > 0
	if !hasMLDSA && !hasEd {
		return fmt.Errorf("%w: empty verifying key", ErrInvalidSignature)
	}
	if hasMLDSA && hasEd {
		return fmt.Errorf("%w: ambiguous verifying key contains both ML-DSA-87 and Ed25519", ErrInvalidSignature)
	}
	if hasMLDSA {
		if k.MLDSA87.Parameters() != mldsa.MLDSA87() {
			return fmt.Errorf("%w: parameter set is %s, want ML-DSA-87", ErrInvalidMLDSA87Key, k.MLDSA87.Parameters())
		}
		return nil
	}
	if len(k.Ed25519) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid Ed25519 public key length %d", ErrInvalidSignature, len(k.Ed25519))
	}
	return nil
}

// Algorithm returns AlgMLDSA87, AlgEd25519, or "" if invalid.
func (k VerifyingKey) Algorithm() string {
	if err := k.Validate(); err != nil {
		return ""
	}
	if k.MLDSA87 != nil {
		return AlgMLDSA87
	}
	return AlgEd25519
}

// RawBytes returns a fresh copy of the canonical public key encoding.
func (k VerifyingKey) RawBytes() []byte {
	if err := k.Validate(); err != nil {
		return nil
	}
	if k.MLDSA87 != nil {
		return k.MLDSA87.Bytes()
	}
	out := make([]byte, ed25519.PublicKeySize)
	copy(out, k.Ed25519)
	return out
}

// KeyID returns a deterministic 128-bit lowercase hex SHA-512 fingerprint of the public key.
func (k VerifyingKey) KeyID() string {
	raw := k.RawBytes()
	if len(raw) == 0 {
		return ""
	}
	sum := sha512.Sum512(raw)
	return hex.EncodeToString(sum[:16])
}

// Verify verifies sig over msg pinned to this key's algorithm.
// When strict is true, classical Ed25519 keys fail closed with ErrLegacyRejectedStrict.
func (k VerifyingKey) Verify(msg, sig []byte, strict bool) error {
	if err := k.Validate(); err != nil {
		return err
	}
	if k.MLDSA87 != nil {
		return VerifyMLDSA87(k.MLDSA87, msg, sig)
	}
	if strict {
		return fmt.Errorf("%w: Ed25519 verification blocked", ErrLegacyRejectedStrict)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid Ed25519 signature length %d", ErrInvalidSignature, len(sig))
	}
	if !ed25519.Verify(k.Ed25519, msg, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// CheckFIPS140Compat verifies that if Go FIPS 140-3 mode is active, the underlying
// module is compatible with crypto/mldsa (not v1.0.0).
func CheckFIPS140Compat() error {
	if !fips140.Enabled() && !fips140.Enforced() {
		return nil
	}
	ver := strings.TrimSpace(fips140.Version())
	if ver == "v1.0.0" {
		return fmt.Errorf("%w: active module=%s", ErrFIPSModuleIncompatible, ver)
	}
	return nil
}

// GenerateMLDSA87 generates a fresh FIPS 204 ML-DSA-87 keypair.
func GenerateMLDSA87() (*mldsa.PrivateKey, error) {
	if err := CheckFIPS140Compat(); err != nil {
		return nil, err
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("pqc: generate ML-DSA-87 key: %w", err)
	}
	return priv, nil
}

// NewMLDSA87PrivateKeyFromSeed reconstructs an ML-DSA-87 private key from a 32-byte seed,
// clearing the temporary seed buffer before returning.
func NewMLDSA87PrivateKeyFromSeed(seed []byte) (*mldsa.PrivateKey, error) {
	if err := CheckFIPS140Compat(); err != nil {
		return nil, err
	}
	if len(seed) != MLDSA87SeedSize {
		return nil, fmt.Errorf("%w: expected %d-byte seed, got %d", ErrInvalidMLDSA87Key, MLDSA87SeedSize, len(seed))
	}
	var buf [MLDSA87SeedSize]byte
	copy(buf[:], seed)
	defer clear(buf[:])

	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), buf[:])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidMLDSA87Key, err)
	}
	return priv, nil
}

// ParseMLDSA87PublicKeyBytes decodes a raw 2,592-byte ML-DSA-87 public key.
func ParseMLDSA87PublicKeyBytes(raw []byte) (*mldsa.PublicKey, error) {
	if err := CheckFIPS140Compat(); err != nil {
		return nil, err
	}
	if len(raw) != MLDSA87PublicKeySize {
		return nil, fmt.Errorf("%w: expected %d-byte public key, got %d", ErrInvalidMLDSA87Key, MLDSA87PublicKeySize, len(raw))
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidMLDSA87Key, err)
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	return pub, nil
}

// SignMLDSA87 signs msg with a validated ML-DSA-87 private key.
func SignMLDSA87(priv *mldsa.PrivateKey, msg []byte) ([]byte, error) {
	return SignMLDSA87WithContext(priv, msg, "")
}

// SignMLDSA87WithContext signs msg with an optional FIPS 204 domain-separation context (<=255 bytes).
func SignMLDSA87WithContext(priv *mldsa.PrivateKey, msg []byte, context string) ([]byte, error) {
	if err := CheckFIPS140Compat(); err != nil {
		return nil, err
	}
	if priv == nil {
		return nil, fmt.Errorf("%w: nil private key", ErrInvalidMLDSA87Key)
	}
	if priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	if len(context) > MaxContextBytes {
		return nil, fmt.Errorf("%w: got %d bytes", ErrContextTooLong, len(context))
	}
	var opts *mldsa.Options
	if context != "" {
		opts = &mldsa.Options{Context: context}
	}
	sig, err := priv.Sign(nil, msg, opts)
	if err != nil {
		return nil, fmt.Errorf("pqc: ML-DSA-87 sign: %w", err)
	}
	if len(sig) != MLDSA87SignatureSize {
		return nil, fmt.Errorf("pqc: ML-DSA-87 sign produced unexpected length %d", len(sig))
	}
	return sig, nil
}

// VerifyMLDSA87 verifies an ML-DSA-87 signature over msg.
func VerifyMLDSA87(pub *mldsa.PublicKey, msg, sig []byte) error {
	return VerifyMLDSA87WithContext(pub, msg, sig, "")
}

// VerifyMLDSA87WithContext verifies an ML-DSA-87 signature over msg with optional FIPS 204 context.
func VerifyMLDSA87WithContext(pub *mldsa.PublicKey, msg, sig []byte, context string) error {
	if err := CheckFIPS140Compat(); err != nil {
		return err
	}
	if pub == nil {
		return fmt.Errorf("%w: nil public key", ErrInvalidMLDSA87Key)
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return fmt.Errorf("%w: parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	if len(context) > MaxContextBytes {
		return fmt.Errorf("%w: got %d bytes", ErrContextTooLong, len(context))
	}
	if len(sig) != MLDSA87SignatureSize {
		return fmt.Errorf("%w: invalid ML-DSA-87 signature length %d (want %d)", ErrInvalidSignature, len(sig), MLDSA87SignatureSize)
	}
	var opts *mldsa.Options
	if context != "" {
		opts = &mldsa.Options{Context: context}
	}
	if err := mldsa.Verify(pub, msg, sig, opts); err != nil {
		return ErrInvalidSignature
	}
	return nil
}

// EncodeMLDSA87PublicKeyPEM encodes an ML-DSA-87 public key in PKIX PEM format.
func EncodeMLDSA87PublicKeyPEM(pub *mldsa.PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, fmt.Errorf("%w: nil public key", ErrInvalidMLDSA87Key)
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("pqc: marshal PKIX ML-DSA-87 public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// EncodeMLDSA87PrivateKeyPEM encodes an ML-DSA-87 private key in PKCS#8 PEM format.
func EncodeMLDSA87PrivateKeyPEM(priv *mldsa.PrivateKey) ([]byte, error) {
	if priv == nil {
		return nil, fmt.Errorf("%w: nil private key", ErrInvalidMLDSA87Key)
	}
	if priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("pqc: marshal PKCS#8 ML-DSA-87 private key: %w", err)
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseMLDSA87PrivateKeyPEM parses an ML-DSA-87 private key from PKCS#8 or raw seed PEM,
// rejecting non-whitespace trailing data after the first PEM block.
func ParseMLDSA87PrivateKeyPEM(pemBytes []byte) (*mldsa.PrivateKey, error) {
	if err := CheckFIPS140Compat(); err != nil {
		return nil, err
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("%w: invalid PEM block", ErrInvalidMLDSA87Key)
	}
	defer clear(block.Bytes)
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, fmt.Errorf("%w: trailing data after PEM block rejected", ErrInvalidMLDSA87Key)
	}

	if block.Type == "ML-DSA-87 SEED" || block.Type == "ML-DSA-87 PRIVATE KEY" {
		return NewMLDSA87PrivateKeyFromSeed(block.Bytes)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse PKCS#8: %w", ErrInvalidMLDSA87Key, err)
	}
	priv, ok := parsed.(*mldsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: PKCS#8 key is %T, want *mldsa.PrivateKey", ErrInvalidMLDSA87Key, parsed)
	}
	if priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: PKCS#8 key is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	return priv, nil
}

// ParseVerifyingKeyPEM parses a PKIX PEM public key (ML-DSA-87 or Ed25519),
// rejecting non-whitespace trailing data after the first PEM block.
func ParseVerifyingKeyPEM(pemBytes []byte) (VerifyingKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil {
		return VerifyingKey{}, fmt.Errorf("%w: invalid PEM block", ErrInvalidSignature)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return VerifyingKey{}, fmt.Errorf("%w: trailing data after PEM block rejected", ErrInvalidSignature)
	}
	if block.Type == "ML-DSA-87 PUBLIC KEY" {
		pub, err := ParseMLDSA87PublicKeyBytes(block.Bytes)
		if err != nil {
			return VerifyingKey{}, err
		}
		return VerifyingKey{MLDSA87: pub}, nil
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return VerifyingKey{}, fmt.Errorf("pqc: parse PKIX public key: %w", err)
	}
	switch pk := parsed.(type) {
	case *mldsa.PublicKey:
		return VerifyingKeyFromMLDSA87(pk)
	case ed25519.PublicKey:
		return VerifyingKeyFromEd25519(pk)
	default:
		return VerifyingKey{}, fmt.Errorf("%w: unsupported public key type %T", ErrInvalidSignature, parsed)
	}
}

// DecodeBase64Flexible decodes standard, raw-standard, URL, or raw-URL base64 strings
// while rejecting interior whitespace or empty inputs.
func DecodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("pqc: empty base64 input")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return nil, errors.New("pqc: base64 input contains whitespace")
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding.Strict(),
		base64.RawStdEncoding.Strict(),
		base64.URLEncoding.Strict(),
		base64.RawURLEncoding.Strict(),
	}
	var lastErr error
	for _, enc := range encodings {
		b, err := enc.DecodeString(s)
		if err == nil {
			return b, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("pqc: decode base64: %w", lastErr)
}
