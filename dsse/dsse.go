// Package dsse implements Dead Simple Signing Envelope (DSSE v1.0) Pre-Authentication
// Encoding (PAE), ML-DSA-87 and Ed25519 signing/verification, in-toto v1.0 statements,
// and atomic BLPR-v1 receipt persistence.
package dsse

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode"

	"github.com/bonjoski/kit/pqc"
)

const (
	// PayloadTypeInToto is the standard DSSE media type for in-toto v1.0 statements.
	PayloadTypeInToto = "application/vnd.in-toto+json"

	// DefaultMaxEnvelopeBytes caps DSSE envelope and decoded payload size (16 MiB).
	DefaultMaxEnvelopeBytes = 16 << 20
	// DefaultMaxSignatures caps signature entries per envelope to prevent CPU amplification.
	DefaultMaxSignatures = 16
)

var (
	// ErrInvalidEnvelope indicates a malformed or policy-violating DSSE envelope.
	ErrInvalidEnvelope = errors.New("dsse: invalid envelope")
	// ErrVerificationFailed indicates no envelope signature verified against trusted keys.
	ErrVerificationFailed = errors.New("dsse: signature verification failed")
	// ErrMultipleLines indicates multi-line JSONL smuggling in a single-envelope payload.
	ErrMultipleLines = errors.New("dsse: multiple JSONL lines rejected")
)

// Signature is a single signature entry inside a DSSE v1.0 envelope.
type Signature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

// Envelope represents a Dead Simple Signing Envelope (DSSE v1.0).
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// VerifyOptions configures fail-closed DSSE envelope verification.
type VerifyOptions struct {
	TrustedKeys []pqc.VerifyingKey
	// TrustedKeysByID optionally binds explicit key IDs (e.g., SPIFFE URIs) to their
	// specific verifying keys. When populated, an envelope signature matches only if
	// entry.KeyID exists in TrustedKeysByID and verifies under that exact bound key.
	TrustedKeysByID     map[string]pqc.VerifyingKey
	ExpectedPayloadType string
	// RequiredKeyID requires the cryptographically verified key's canonical fingerprint
	// (pub.KeyID()) — or its matched TrustedKeysByID key — to equal RequiredKeyID.
	RequiredKeyID    string
	StrictCNSA2      bool
	MaxEnvelopeBytes int
	MaxSignatures    int
}

// VerifiedPayload holds the cryptographically verified payload bytes and matched signer metadata.
type VerifiedPayload struct {
	PayloadType  string
	Payload      []byte
	MatchedKeyID string
	EnvelopeKey  string
	Algorithm    string
}

// ComputePAE constructs the DSSEv1 Pre-Authentication Encoding byte slice:
// "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload
func ComputePAE(payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	b.Grow(len("DSSEv1 ") + 20 + len(payloadType) + 20 + len(payload) + 3)
	b.WriteString("DSSEv1 ")
	b.WriteString(strconv.Itoa(len(payloadType)))
	b.WriteByte(' ')
	b.WriteString(payloadType)
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(len(payload)))
	b.WriteByte(' ')
	b.Write(payload)
	return b.Bytes()
}

// SignMLDSA87 signs payload with payloadType inside a DSSEv1 envelope using ML-DSA-87.
// If keyID is empty, the deterministic 128-bit SHA-512 key fingerprint is used.
func SignMLDSA87(payloadType string, payload []byte, priv *mldsa.PrivateKey, keyID string) (*Envelope, error) {
	if strings.TrimSpace(payloadType) == "" {
		return nil, fmt.Errorf("%w: empty payloadType", ErrInvalidEnvelope)
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrInvalidEnvelope)
	}
	if priv == nil {
		return nil, fmt.Errorf("%w: nil ML-DSA-87 private key", pqc.ErrInvalidMLDSA87Key)
	}
	vk, err := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
	if err != nil {
		return nil, err
	}
	if keyID == "" {
		keyID = vk.KeyID()
	}

	pae := ComputePAE(payloadType, payload)
	sig, err := pqc.SignMLDSA87(priv, pae)
	if err != nil {
		return nil, err
	}

	return &Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []Signature{
			{
				KeyID: keyID,
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}, nil
}

// SignEd25519 signs payload with payloadType inside a DSSEv1 envelope using Ed25519.
// If keyID is empty, the deterministic 128-bit SHA-512 key fingerprint is used.
func SignEd25519(payloadType string, payload []byte, priv ed25519.PrivateKey, keyID string) (*Envelope, error) {
	if strings.TrimSpace(payloadType) == "" {
		return nil, fmt.Errorf("%w: empty payloadType", ErrInvalidEnvelope)
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrInvalidEnvelope)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 private key length %d", pqc.ErrInvalidSignature, len(priv))
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: failed to extract Ed25519 public key", pqc.ErrInvalidSignature)
	}
	vk, err := pqc.VerifyingKeyFromEd25519(pub)
	if err != nil {
		return nil, err
	}
	if keyID == "" {
		keyID = vk.KeyID()
	}

	pae := ComputePAE(payloadType, payload)
	sig := ed25519.Sign(priv, pae)

	return &Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []Signature{
			{
				KeyID: keyID,
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}, nil
}

// MarshalJSONL encodes env as a single compact newline-terminated JSONL record.
func (e *Envelope) MarshalJSONL() ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrInvalidEnvelope)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("dsse: marshal envelope: %w", err)
	}
	return append(raw, '\n'), nil
}

// VerifyJSON parses a single-line JSON/JSONL DSSE envelope strictly (rejecting unknown fields,
// trailing data, and multi-line JSONL smuggling) and verifies it against opts.
func VerifyJSON(data []byte, opts VerifyOptions) (*VerifiedPayload, error) {
	maxBytes, _, err := normalizeVerifyLimits(opts)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty input", ErrInvalidEnvelope)
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%w: envelope exceeds %d bytes", ErrInvalidEnvelope, maxBytes)
	}

	line, err := SingleNonEmptyLine(data, maxBytes)
	if err != nil {
		return nil, err
	}

	var env Envelope
	if err := decodeStrictJSON(line, &env); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidEnvelope, err)
	}
	return Verify(&env, opts)
}

func normalizeVerifyLimits(opts VerifyOptions) (maxBytes, maxSigs int, err error) {
	const maxSafeEnvelopeBytes = (math.MaxInt - 16) / 4
	if opts.MaxEnvelopeBytes < 0 || opts.MaxEnvelopeBytes > maxSafeEnvelopeBytes {
		return 0, 0, fmt.Errorf("%w: MaxEnvelopeBytes out of range", ErrInvalidEnvelope)
	}
	if opts.MaxSignatures < 0 {
		return 0, 0, fmt.Errorf("%w: MaxSignatures must be non-negative", ErrInvalidEnvelope)
	}
	maxBytes = opts.MaxEnvelopeBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxEnvelopeBytes
	}
	maxSigs = opts.MaxSignatures
	if maxSigs == 0 {
		maxSigs = DefaultMaxSignatures
	}
	return maxBytes, maxSigs, nil
}

// Verify validates a DSSEv1 envelope against opts.TrustedKeys and/or opts.TrustedKeysByID.
func Verify(env *Envelope, opts VerifyOptions) (*VerifiedPayload, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrInvalidEnvelope)
	}
	if len(opts.TrustedKeys) == 0 && len(opts.TrustedKeysByID) == 0 {
		return nil, fmt.Errorf("%w: no trusted keys provided", ErrVerificationFailed)
	}
	for i, k := range opts.TrustedKeys {
		if err := k.Validate(); err != nil {
			return nil, fmt.Errorf("dsse: trusted key[%d]: %w", i, err)
		}
	}
	for id, k := range opts.TrustedKeysByID {
		if strings.TrimSpace(id) == "" {
			return nil, fmt.Errorf("%w: empty key id in TrustedKeysByID", ErrInvalidEnvelope)
		}
		if err := k.Validate(); err != nil {
			return nil, fmt.Errorf("dsse: trusted key[%q]: %w", id, err)
		}
	}

	maxBytes, maxSigs, err := normalizeVerifyLimits(opts)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(env.PayloadType) == "" {
		return nil, fmt.Errorf("%w: empty payloadType", ErrInvalidEnvelope)
	}
	if opts.ExpectedPayloadType != "" && env.PayloadType != opts.ExpectedPayloadType {
		return nil, fmt.Errorf("%w: unexpected payloadType %q (want %q)", ErrInvalidEnvelope, env.PayloadType, opts.ExpectedPayloadType)
	}
	if strings.TrimSpace(env.Payload) == "" {
		return nil, fmt.Errorf("%w: empty payload", ErrInvalidEnvelope)
	}
	if len(env.Signatures) == 0 {
		return nil, fmt.Errorf("%w: envelope has zero signatures", ErrInvalidEnvelope)
	}
	if len(env.Signatures) > maxSigs {
		return nil, fmt.Errorf("%w: envelope exceeds max signature count (%d)", ErrInvalidEnvelope, maxSigs)
	}

	// Enforce encoded size ceiling BEFORE base64 decoding to prevent heap amplification.
	maxPayloadB64 := base64.StdEncoding.EncodedLen(maxBytes) + 4
	if len(env.Payload) > maxPayloadB64 {
		return nil, fmt.Errorf("%w: encoded payload exceeds %d bytes", ErrInvalidEnvelope, maxPayloadB64)
	}

	payloadBytes, err := pqc.DecodeBase64Flexible(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: decode payload: %w", ErrInvalidEnvelope, err)
	}
	if len(payloadBytes) == 0 {
		return nil, fmt.Errorf("%w: decoded payload is empty", ErrInvalidEnvelope)
	}
	if len(payloadBytes) > maxBytes {
		return nil, fmt.Errorf("%w: decoded payload exceeds %d bytes", ErrInvalidEnvelope, maxBytes)
	}

	pae := ComputePAE(env.PayloadType, payloadBytes)
	maxSigB64 := base64.StdEncoding.EncodedLen(pqc.MLDSA87SignatureSize) + 4

	var lastStrictErr error
	for _, entry := range env.Signatures {
		if len(entry.Sig) == 0 || len(entry.Sig) > maxSigB64 {
			continue
		}
		sigBytes, decErr := pqc.DecodeBase64Flexible(entry.Sig)
		if decErr != nil {
			continue
		}

		// 1. When TrustedKeysByID is populated, enforce strict keyID-to-key binding
		// without falling through to opts.TrustedKeys (prevents keyID spoofing).
		if len(opts.TrustedKeysByID) > 0 {
			boundKey, hasBound := opts.TrustedKeysByID[entry.KeyID]
			if !hasBound {
				continue
			}
			if opts.RequiredKeyID != "" && entry.KeyID != opts.RequiredKeyID && boundKey.KeyID() != opts.RequiredKeyID {
				continue
			}
			vErr := boundKey.Verify(pae, sigBytes, opts.StrictCNSA2)
			if vErr == nil {
				return &VerifiedPayload{
					PayloadType:  env.PayloadType,
					Payload:      payloadBytes,
					MatchedKeyID: boundKey.KeyID(),
					EnvelopeKey:  entry.KeyID,
					Algorithm:    boundKey.Algorithm(),
				}, nil
			}
			if errors.Is(vErr, pqc.ErrLegacyRejectedStrict) || errors.Is(vErr, pqc.ErrFIPSModuleIncompatible) {
				lastStrictErr = vErr
			}
			continue
		}

		// 2. Check TrustedKeys slice; RequiredKeyID MUST match the cryptographic pub.KeyID().
		for _, pub := range opts.TrustedKeys {
			if opts.RequiredKeyID != "" && pub.KeyID() != opts.RequiredKeyID {
				continue
			}
			vErr := pub.Verify(pae, sigBytes, opts.StrictCNSA2)
			if vErr == nil {
				return &VerifiedPayload{
					PayloadType:  env.PayloadType,
					Payload:      payloadBytes,
					MatchedKeyID: pub.KeyID(),
					EnvelopeKey:  entry.KeyID,
					Algorithm:    pub.Algorithm(),
				}, nil
			}
			if errors.Is(vErr, pqc.ErrLegacyRejectedStrict) || errors.Is(vErr, pqc.ErrFIPSModuleIncompatible) {
				lastStrictErr = vErr
			}
		}
	}

	if lastStrictErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrVerificationFailed, lastStrictErr)
	}
	return nil, ErrVerificationFailed
}

// SingleNonEmptyLine extracts the sole non-empty line from data, failing closed on empty
// input or multiple non-empty lines to prevent JSONL smuggling.
func SingleNonEmptyLine(data []byte, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxEnvelopeBytes
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, min(64<<10, maxBytes+1)), maxBytes+1024)
	var first []byte
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if len(first) > 0 {
			return nil, ErrMultipleLines
		}
		first = make([]byte, len(line))
		copy(first, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: scan JSONL: %w", ErrInvalidEnvelope, err)
	}
	if len(first) == 0 {
		return nil, fmt.Errorf("%w: empty JSONL", ErrInvalidEnvelope)
	}
	return first, nil
}

const maxJSONNestingDepth = 64

func decodeStrictJSON(data []byte, dst any) error {
	if err := rejectDuplicateJSONKeys(data, maxJSONNestingDepth); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data rejected")
	}
	return nil
}

func rejectDuplicateJSONKeys(data []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := walkJSONValue(dec, 0, maxDepth); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON token rejected")
	}
	return nil
}

func walkJSONValue(dec *json.Decoder, depth, maxDepth int) error {
	if depth > maxDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		seenFold := make(map[string]struct{})
		for dec.More() {
			keyTok, kErr := dec.Token()
			if kErr != nil {
				return kErr
			}
			key, isStr := keyTok.(string)
			if !isStr {
				return errors.New("expected string JSON object key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q rejected", key)
			}
			fk := canonicalFoldKey(key)
			if _, dup := seenFold[fk]; dup {
				return fmt.Errorf("case-folded duplicate JSON key %q rejected", key)
			}
			seen[key] = struct{}{}
			seenFold[fk] = struct{}{}
			if vErr := walkJSONValue(dec, depth+1, maxDepth); vErr != nil {
				return vErr
			}
		}
		_, err = dec.Token()
		return err
	case '[':
		for dec.More() {
			if vErr := walkJSONValue(dec, depth+1, maxDepth); vErr != nil {
				return vErr
			}
		}
		_, err = dec.Token()
		return err
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func canonicalFoldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		minR := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < minR {
				minR = f
			}
		}
		b.WriteRune(minR)
	}
	return b.String()
}
