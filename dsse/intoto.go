package dsse

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/bonjoski/kit/fsconfine"
)

const (
	// StatementTypeV1 is the canonical in-toto Statement v1.0 type URI.
	StatementTypeV1 = "https://in-toto.io/Statement/v1"
	// BLPRPredicateTypeV1 is the canonical BLPR-v1 paved-road receipt predicate type URI.
	BLPRPredicateTypeV1 = "https://bonjoski.dev/attestation/paved-road/v1"
	// BLPRSchemaVersionV1 is the BLPR-v1 predicate schema version.
	BLPRSchemaVersionV1 = "1.0.0"
)

// BLPRVerdict represents the outcome attested by a BLPR-v1 receipt.
type BLPRVerdict string

const (
	VerdictAllow BLPRVerdict = "allow"
	VerdictDeny  BLPRVerdict = "deny"
	VerdictWarn  BLPRVerdict = "warn"
)

var (
	receiptIDRe = regexp.MustCompile(`^rcpt_[0-9A-Za-z_-]{4,128}$`)
	sessionIDRe = regexp.MustCompile(`^sess_[0-9A-Za-z_-]{4,128}$`)
	toolSlugRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	headSHARe   = regexp.MustCompile(`^[a-f0-9]{7,64}$`)
	hexDigestRe = regexp.MustCompile(`^[a-f0-9]{64,128}$`)
)

// ResourceDescriptor describes an in-toto v1.0 artifact subject or dependency.
type ResourceDescriptor struct {
	Name        string            `json:"name,omitempty"`
	URI         string            `json:"uri,omitempty"`
	Digest      map[string]string `json:"digest,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Statement represents a standards-compliant in-toto Statement v1.0.
type Statement struct {
	Type          string               `json:"_type"`
	Subject       []ResourceDescriptor `json:"subject"`
	PredicateType string               `json:"predicateType"`
	Predicate     json.RawMessage      `json:"predicate"`
}

// Validate checks that s satisfies in-toto Statement v1.0 structural invariants.
func (s *Statement) Validate() error {
	if s == nil {
		return errors.New("dsse: nil in-toto statement")
	}
	if s.Type != StatementTypeV1 {
		return fmt.Errorf("dsse: invalid in-toto _type %q (want %q)", s.Type, StatementTypeV1)
	}
	if len(s.Subject) == 0 {
		return errors.New("dsse: in-toto statement must contain at least one subject")
	}
	for i, subj := range s.Subject {
		if strings.TrimSpace(subj.Name) == "" && strings.TrimSpace(subj.URI) == "" {
			return fmt.Errorf("dsse: subject[%d] must have name or uri", i)
		}
		if len(subj.Digest) == 0 {
			return fmt.Errorf("dsse: subject[%d] has empty digest map", i)
		}
		for alg, val := range subj.Digest {
			normAlg := strings.ToLower(strings.TrimSpace(alg))
			normVal := strings.ToLower(strings.TrimSpace(val))
			if normAlg == "" || normVal == "" {
				return fmt.Errorf("dsse: subject[%d] has empty digest algorithm or value", i)
			}
			switch normAlg {
			case "sha512":
				if len(normVal) != 128 || !hexDigestRe.MatchString(normVal) {
					return fmt.Errorf("dsse: subject[%d] invalid sha512 digest", i)
				}
			case "sha256":
				if len(normVal) != 64 || !hexDigestRe.MatchString(normVal) {
					return fmt.Errorf("dsse: subject[%d] invalid sha256 digest", i)
				}
			}
		}
	}
	if strings.TrimSpace(s.PredicateType) == "" {
		return errors.New("dsse: in-toto statement missing predicateType")
	}
	if len(bytes.TrimSpace(s.Predicate)) == 0 || !json.Valid(s.Predicate) {
		return errors.New("dsse: in-toto statement has missing or invalid predicate JSON")
	}
	return nil
}

// ParseStatement parses and validates an in-toto Statement v1.0 strictly.
func ParseStatement(data []byte) (*Statement, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("dsse: empty in-toto statement")
	}
	var stmt Statement
	if err := decodeStrictJSON(data, &stmt); err != nil {
		return nil, fmt.Errorf("dsse: parse in-toto statement: %w", err)
	}
	if err := stmt.Validate(); err != nil {
		return nil, err
	}
	return &stmt, nil
}

// SignStatementMLDSA87 validates stmt and signs it in a DSSEv1 envelope with ML-DSA-87.
func SignStatementMLDSA87(stmt *Statement, priv *mldsa.PrivateKey, keyID string) (*Envelope, error) {
	if err := stmt.Validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(stmt)
	if err != nil {
		return nil, fmt.Errorf("dsse: marshal statement: %w", err)
	}
	return SignMLDSA87(PayloadTypeInToto, payload, priv, keyID)
}

// SignStatementEd25519 validates stmt and signs it in a DSSEv1 envelope with Ed25519.
func SignStatementEd25519(stmt *Statement, priv ed25519.PrivateKey, keyID string) (*Envelope, error) {
	if err := stmt.Validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(stmt)
	if err != nil {
		return nil, fmt.Errorf("dsse: marshal statement: %w", err)
	}
	return SignEd25519(PayloadTypeInToto, payload, priv, keyID)
}

// BLPRSessionLineage captures session and repository HEAD context for BLPR-v1 receipts.
type BLPRSessionLineage struct {
	SessionID       string `json:"session_id"`
	ParentSessionID string `json:"parent_session_id,omitempty"`
	ActorMode       string `json:"actor_mode"`
	WorktreeHeadSHA string `json:"worktree_head_sha"`
}

// BLPRProducer identifies the tool and lifecycle stage emitting a BLPR-v1 receipt.
type BLPRProducer struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	Stage   string `json:"stage"`
}

// BLPRPredicate is the BLPR-v1 predicate body embedded inside an in-toto Statement v1.0.
type BLPRPredicate struct {
	SchemaVersion  string             `json:"schema_version"`
	ReceiptID      string             `json:"receipt_id"`
	Timestamp      time.Time          `json:"timestamp"`
	Session        BLPRSessionLineage `json:"session"`
	Producer       BLPRProducer       `json:"producer"`
	Verdict        BLPRVerdict        `json:"verdict"`
	Proven         bool               `json:"proven"`
	Claims         json.RawMessage    `json:"claims"`
	ParentReceipts []string           `json:"parent_receipts,omitempty"`
	FixForwardCode string             `json:"fix_forward_code,omitempty"`
}

// Validate enforces structural invariants for a BLPR-v1 predicate.
func (p *BLPRPredicate) Validate() error {
	if p == nil {
		return errors.New("dsse: nil BLPR predicate")
	}
	if p.SchemaVersion != BLPRSchemaVersionV1 {
		return fmt.Errorf("dsse: invalid BLPR schema_version %q (want %q)", p.SchemaVersion, BLPRSchemaVersionV1)
	}
	if !receiptIDRe.MatchString(p.ReceiptID) {
		return fmt.Errorf("dsse: invalid BLPR receipt_id %q", p.ReceiptID)
	}
	if p.Timestamp.IsZero() {
		return errors.New("dsse: BLPR timestamp must not be zero")
	}
	if !sessionIDRe.MatchString(p.Session.SessionID) {
		return fmt.Errorf("dsse: invalid BLPR session_id %q", p.Session.SessionID)
	}
	if p.Session.ParentSessionID != "" && !sessionIDRe.MatchString(p.Session.ParentSessionID) {
		return fmt.Errorf("dsse: invalid BLPR parent_session_id %q", p.Session.ParentSessionID)
	}
	if strings.TrimSpace(p.Session.ActorMode) == "" {
		return errors.New("dsse: BLPR actor_mode is required")
	}
	if !headSHARe.MatchString(strings.ToLower(p.Session.WorktreeHeadSHA)) {
		return fmt.Errorf("dsse: invalid BLPR worktree_head_sha %q", p.Session.WorktreeHeadSHA)
	}
	if !toolSlugRe.MatchString(p.Producer.Tool) {
		return fmt.Errorf("dsse: invalid BLPR producer tool %q", p.Producer.Tool)
	}
	if strings.TrimSpace(p.Producer.Version) == "" || strings.TrimSpace(p.Producer.Stage) == "" {
		return errors.New("dsse: BLPR producer version and stage are required")
	}
	switch p.Verdict {
	case VerdictAllow, VerdictDeny, VerdictWarn:
	default:
		return fmt.Errorf("dsse: invalid BLPR verdict %q", p.Verdict)
	}
	if len(bytes.TrimSpace(p.Claims)) == 0 || !json.Valid(p.Claims) {
		return errors.New("dsse: BLPR claims must be valid JSON")
	}
	for i, pr := range p.ParentReceipts {
		if !receiptIDRe.MatchString(pr) {
			return fmt.Errorf("dsse: invalid parent_receipts[%d] %q", i, pr)
		}
	}
	return nil
}

// NewBLPRStatement constructs a validated in-toto v1.0 Statement carrying a BLPR-v1 predicate.
func NewBLPRStatement(subjects []ResourceDescriptor, pred BLPRPredicate) (*Statement, error) {
	if pred.SchemaVersion == "" {
		pred.SchemaVersion = BLPRSchemaVersionV1
	}
	if pred.Timestamp.IsZero() {
		pred.Timestamp = time.Now().UTC()
	}
	if len(bytes.TrimSpace(pred.Claims)) == 0 {
		pred.Claims = json.RawMessage(`{}`)
	}
	if err := pred.Validate(); err != nil {
		return nil, err
	}
	predJSON, err := json.Marshal(&pred)
	if err != nil {
		return nil, fmt.Errorf("dsse: marshal BLPR predicate: %w", err)
	}
	stmt := &Statement{
		Type:          StatementTypeV1,
		Subject:       subjects,
		PredicateType: BLPRPredicateTypeV1,
		Predicate:     predJSON,
	}
	if err := stmt.Validate(); err != nil {
		return nil, err
	}
	return stmt, nil
}

// ParseBLPRPredicate extracts and validates a BLPRPredicate from an in-toto Statement.
func ParseBLPRPredicate(stmt *Statement) (*BLPRPredicate, error) {
	if err := stmt.Validate(); err != nil {
		return nil, err
	}
	if stmt.PredicateType != BLPRPredicateTypeV1 {
		return nil, fmt.Errorf("dsse: unexpected predicateType %q (want %q)", stmt.PredicateType, BLPRPredicateTypeV1)
	}
	var pred BLPRPredicate
	if err := decodeStrictJSON(stmt.Predicate, &pred); err != nil {
		return nil, fmt.Errorf("dsse: parse BLPR predicate: %w", err)
	}
	if err := pred.Validate(); err != nil {
		return nil, err
	}
	return &pred, nil
}

// WriteReceiptAtomic atomically persists a DSSE receipt envelope inside dir/name
// using fsconfine.WriteAtomic (os.OpenRoot + O_CREATE|O_EXCL temp file + Sync + Rename).
// Defaults to 0600 permissions when perm == 0.
func WriteReceiptAtomic(dir, name string, env *Envelope, perm os.FileMode) error {
	if perm == 0 {
		perm = 0o600
	}
	jsonl, err := env.MarshalJSONL()
	if err != nil {
		return err
	}
	return fsconfine.WriteAtomic(dir, name, jsonl, perm)
}

// ReadAndVerifyReceipt reads a confined regular receipt file from dir/name,
// verifies its DSSE signature, and parses and validates its in-toto Statement v1.0.
func ReadAndVerifyReceipt(dir, name string, opts VerifyOptions) (*Statement, *VerifiedPayload, error) {
	maxBytes := int64(opts.MaxEnvelopeBytes)
	if maxBytes <= 0 {
		maxBytes = DefaultMaxEnvelopeBytes
	}
	raw, err := fsconfine.ReadRegularBounded(dir, name, maxBytes)
	if err != nil {
		return nil, nil, err
	}
	if opts.ExpectedPayloadType == "" {
		opts.ExpectedPayloadType = PayloadTypeInToto
	}
	verified, err := VerifyJSON(raw, opts)
	if err != nil {
		return nil, nil, err
	}
	stmt, err := ParseStatement(verified.Payload)
	if err != nil {
		return nil, nil, err
	}
	return stmt, verified, nil
}
