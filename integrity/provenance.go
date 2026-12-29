package integrity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bonjoski/kit/dsse"
	"github.com/bonjoski/kit/fsconfine"
	"github.com/bonjoski/kit/pqc"
)

var (
	// ErrDisallowedDirectory indicates a binary is outside the configured AllowedDirs allowlist.
	ErrDisallowedDirectory = errors.New("integrity: binary path outside allowed directories")
	// ErrInsecureBinaryPerms indicates a binary is group- or world-writable.
	ErrInsecureBinaryPerms = errors.New("integrity: binary has writable group/other permissions")
	// ErrProvenanceMissing indicates required attestation or digest expectation was omitted.
	ErrProvenanceMissing = errors.New("integrity: required provenance evidence missing")
)

// BinaryProvenanceConfig configures 3-layer local binary provenance verification:
//
//	Layer 1: Path & filesystem confinement (os.OpenRoot + O_NOFOLLOW + SameFile + non-writable perms + AllowedDirs)
//	Layer 2: Dual SHA-512/SHA-256 content digest check on the opened descriptor (zero TOCTOU)
//	Layer 3: Signed DSSE / in-toto v1.0 attestation receipt verification matching Layer-2 digests
type BinaryProvenanceConfig struct {
	BinaryPath string
	// AllowedDirs optionally restricts BinaryPath to one of these absolute directory prefixes.
	AllowedDirs []string
	// MaxBinaryBytes caps binary hashing size (default DefaultMaxHashBytes).
	MaxBinaryBytes int64
	// ExpectedDigest optionally pins expected SHA-512 and/or SHA-256 digests directly.
	ExpectedDigest *DualDigest
	// StrictSHA512 requires SHA-512 verification in Layer 2 and Layer 3.
	StrictSHA512 bool

	// Layer 3 attestation inputs (provide ReceiptPath or ReceiptBytes along with TrustedKeys).
	RequireAttestation bool
	ReceiptPath        string
	ReceiptBytes       []byte
	TrustedKeys        []pqc.VerifyingKey
	StrictCNSA2        bool
	RequiredKeyID      string
}

// BinaryProvenanceResult reports the verified evidence across all 3 layers.
type BinaryProvenanceResult struct {
	Path                string
	Size                int64
	Digests             DualDigest
	MatchedKeyID        string
	Statement           *dsse.Statement
	PathConfined        bool
	DigestVerified      bool
	AttestationVerified bool
}

// VerifyBinaryProvenance executes fail-closed 3-layer provenance verification on a local binary.
func VerifyBinaryProvenance(cfg BinaryProvenanceConfig) (*BinaryProvenanceResult, error) {
	if strings.TrimSpace(cfg.BinaryPath) == "" {
		return nil, errors.New("integrity: binary path is required")
	}
	if strings.ContainsRune(cfg.BinaryPath, '\x00') {
		return nil, errors.New("integrity: binary path contains NUL byte")
	}
	absPath, err := filepath.Abs(cfg.BinaryPath)
	if err != nil {
		return nil, fmt.Errorf("integrity: resolve binary path: %w", err)
	}
	clean, dir, base, err := fsconfine.ValidateFilePath(absPath)
	if err != nil {
		return nil, err
	}

	// Layer 1a: Optional directory allowlist check.
	if len(cfg.AllowedDirs) > 0 {
		if dirErr := checkAllowedDir(clean, cfg.AllowedDirs); dirErr != nil {
			return nil, dirErr
		}
	}

	// Layer 1b: Confined ancestor descent + O_NOFOLLOW + regular file + SameFile + mode check.
	root, _, err := fsconfine.OpenConfinedParentDir(dir, 0o700, false)
	if err != nil {
		return nil, fmt.Errorf("integrity: confine binary dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	lfi, err := root.Lstat(base)
	if err != nil {
		return nil, fmt.Errorf("integrity: lstat binary: %w", err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", fsconfine.ErrSymlink, clean)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", fsconfine.ErrNotRegular, clean)
	}

	f, err := root.OpenFile(base, os.O_RDONLY|nonBlockOpenFlag|noFollowOpenFlag, 0)
	if err != nil {
		return nil, fmt.Errorf("integrity: open binary: %w", err)
	}
	defer func() { _ = f.Close() }()

	ffi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("integrity: fstat binary: %w", err)
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return nil, fmt.Errorf("%w: binary identity changed during open", fsconfine.ErrSymlink)
	}
	if runtime.GOOS != "windows" && ffi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%w: %s has mode %04o", ErrInsecureBinaryPerms, clean, ffi.Mode().Perm())
	}

	// Layer 2: Hash the already-opened descriptor (zero TOCTOU).
	actualDigests, sizeBytes, err := HashReader(f, cfg.MaxBinaryBytes)
	if err != nil {
		return nil, err
	}

	res := &BinaryProvenanceResult{
		Path:         clean,
		Size:         sizeBytes,
		Digests:      actualDigests,
		PathConfined: true,
	}

	if cfg.ExpectedDigest != nil {
		expMap := cfg.ExpectedDigest.DigestMap()
		if digErr := VerifyDigestSet(expMap, actualDigests, cfg.StrictSHA512 || cfg.StrictCNSA2); digErr != nil {
			return nil, fmt.Errorf("integrity: layer-2 digest verification failed: %w", digErr)
		}
		res.DigestVerified = true
	}

	// Layer 3: Signed DSSE / in-toto v1.0 attestation receipt verification.
	hasReceipt := len(cfg.ReceiptBytes) > 0 || strings.TrimSpace(cfg.ReceiptPath) != ""
	if cfg.RequireAttestation && !hasReceipt {
		return nil, fmt.Errorf("%w: attestation receipt required", ErrProvenanceMissing)
	}
	if hasReceipt {
		if len(cfg.TrustedKeys) == 0 {
			return nil, fmt.Errorf("%w: trusted keys required to verify attestation", ErrProvenanceMissing)
		}
		receiptBytes := cfg.ReceiptBytes
		if len(receiptBytes) == 0 {
			receiptBytes, err = fsconfine.ReadConfinedFileBounded(cfg.ReceiptPath, dsse.DefaultMaxEnvelopeBytes)
			if err != nil {
				return nil, fmt.Errorf("integrity: read attestation receipt: %w", err)
			}
		}
		verified, vErr := dsse.VerifyJSON(receiptBytes, dsse.VerifyOptions{
			TrustedKeys:         cfg.TrustedKeys,
			ExpectedPayloadType: dsse.PayloadTypeInToto,
			RequiredKeyID:       cfg.RequiredKeyID,
			StrictCNSA2:         cfg.StrictCNSA2,
		})
		if vErr != nil {
			return nil, fmt.Errorf("integrity: layer-3 DSSE verification failed: %w", vErr)
		}
		stmt, pErr := dsse.ParseStatement(verified.Payload)
		if pErr != nil {
			return nil, fmt.Errorf("integrity: layer-3 statement parse failed: %w", pErr)
		}

		matched := false
		var lastStrictErr error
		for _, subj := range stmt.Subject {
			dErr := VerifyDigestSet(subj.Digest, actualDigests, cfg.StrictSHA512 || cfg.StrictCNSA2)
			if dErr == nil {
				matched = true
				break
			}
			if errors.Is(dErr, ErrSHA512Required) {
				lastStrictErr = dErr
			}
		}
		if !matched {
			if lastStrictErr != nil {
				return nil, fmt.Errorf("integrity: layer-3 subject digest rejected: %w", lastStrictErr)
			}
			return nil, fmt.Errorf("%w: no attestation subject matches binary digests", ErrDigestMismatch)
		}

		res.MatchedKeyID = verified.MatchedKeyID
		res.Statement = stmt
		res.DigestVerified = true
		res.AttestationVerified = true
	}

	return res, nil
}

func checkAllowedDir(absFile string, allowedDirs []string) error {
	for _, rawDir := range allowedDirs {
		trimmed := strings.TrimSpace(rawDir)
		if trimmed == "" {
			continue
		}
		absDir, err := filepath.Abs(trimmed)
		if err != nil {
			continue
		}
		absDir = filepath.Clean(absDir)
		rel, err := filepath.Rel(absDir, absFile)
		if err != nil {
			continue
		}
		if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrDisallowedDirectory, absFile)
}
