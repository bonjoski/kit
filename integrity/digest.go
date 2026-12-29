// Package integrity provides dual SHA-512/SHA-256 verification, os.OpenRoot-confined
// bounded tar/zip archive extraction, and 3-layer local binary provenance verification.
package integrity

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"github.com/bonjoski/kit/fsconfine"
)

const (
	// DefaultMaxHashBytes caps single-file hashing when caller specifies 0 (1 GiB).
	DefaultMaxHashBytes int64 = 1 << 30
)

var (
	// ErrDigestMismatch indicates a cryptographic digest verification failure.
	ErrDigestMismatch = errors.New("integrity: digest mismatch")
	// ErrSHA512Required indicates a SHA-256-only digest set was rejected under strict SHA-512 policy.
	ErrSHA512Required = errors.New("integrity: sha512 digest required")
	// ErrStreamTooLarge indicates a hashed stream exceeded the configured byte ceiling.
	ErrStreamTooLarge = errors.New("integrity: stream exceeds maximum size")
)

// DualDigest holds paired CNSA 2.0 primary SHA-512 and interop SHA-256 lowercase hex digests.
type DualDigest struct {
	SHA512 string `json:"sha512"`
	SHA256 string `json:"sha256"`
}

// DigestMap returns a fresh map[string]string suitable for in-toto ResourceDescriptor.Digest.
func (d DualDigest) DigestMap() map[string]string {
	out := make(map[string]string, 2)
	if d.SHA512 != "" {
		out["sha512"] = strings.ToLower(strings.TrimSpace(d.SHA512))
	}
	if d.SHA256 != "" {
		out["sha256"] = strings.ToLower(strings.TrimSpace(d.SHA256))
	}
	return out
}

// HashBytes computes paired SHA-512 and SHA-256 hex digests of data.
func HashBytes(data []byte) DualDigest {
	s512 := sha512.Sum512(data)
	s256 := sha256.Sum256(data)
	return DualDigest{
		SHA512: hex.EncodeToString(s512[:]),
		SHA256: hex.EncodeToString(s256[:]),
	}
}

// HashReader streams r up to maxBytes (defaulting to DefaultMaxHashBytes when maxBytes == 0)
// and computes paired SHA-512 and SHA-256 digests without buffering the stream in memory.
func HashReader(r io.Reader, maxBytes int64) (DualDigest, int64, error) {
	if r == nil {
		return DualDigest{}, 0, errors.New("integrity: nil reader")
	}
	if maxBytes == 0 {
		maxBytes = DefaultMaxHashBytes
	}
	if maxBytes < 0 || maxBytes == math.MaxInt64 {
		return DualDigest{}, 0, errors.New("integrity: maxBytes out of range")
	}

	h512 := sha512.New()
	h256 := sha256.New()
	n, err := io.Copy(io.MultiWriter(h512, h256), io.LimitReader(r, maxBytes+1))
	if err != nil {
		return DualDigest{}, n, fmt.Errorf("integrity: hash stream: %w", err)
	}
	if n > maxBytes {
		return DualDigest{}, n, fmt.Errorf("%w: limit %d bytes", ErrStreamTooLarge, maxBytes)
	}
	return DualDigest{
		SHA512: hex.EncodeToString(h512.Sum(nil)),
		SHA256: hex.EncodeToString(h256.Sum(nil)),
	}, n, nil
}

// HashFile opens a regular non-symlink file via os.OpenRoot + O_NOFOLLOW + os.SameFile
// and computes its bounded DualDigest.
func HashFile(path string, maxBytes int64) (DualDigest, int64, error) {
	_, dir, base, err := fsconfine.ValidateFilePath(path)
	if err != nil {
		return DualDigest{}, 0, err
	}
	root, _, err := fsconfine.OpenConfinedParentDir(dir, 0o700, false)
	if err != nil {
		return DualDigest{}, 0, err
	}
	defer func() { _ = root.Close() }()

	lfi, err := root.Lstat(base)
	if err != nil {
		return DualDigest{}, 0, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return DualDigest{}, 0, fmt.Errorf("%w: %s", fsconfine.ErrSymlink, base)
	}
	if !lfi.Mode().IsRegular() {
		return DualDigest{}, 0, fmt.Errorf("%w: %s", fsconfine.ErrNotRegular, base)
	}

	f, err := root.OpenFile(base, os.O_RDONLY|nonBlockOpenFlag|noFollowOpenFlag, 0)
	if err != nil {
		return DualDigest{}, 0, err
	}
	defer func() { _ = f.Close() }()

	ffi, err := f.Stat()
	if err != nil {
		return DualDigest{}, 0, err
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return DualDigest{}, 0, fmt.Errorf("%w: file identity changed during open", fsconfine.ErrSymlink)
	}
	return HashReader(f, maxBytes)
}

// VerifyDigestSet performs fail-closed multi-digest AND verification against expected.
// Every recognized digest present ("sha512" and/or "sha256") MUST be well-formed and
// constant-time equal to expected. When strictSHA512 is true, "sha512" MUST be present.
func VerifyDigestSet(digests map[string]string, expected DualDigest, strictSHA512 bool) error {
	if len(digests) == 0 {
		return fmt.Errorf("%w: empty digest set", ErrDigestMismatch)
	}

	exp512 := strings.ToLower(strings.TrimSpace(expected.SHA512))
	exp256 := strings.ToLower(strings.TrimSpace(expected.SHA256))
	if exp512 != "" && !IsValidSHA512Hex(exp512) {
		return fmt.Errorf("%w: expected sha512 malformed", ErrDigestMismatch)
	}
	if exp256 != "" && !IsValidSHA256Hex(exp256) {
		return fmt.Errorf("%w: expected sha256 malformed", ErrDigestMismatch)
	}
	if exp512 == "" && exp256 == "" {
		return fmt.Errorf("%w: expected digest is empty", ErrDigestMismatch)
	}
	if strictSHA512 && exp512 == "" {
		return fmt.Errorf("%w: expected sha512 missing", ErrSHA512Required)
	}

	var (
		seen512    bool
		seen256    bool
		checked512 string
		checked256 string
	)

	for k, v := range digests {
		alg := strings.ToLower(strings.TrimSpace(k))
		val := strings.ToLower(strings.TrimSpace(v))
		switch alg {
		case "sha512":
			if seen512 && checked512 != val {
				return fmt.Errorf("%w: conflicting duplicate sha512 entries", ErrDigestMismatch)
			}
			seen512 = true
			checked512 = val
			if !IsValidSHA512Hex(val) {
				return fmt.Errorf("%w: malformed sha512 digest", ErrDigestMismatch)
			}
			if exp512 == "" {
				return fmt.Errorf("%w: sha512 present without expected sha512", ErrDigestMismatch)
			}
			if subtle.ConstantTimeCompare([]byte(val), []byte(exp512)) != 1 {
				return fmt.Errorf("%w: sha512 mismatch", ErrDigestMismatch)
			}
		case "sha256":
			if seen256 && checked256 != val {
				return fmt.Errorf("%w: conflicting duplicate sha256 entries", ErrDigestMismatch)
			}
			seen256 = true
			checked256 = val
			if !IsValidSHA256Hex(val) {
				return fmt.Errorf("%w: malformed sha256 digest", ErrDigestMismatch)
			}
			if exp256 == "" {
				return fmt.Errorf("%w: sha256 present without expected sha256", ErrDigestMismatch)
			}
			if subtle.ConstantTimeCompare([]byte(val), []byte(exp256)) != 1 {
				return fmt.Errorf("%w: sha256 mismatch", ErrDigestMismatch)
			}
		}
	}

	if !seen512 && !seen256 {
		return fmt.Errorf("%w: no sha512 or sha256 entry present", ErrDigestMismatch)
	}
	if strictSHA512 && !seen512 {
		return fmt.Errorf("%w: sha256-only digest rejected", ErrSHA512Required)
	}
	return nil
}

// IsValidSHA512Hex reports whether s is a 128-character lowercase hex digest.
func IsValidSHA512Hex(s string) bool {
	return isLowerHexLen(s, 128)
}

// IsValidSHA256Hex reports whether s is a 64-character lowercase hex digest.
func IsValidSHA256Hex(s string) bool {
	return isLowerHexLen(s, 64)
}

func isLowerHexLen(s string, want int) bool {
	if len(s) != want {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isHexLower := c >= 'a' && c <= 'f'
		if !isDigit && !isHexLower {
			return false
		}
	}
	return true
}
