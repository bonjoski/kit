package identity

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	// MinTokenBytes is the minimum CSPRNG entropy size accepted by GenerateToken (128 bits).
	MinTokenBytes = 16
	// DefaultTokenBytes is the default CSPRNG entropy size for GenerateToken (256 bits).
	DefaultTokenBytes = 32
	// MaxTokenBytes caps GenerateToken to prevent excessive allocation (4 KiB).
	MaxTokenBytes = 4096
)

var (
	// ErrInvalidToken indicates a missing, malformed, or mismatched Bearer token.
	ErrInvalidToken = errors.New("identity: invalid bearer token")
)

// GenerateToken generates a URL-safe base64-encoded CSPRNG token using crypto/rand.
// If numBytes == 0, DefaultTokenBytes (32) is used.
func GenerateToken(numBytes int) (string, error) {
	if numBytes == 0 {
		numBytes = DefaultTokenBytes
	}
	if numBytes < MinTokenBytes || numBytes > MaxTokenBytes {
		return "", fmt.Errorf("identity: token entropy size must be in [%d, %d], got %d", MinTokenBytes, MaxTokenBytes, numBytes)
	}
	buf := make([]byte, numBytes)
	defer clear(buf)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("identity: generate CSPRNG token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// ConstantTimeEqualBytes compares two byte slices in constant time without leaking
// secret lengths by hashing both inputs with SHA-512 and comparing the fixed-length
// 512-bit digests via subtle.ConstantTimeCompare.
func ConstantTimeEqualBytes(a, b []byte) bool {
	ha := sha512.Sum512(a)
	hb := sha512.Sum512(b)
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// ConstantTimeEqual compares two strings in constant time without leaking secret length.
func ConstantTimeEqual(a, b string) bool {
	return ConstantTimeEqualBytes([]byte(a), []byte(b))
}

// ParseBearerHeader extracts the token from a strict HTTP "Bearer <token>" Authorization header.
// Rejects missing/wrong scheme, extra whitespace, empty tokens, and control characters.
func ParseBearerHeader(authHeader string) (string, error) {
	if !strings.HasPrefix(authHeader, "Bearer ") {
		return "", fmt.Errorf("%w: missing Bearer prefix", ErrInvalidToken)
	}
	token := authHeader[len("Bearer "):]
	if token == "" {
		return "", fmt.Errorf("%w: empty token", ErrInvalidToken)
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		// RFC 6750 token68 / visible ASCII excluding whitespace and control bytes.
		if c <= 0x20 || c >= 0x7f {
			return "", fmt.Errorf("%w: disallowed character in token", ErrInvalidToken)
		}
	}
	return token, nil
}

// VerifyBearerToken extracts the Bearer token from authHeader and verifies it against
// expectedToken in constant time. Fails closed if expectedToken is empty.
func VerifyBearerToken(authHeader, expectedToken string) error {
	if expectedToken == "" {
		return fmt.Errorf("%w: expected token is empty", ErrInvalidToken)
	}
	presented, err := ParseBearerHeader(authHeader)
	if err != nil {
		return err
	}
	if !ConstantTimeEqual(presented, expectedToken) {
		return ErrInvalidToken
	}
	return nil
}
