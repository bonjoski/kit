// Package identity provides strict SPIFFE ID parsing and trust-domain validation,
// constant-time Bearer token and CSPRNG helpers, pure-stdlib CNSA 2.0/1.0 X.509-SVID
// verification, and immutable Subject context propagation.
package identity

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	// MaxSPIFFEIDLength is the SPIFFE specification maximum total URI length.
	MaxSPIFFEIDLength = 2048
	// MaxTrustDomainLength is the SPIFFE specification maximum trust domain length.
	MaxTrustDomainLength = 255
	spiffeSchemePrefix   = "spiffe://"
)

var (
	// ErrEmptySPIFFEID indicates an empty SPIFFE ID input.
	ErrEmptySPIFFEID = errors.New("identity: empty SPIFFE ID")
	// ErrInvalidSPIFFEID indicates a malformed or non-compliant SPIFFE ID URI.
	ErrInvalidSPIFFEID = errors.New("identity: invalid SPIFFE ID")
	// ErrInvalidTrustDomain indicates a malformed SPIFFE trust domain.
	ErrInvalidTrustDomain = errors.New("identity: invalid SPIFFE trust domain")
	// ErrUntrustedDomain indicates a SPIFFE ID belongs to an untrusted domain.
	ErrUntrustedDomain = errors.New("identity: SPIFFE trust domain not allowed")
)

// SPIFFEID represents a parsed, strictly validated SPIFFE identity URI.
type SPIFFEID struct {
	raw         string
	trustDomain string
	path        string
}

// ValidateTrustDomain checks that td conforms strictly to the SPIFFE trust domain
// grammar: 1..255 characters strictly from [a-z0-9._-].
func ValidateTrustDomain(td string) error {
	if len(td) == 0 {
		return fmt.Errorf("%w: empty trust domain", ErrInvalidTrustDomain)
	}
	if len(td) > MaxTrustDomainLength {
		return fmt.Errorf("%w: trust domain exceeds %d bytes", ErrInvalidTrustDomain, MaxTrustDomainLength)
	}
	for i := 0; i < len(td); i++ {
		c := td[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isPunct := c == '.' || c == '-' || c == '_'
		if !isLower && !isDigit && !isPunct {
			return fmt.Errorf("%w: disallowed character %q", ErrInvalidTrustDomain, c)
		}
	}
	return nil
}

// ParseSPIFFEID strictly parses and validates a SPIFFE workload ID URI
// (`spiffe://<trust-domain>/<path>`), rejecting uppercase schemes, ports, userinfo,
// query/fragments, percent-encoding, dot segments, empty segments, trailing slashes,
// and NUL bytes.
func ParseSPIFFEID(raw string) (*SPIFFEID, error) {
	if raw == "" {
		return nil, ErrEmptySPIFFEID
	}
	if len(raw) > MaxSPIFFEIDLength {
		return nil, fmt.Errorf("%w: length %d exceeds %d", ErrInvalidSPIFFEID, len(raw), MaxSPIFFEIDLength)
	}
	if !strings.HasPrefix(raw, spiffeSchemePrefix) {
		return nil, fmt.Errorf("%w: must begin with %q", ErrInvalidSPIFFEID, spiffeSchemePrefix)
	}
	if strings.ContainsAny(raw, "\x00?#%@ \t\r\n\\") {
		return nil, fmt.Errorf("%w: contains disallowed URI characters", ErrInvalidSPIFFEID)
	}

	rest := raw[len(spiffeSchemePrefix):]
	slashIdx := strings.IndexByte(rest, '/')
	if slashIdx < 0 {
		return nil, fmt.Errorf("%w: missing workload path", ErrInvalidSPIFFEID)
	}

	td := rest[:slashIdx]
	if err := ValidateTrustDomain(td); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSPIFFEID, err)
	}

	pathPart := rest[slashIdx:]
	if len(pathPart) <= 1 || strings.HasSuffix(pathPart, "/") {
		return nil, fmt.Errorf("%w: empty or trailing-slash path", ErrInvalidSPIFFEID)
	}

	segments := strings.Split(pathPart[1:], "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return nil, fmt.Errorf("%w: invalid path segment %q", ErrInvalidSPIFFEID, seg)
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'
			if !ok {
				return nil, fmt.Errorf("%w: invalid path character %q", ErrInvalidSPIFFEID, c)
			}
		}
	}

	return &SPIFFEID{
		raw:         raw,
		trustDomain: td,
		path:        pathPart,
	}, nil
}

// String returns the canonical SPIFFE URI string.
func (s *SPIFFEID) String() string {
	if s == nil {
		return ""
	}
	return s.raw
}

// TrustDomain returns the validated trust domain authority.
func (s *SPIFFEID) TrustDomain() string {
	if s == nil {
		return ""
	}
	return s.trustDomain
}

// Path returns the validated workload path (including leading '/').
func (s *SPIFFEID) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// MemberOf reports whether s belongs strictly to trustDomain.
func (s *SPIFFEID) MemberOf(trustDomain string) bool {
	if s == nil || trustDomain == "" {
		return false
	}
	return s.trustDomain == trustDomain
}

// URL returns a fresh *url.URL copy representing this SPIFFE ID.
func (s *SPIFFEID) URL() *url.URL {
	if s == nil {
		return nil
	}
	return &url.URL{
		Scheme: "spiffe",
		Host:   s.trustDomain,
		Path:   s.path,
	}
}
