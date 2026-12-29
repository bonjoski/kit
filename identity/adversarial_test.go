package identity_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/bonjoski/kit/identity"
)

func TestAdversarialSPIFFEIDSmuggling(t *testing.T) {
	t.Parallel()

	bad := []string{
		"",
		"SPIFFE://example.local/a",
		"https://example.local/a",
		"spiffe://Example.Local/a",
		"spiffe://example.local",
		"spiffe://example.local/",
		"spiffe://example.local/a/",
		"spiffe://example.local/a//b",
		"spiffe://example.local/a/../b",
		"spiffe://example.local/.",
		"spiffe://example.local/a?x=1",
		"spiffe://example.local/a#frag",
		"spiffe://user@example.local/a",
		"spiffe://example.local:443/a",
		"spiffe://example.local/%2e%2e/b",
		"spiffe://example.local/a\x00b",
	}
	for _, raw := range bad {
		if _, err := identity.ParseSPIFFEID(raw); err == nil {
			t.Errorf("expected invalid SPIFFE ID %q to be rejected", raw)
		}
	}
}

func TestAdversarialBearerTokenFailClosed(t *testing.T) {
	t.Parallel()

	// Empty expected token MUST fail closed.
	if err := identity.VerifyBearerToken("Bearer anything", ""); !errors.Is(err, identity.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for empty expected token, got %v", err)
	}
	// Wrong scheme / whitespace / newline smuggling MUST fail.
	for _, h := range []string{"", "bearer abc", "Basic abc", "Bearer ", "Bearer a b", "Bearer a\r\nb"} {
		if err := identity.VerifyBearerToken(h, "abc"); !errors.Is(err, identity.ErrInvalidToken) {
			t.Errorf("expected ErrInvalidToken for header %q, got %v", h, err)
		}
	}
	// Unauthenticated context MUST fail closed.
	if _, err := identity.RequireSubject(t.Context()); !errors.Is(err, identity.ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated, got %v", err)
	}
}

func TestAdversarialSVIDRejectsP256AndMultiURIAndCALeaf(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	uri1, _ := url.Parse("spiffe://example.local/w1")
	uri2, _ := url.Parse("spiffe://example.local/w2")

	// P-256 chain MUST be rejected under default PolicyCNSA2!
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "p256-ca"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		URIs:                  []*url.URL{uri1},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	leafCert, _ := x509.ParseCertificate(leafDER)

	if _, err := identity.VerifySVID(leafCert, identity.SVIDVerifyOptions{
		Roots:  roots,
		Policy: identity.PolicyCNSA2,
	}); !errors.Is(err, identity.ErrWeakCrypto) {
		t.Fatalf("expected ErrWeakCrypto for P-256 SVID under PolicyCNSA2, got %v", err)
	}

	// Multiple URI SANs MUST be rejected.
	multiTmpl := *leafTmpl
	multiTmpl.URIs = []*url.URL{uri1, uri2}
	multiDER, _ := x509.CreateCertificate(rand.Reader, &multiTmpl, caCert, &leafKey.PublicKey, caKey)
	multiCert, _ := x509.ParseCertificate(multiDER)
	if _, err := identity.VerifySVID(multiCert, identity.SVIDVerifyOptions{
		Roots:  roots,
		Policy: identity.PolicyStandard,
	}); !errors.Is(err, identity.ErrInvalidSVID) {
		t.Fatalf("expected ErrInvalidSVID for multi-URI SVID, got %v", err)
	}

	// CA leaf MUST be rejected.
	if _, err := identity.VerifySVID(caCert, identity.SVIDVerifyOptions{
		Roots:  roots,
		Policy: identity.PolicyStandard,
	}); !errors.Is(err, identity.ErrInvalidSVID) {
		t.Fatalf("expected ErrInvalidSVID for CA leaf, got %v", err)
	}

	// Untrusted domain MUST be rejected.
	if _, err := identity.VerifySVID(leafCert, identity.SVIDVerifyOptions{
		Roots:               roots,
		AllowedTrustDomains: []string{"other.local"},
		Policy:              identity.PolicyStandard,
	}); !errors.Is(err, identity.ErrUntrustedDomain) {
		t.Fatalf("expected ErrUntrustedDomain, got %v", err)
	}
}

func TestRegressionLeafSVIDRejectsCertSignKeyUsageAndLengthSafeEqual(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	uri, _ := url.Parse("spiffe://example.local/w1")

	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "p384-ca"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	// Leaf cert with IsCA=false BUT KeyUsageCertSign set MUST be rejected.
	leafKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	badLeafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		URIs:                  []*url.URL{uri},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	badLeafDER, _ := x509.CreateCertificate(rand.Reader, badLeafTmpl, caCert, &leafKey.PublicKey, caKey)
	badLeaf, _ := x509.ParseCertificate(badLeafDER)

	if _, err := identity.VerifySVID(badLeaf, identity.SVIDVerifyOptions{
		Roots:  roots,
		Policy: identity.PolicyCNSA2,
	}); !errors.Is(err, identity.ErrInvalidSVID) {
		t.Fatalf("expected ErrInvalidSVID for leaf with KeyUsageCertSign, got %v", err)
	}

	// Length-hiding SHA-512 constant-time equality tests.
	if !identity.ConstantTimeEqualBytes([]byte("secret-value"), []byte("secret-value")) {
		t.Fatal("expected equal byte slices to return true")
	}
	if identity.ConstantTimeEqualBytes([]byte("short"), []byte("much-longer-secret")) {
		t.Fatal("expected different-length byte slices to return false")
	}
}
