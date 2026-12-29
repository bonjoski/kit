package identity_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/bonjoski/kit/identity"
)

func TestParseSPIFFEIDValid(t *testing.T) {
	t.Parallel()

	id, err := identity.ParseSPIFFEID("spiffe://bonjoski.local/workload/api-v1")
	if err != nil {
		t.Fatalf("ParseSPIFFEID: %v", err)
	}
	if id.TrustDomain() != "bonjoski.local" || id.Path() != "/workload/api-v1" || !id.MemberOf("bonjoski.local") {
		t.Fatalf("unexpected SPIFFEID fields: td=%q path=%q", id.TrustDomain(), id.Path())
	}
	if id.URL().String() != id.String() {
		t.Fatalf("URL mismatch: %q != %q", id.URL().String(), id.String())
	}
}

func TestBearerAndSubjectContext(t *testing.T) {
	t.Parallel()

	tok, err := identity.GenerateToken(32)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if vErr := identity.VerifyBearerToken("Bearer "+tok, tok); vErr != nil {
		t.Fatalf("VerifyBearerToken: %v", vErr)
	}

	id, _ := identity.ParseSPIFFEID("spiffe://example.local/agent/worker")
	sub := &identity.Subject{
		ID:         "agent-1",
		SPIFFEID:   id,
		AuthMethod: "spiffe-svid",
		Roles:      []string{"builder"},
		Scopes:     []string{"read:repo"},
		Attributes: map[string]string{"env": "local"},
	}
	ctx := identity.WithSubject(t.Context(), sub)

	// Mutating original slice/map must NOT affect stored context Subject.
	sub.Roles[0] = "admin"
	sub.Attributes["env"] = "mutated"

	got, err := identity.RequireSubject(ctx)
	if err != nil {
		t.Fatalf("RequireSubject: %v", err)
	}
	if got.HasRole("admin") || !got.HasRole("builder") || got.Attributes["env"] != "local" {
		t.Fatalf("defensive clone broken: %+v", got)
	}
}

func TestVerifySVIDMLDSA87AndP384(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	uri, _ := url.Parse("spiffe://example.local/service/worker")

	// 1. Pure CNSA 2.0 ML-DSA-87 CA + leaf SVID.
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey CA: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "example-pqc-ca"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.PublicKey(), caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("ParseCertificate CA: %v", err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey leaf: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "worker"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		URIs:                  []*url.URL{uri},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.PublicKey(), caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("ParseCertificate leaf: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	verified, err := identity.VerifySVID(leafCert, identity.SVIDVerifyOptions{
		Roots:               roots,
		AllowedTrustDomains: []string{"example.local"},
		Policy:              identity.PolicyCNSA2Strict,
		MaxTTL:              2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("VerifySVID ML-DSA-87 strict: %v", err)
	}
	if verified.SPIFFEID.String() != "spiffe://example.local/service/worker" {
		t.Fatalf("unexpected SPIFFE ID: %s", verified.SPIFFEID)
	}

	// 2. CNSA 1.0 ECDSA P-384 chain passes PolicyCNSA2.
	p384CAKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384CADER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &p384CAKey.PublicKey, p384CAKey)
	if err != nil {
		t.Fatalf("CreateCertificate P384 CA: %v", err)
	}
	p384CA, _ := x509.ParseCertificate(p384CADER)
	p384LeafKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384LeafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, p384CA, &p384LeafKey.PublicKey, p384CAKey)
	if err != nil {
		t.Fatalf("CreateCertificate P384 leaf: %v", err)
	}
	p384Leaf, _ := x509.ParseCertificate(p384LeafDER)
	p384Roots := x509.NewCertPool()
	p384Roots.AddCert(p384CA)

	if _, err := identity.VerifySVID(p384Leaf, identity.SVIDVerifyOptions{
		Roots:  p384Roots,
		Policy: identity.PolicyCNSA2,
	}); err != nil {
		t.Fatalf("VerifySVID P-384 CNSA2: %v", err)
	}
}
