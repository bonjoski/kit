package identity

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// CryptoPolicy selects the cryptographic strength tier enforced on verified X.509/SVID chains.
type CryptoPolicy int

const (
	// PolicyCNSA2 allows CNSA 2.0 (ML-DSA-87) and CNSA 1.0 (ECDSA P-384 w/ SHA-384/512,
	// RSA >= 3072 w/ SHA-384/512). Rejects P-256, RSA < 3072, Ed25519, SHA-256, and SHA-1.
	PolicyCNSA2 CryptoPolicy = iota
	// PolicyCNSA2Strict requires pure post-quantum ML-DSA-87 across the entire verified chain.
	PolicyCNSA2Strict
	// PolicyStandard additionally allows Ed25519 and ECDSA P-256 with SHA-256+ for legacy interop.
	PolicyStandard
)

var (
	// ErrInvalidSVID indicates a certificate failed X.509-SVID structural or chain verification.
	ErrInvalidSVID = errors.New("identity: invalid X.509 SVID")
	// ErrWeakCrypto indicates a certificate in the chain violated the configured CryptoPolicy.
	ErrWeakCrypto = errors.New("identity: certificate violates cryptographic policy")
	// ErrSVIDTTLTooLong indicates an SVID validity period exceeds MaxTTL.
	ErrSVIDTTLTooLong = errors.New("identity: SVID validity period exceeds maximum TTL")
)

// SVIDVerifyOptions configures pure-stdlib X.509-SVID verification.
type SVIDVerifyOptions struct {
	// Roots is the required trust anchor pool (fail-closed if nil).
	Roots *x509.CertPool
	// Intermediates optionally supplies untrusted intermediate certificates.
	Intermediates *x509.CertPool
	// AllowedTrustDomains optionally restricts accepted SPIFFE trust domains.
	AllowedTrustDomains []string
	// Policy selects the cryptographic algorithm policy (defaults to PolicyCNSA2).
	Policy CryptoPolicy
	// CurrentTime optionally overrides time.Now() for deterministic tests.
	CurrentTime time.Time
	// KeyUsages specifies acceptable extended key usages (defaults to ExtKeyUsageAny).
	KeyUsages []x509.ExtKeyUsage
	// MaxTTL optionally rejects SVIDs whose lifetime (NotAfter - NotBefore) exceeds MaxTTL.
	MaxTTL time.Duration
}

// VerifiedSVID holds the verified leaf certificate, parsed SPIFFE ID, and verified chains.
type VerifiedSVID struct {
	SPIFFEID *SPIFFEID
	Leaf     *x509.Certificate
	Chains   [][]*x509.Certificate
}

// ValidateCertificateCrypto verifies that cert's public key and signature algorithm
// satisfy policy.
func ValidateCertificateCrypto(cert *x509.Certificate, policy CryptoPolicy) error {
	if cert == nil {
		return fmt.Errorf("%w: nil certificate", ErrInvalidSVID)
	}

	switch policy {
	case PolicyCNSA2Strict:
		if !isMLDSA87PublicKey(cert.PublicKey) {
			return fmt.Errorf("%w: strict CNSA 2.0 requires ML-DSA-87 public key, got %T", ErrWeakCrypto, cert.PublicKey)
		}
		if cert.SignatureAlgorithm != x509.MLDSA87 {
			return fmt.Errorf("%w: strict CNSA 2.0 requires ML-DSA-87 signature, got %s", ErrWeakCrypto, cert.SignatureAlgorithm)
		}
		return nil

	case PolicyCNSA2:
		if !isCNSA2Or1PublicKey(cert.PublicKey) {
			return fmt.Errorf("%w: CNSA 2.0/1.0 rejected public key type %T", ErrWeakCrypto, cert.PublicKey)
		}
		if !isCNSA2Or1SigAlg(cert.SignatureAlgorithm) {
			return fmt.Errorf("%w: CNSA 2.0/1.0 rejected signature algorithm %s", ErrWeakCrypto, cert.SignatureAlgorithm)
		}
		return nil

	case PolicyStandard:
		if !isStandardPublicKey(cert.PublicKey) {
			return fmt.Errorf("%w: standard policy rejected public key type %T", ErrWeakCrypto, cert.PublicKey)
		}
		if !isStandardSigAlg(cert.SignatureAlgorithm) {
			return fmt.Errorf("%w: standard policy rejected signature algorithm %s", ErrWeakCrypto, cert.SignatureAlgorithm)
		}
		return nil

	default:
		return fmt.Errorf("%w: unknown crypto policy %d", ErrWeakCrypto, policy)
	}
}

// VerifySVID verifies a leaf X.509-SVID certificate against opts.Roots, enforces
// SPIFFE SVID invariants (non-CA leaf, exactly one valid SPIFFE URI SAN, allowed trust
// domain, optional MaxTTL), and enforces opts.Policy across every certificate in the chain.
func VerifySVID(leaf *x509.Certificate, opts SVIDVerifyOptions) (*VerifiedSVID, error) {
	if leaf == nil {
		return nil, fmt.Errorf("%w: nil leaf certificate", ErrInvalidSVID)
	}
	if opts.Roots == nil {
		return nil, fmt.Errorf("%w: root trust pool is required", ErrInvalidSVID)
	}
	if leaf.IsCA {
		return nil, fmt.Errorf("%w: leaf SVID must not have IsCA=true", ErrInvalidSVID)
	}
	if leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return nil, fmt.Errorf("%w: leaf SVID must not set CertSign or CRLSign key usage", ErrInvalidSVID)
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return nil, fmt.Errorf("%w: leaf SVID must have exactly 1 URI SAN, got %d", ErrInvalidSVID, len(leaf.URIs))
	}

	spiffeID, err := ParseSPIFFEID(leaf.URIs[0].String())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSVID, err)
	}

	if len(opts.AllowedTrustDomains) > 0 {
		allowed := false
		for _, td := range opts.AllowedTrustDomains {
			if spiffeID.MemberOf(td) {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("%w: %q", ErrUntrustedDomain, spiffeID.TrustDomain())
		}
	}

	if opts.MaxTTL > 0 && leaf.NotAfter.Sub(leaf.NotBefore) > opts.MaxTTL {
		return nil, fmt.Errorf("%w: lifetime %v > %v", ErrSVIDTTLTooLong, leaf.NotAfter.Sub(leaf.NotBefore), opts.MaxTTL)
	}

	keyUsages := opts.KeyUsages
	if len(keyUsages) == 0 {
		keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}

	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         opts.Roots,
		Intermediates: opts.Intermediates,
		CurrentTime:   opts.CurrentTime,
		KeyUsages:     keyUsages,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: chain verification failed: %w", ErrInvalidSVID, err)
	}

	var compliantChains [][]*x509.Certificate
	var lastPolicyErr error
	for _, chain := range chains {
		var chainErr error
		for _, cert := range chain {
			if pErr := ValidateCertificateCrypto(cert, opts.Policy); pErr != nil {
				chainErr = pErr
				break
			}
		}
		if chainErr == nil {
			compliantChains = append(compliantChains, chain)
		} else {
			lastPolicyErr = chainErr
		}
	}
	if len(compliantChains) == 0 {
		if lastPolicyErr != nil {
			return nil, lastPolicyErr
		}
		return nil, fmt.Errorf("%w: no compliant certificate chain", ErrWeakCrypto)
	}

	return &VerifiedSVID{
		SPIFFEID: spiffeID,
		Leaf:     leaf,
		Chains:   compliantChains,
	}, nil
}

// VerifySVIDChain verifies a presented certificate slice where chain[0] is the leaf
// SVID and chain[1:] are added to a cloned intermediates pool alongside opts.Intermediates.
func VerifySVIDChain(chain []*x509.Certificate, opts SVIDVerifyOptions) (*VerifiedSVID, error) {
	if len(chain) == 0 || chain[0] == nil {
		return nil, fmt.Errorf("%w: empty certificate chain", ErrInvalidSVID)
	}
	if len(chain) > 1 {
		var inter *x509.CertPool
		if opts.Intermediates != nil {
			inter = opts.Intermediates.Clone()
		} else {
			inter = x509.NewCertPool()
		}
		for _, c := range chain[1:] {
			if c != nil {
				inter.AddCert(c)
			}
		}
		opts.Intermediates = inter
	}
	return VerifySVID(chain[0], opts)
}

func isMLDSA87PublicKey(pub any) bool {
	pk, ok := pub.(*mldsa.PublicKey)
	return ok && pk != nil && pk.Parameters() == mldsa.MLDSA87()
}

func isCNSA2Or1PublicKey(pub any) bool {
	if isMLDSA87PublicKey(pub) {
		return true
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return k != nil && (k.Curve == elliptic.P384() || k.Curve == elliptic.P521())
	case *rsa.PublicKey:
		return k != nil && k.N != nil && k.N.BitLen() >= 3072
	default:
		return false
	}
}

func isCNSA2Or1SigAlg(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MLDSA87,
		x509.ECDSAWithSHA384,
		x509.ECDSAWithSHA512,
		x509.SHA384WithRSA,
		x509.SHA512WithRSA,
		x509.SHA384WithRSAPSS,
		x509.SHA512WithRSAPSS:
		return true
	default:
		return false
	}
}

func isStandardPublicKey(pub any) bool {
	if isCNSA2Or1PublicKey(pub) {
		return true
	}
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return len(k) == ed25519.PublicKeySize
	case *ecdsa.PublicKey:
		return k != nil && k.Curve == elliptic.P256()
	case *rsa.PublicKey:
		return k != nil && k.N != nil && k.N.BitLen() >= 2048
	default:
		return false
	}
}

func isStandardSigAlg(alg x509.SignatureAlgorithm) bool {
	if isCNSA2Or1SigAlg(alg) {
		return true
	}
	switch alg {
	case x509.PureEd25519,
		x509.ECDSAWithSHA256,
		x509.SHA256WithRSA,
		x509.SHA256WithRSAPSS,
		x509.MLDSA44,
		x509.MLDSA65:
		return true
	default:
		return false
	}
}
