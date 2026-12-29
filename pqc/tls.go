package pqc

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
)

// TLSOption customizes a CNSA 2.0 / TLS 1.3 *tls.Config.
type TLSOption func(*tls.Config)

// CNSA2CurvePreferences returns a fresh slice of post-quantum hybrid + CNSA 1.0
// key exchange curves (SecP384r1MLKEM1024, X25519MLKEM768, CurveP384) with zero P-256.
func CNSA2CurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.CurveP384,
	}
}

// StrictCNSA2CurvePreferences returns a fresh slice restricted exclusively to
// post-quantum CNSA 2.0 ML-KEM-1024 curves (SecP384r1MLKEM1024, MLKEM1024).
func StrictCNSA2CurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.MLKEM1024,
	}
}

// WithServerName sets tls.Config.ServerName.
func WithServerName(name string) TLSOption {
	return func(c *tls.Config) {
		c.ServerName = name
	}
}

// WithRootCAs sets the trusted root certificate pool for client TLS verification.
func WithRootCAs(pool *x509.CertPool) TLSOption {
	return func(c *tls.Config) {
		c.RootCAs = pool
	}
}

// WithClientCAs configures mutual TLS requiring verified client certificates signed by pool.
// If pool is nil, an empty CertPool is installed so TLS fails closed instead of falling back
// to ambient system CA roots.
func WithClientCAs(pool *x509.CertPool) TLSOption {
	return func(c *tls.Config) {
		if pool == nil {
			pool = x509.NewCertPool()
		}
		c.ClientCAs = pool
		c.ClientAuth = tls.RequireAndVerifyClientCert
	}
}

// WithClientCertificates sets client identity certificates for mTLS.
func WithClientCertificates(certs ...tls.Certificate) TLSOption {
	return func(c *tls.Config) {
		cp := make([]tls.Certificate, len(certs))
		copy(cp, certs)
		c.Certificates = cp
	}
}

// WithNextProtos sets ALPN protocols defensively.
func WithNextProtos(protos ...string) TLSOption {
	return func(c *tls.Config) {
		cp := make([]string, len(protos))
		copy(cp, protos)
		c.NextProtos = cp
	}
}

// WithStrictCNSA2 restricts CurvePreferences exclusively to StrictCNSA2CurvePreferences().
func WithStrictCNSA2() TLSOption {
	return func(c *tls.Config) {
		c.CurvePreferences = StrictCNSA2CurvePreferences()
	}
}

// WithVerifyConnection sets a custom tls.Config.VerifyConnection callback.
func WithVerifyConnection(fn func(tls.ConnectionState) error) TLSOption {
	return func(c *tls.Config) {
		c.VerifyConnection = fn
	}
}

// ClientTLSConfig builds a hardened TLS 1.3 client configuration with hybrid PQC
// key exchange (SecP384r1MLKEM1024, X25519MLKEM768, CurveP384; zero P-256).
// InsecureSkipVerify is always forced false.
func ClientTLSConfig(opts ...TLSOption) *tls.Config {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: CNSA2CurvePreferences(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	// Fail-closed invariant: never allow TLS 1.2 downgrade or InsecureSkipVerify.
	cfg.MinVersion = tls.VersionTLS13
	cfg.InsecureSkipVerify = false
	return cfg
}

// ServerTLSConfig builds a hardened TLS 1.3 server configuration with hybrid PQC
// key exchange (SecP384r1MLKEM1024, X25519MLKEM768, CurveP384; zero P-256).
func ServerTLSConfig(certs []tls.Certificate, opts ...TLSOption) (*tls.Config, error) {
	if len(certs) == 0 {
		return nil, errors.New("pqc: at least one server certificate is required")
	}
	cp := make([]tls.Certificate, len(certs))
	copy(cp, certs)
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: CNSA2CurvePreferences(),
		Certificates:     cp,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.InsecureSkipVerify = false
	return cfg, nil
}
