package pqc_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/bonjoski/kit/pqc"
)

func TestMLDSA87RoundTripAndPEM(t *testing.T) {
	t.Parallel()

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}

	msg := []byte("bonjoski kit pqc verification payload")
	sig, err := pqc.SignMLDSA87(priv, msg)
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	if len(sig) != pqc.MLDSA87SignatureSize {
		t.Fatalf("signature length = %d, want %d", len(sig), pqc.MLDSA87SignatureSize)
	}
	if vErr := pqc.VerifyMLDSA87(priv.PublicKey(), msg, sig); vErr != nil {
		t.Fatalf("VerifyMLDSA87: %v", vErr)
	}

	// Domain-separation context test.
	ctxSig, err := pqc.SignMLDSA87WithContext(priv, msg, "kit-v1")
	if err != nil {
		t.Fatalf("SignMLDSA87WithContext: %v", err)
	}
	if vErr := pqc.VerifyMLDSA87WithContext(priv.PublicKey(), msg, ctxSig, "kit-v1"); vErr != nil {
		t.Fatalf("VerifyMLDSA87WithContext: %v", vErr)
	}
	if vErr := pqc.VerifyMLDSA87WithContext(priv.PublicKey(), msg, ctxSig, "other-ctx"); vErr == nil {
		t.Fatal("expected context mismatch verification failure")
	}

	// Seed round-trip.
	seed := priv.Bytes()
	rebuilt, err := pqc.NewMLDSA87PrivateKeyFromSeed(seed)
	if err != nil {
		t.Fatalf("NewMLDSA87PrivateKeyFromSeed: %v", err)
	}
	if !rebuilt.Equal(priv) {
		t.Fatal("reconstructed private key does not match original")
	}

	// PEM round-trip.
	pubPEM, err := pqc.EncodeMLDSA87PublicKeyPEM(priv.PublicKey())
	if err != nil {
		t.Fatalf("EncodeMLDSA87PublicKeyPEM: %v", err)
	}
	privPEM, err := pqc.EncodeMLDSA87PrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("EncodeMLDSA87PrivateKeyPEM: %v", err)
	}
	parsedPriv, err := pqc.ParseMLDSA87PrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParseMLDSA87PrivateKeyPEM: %v", err)
	}
	if !parsedPriv.Equal(priv) {
		t.Fatal("parsed PEM private key does not match original")
	}
	vk, err := pqc.ParseVerifyingKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParseVerifyingKeyPEM: %v", err)
	}
	if vk.Algorithm() != pqc.AlgMLDSA87 || len(vk.KeyID()) != 32 {
		t.Fatalf("unexpected VerifyingKey alg=%q keyID=%q", vk.Algorithm(), vk.KeyID())
	}
	if err := vk.Verify(msg, sig, true); err != nil {
		t.Fatalf("VerifyingKey.Verify strict: %v", err)
	}
}

func TestVerifyingKeyEd25519StrictRejection(t *testing.T) {
	t.Parallel()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	vk, err := pqc.VerifyingKeyFromEd25519(pub)
	if err != nil {
		t.Fatalf("VerifyingKeyFromEd25519: %v", err)
	}
	msg := []byte("legacy transition payload")
	sig := ed25519.Sign(priv, msg)

	if err := vk.Verify(msg, sig, false); err != nil {
		t.Fatalf("non-strict Ed25519 verify failed: %v", err)
	}
	if err := vk.Verify(msg, sig, true); !errors.Is(err, pqc.ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict, got %v", err)
	}
}

func TestTLS13CNSA2Handshake(t *testing.T) {
	t.Parallel()

	// Generate P-384 self-signed cert for loopback TLS 1.3 PQC handshake.
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	srvCfg, err := pqc.ServerTLSConfig([]tls.Certificate{tlsCert})
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	cliCfg := pqc.ClientTLSConfig(pqc.WithRootCAs(pool), pqc.WithServerName("localhost"))

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	done := make(chan error, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			done <- aErr
			return
		}
		defer func() { _ = conn.Close() }()
		tconn, ok := conn.(*tls.Conn)
		if !ok {
			done <- errors.New("expected *tls.Conn")
			return
		}
		done <- tconn.Handshake()
	}()

	dialer := &tls.Dialer{Config: cliCfg}
	conn, err := dialer.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	cliTLS, ok := conn.(*tls.Conn)
	if !ok {
		t.Fatal("expected *tls.Conn from tls.Dialer")
	}
	state := cliTLS.ConnectionState()
	_ = conn.Close()

	if hErr := <-done; hErr != nil {
		t.Fatalf("server handshake: %v", hErr)
	}
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("TLS version = %x, want TLS 1.3", state.Version)
	}
	if state.CurveID != tls.SecP384r1MLKEM1024 && state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated CurveID = %v, want hybrid PQC (SecP384r1MLKEM1024 or X25519MLKEM768)", state.CurveID)
	}

	// Strict CNSA 2.0 mode MUST negotiate SecP384r1MLKEM1024 or MLKEM1024 exclusively.
	strictSrvCfg, err := pqc.ServerTLSConfig([]tls.Certificate{tlsCert}, pqc.WithStrictCNSA2())
	if err != nil {
		t.Fatalf("strict ServerTLSConfig: %v", err)
	}
	strictCliCfg := pqc.ClientTLSConfig(pqc.WithRootCAs(pool), pqc.WithServerName("localhost"), pqc.WithStrictCNSA2())
	ln2, err := tls.Listen("tcp", "127.0.0.1:0", strictSrvCfg)
	if err != nil {
		t.Fatalf("strict tls.Listen: %v", err)
	}
	defer func() { _ = ln2.Close() }()

	done2 := make(chan error, 1)
	go func() {
		c, aErr := ln2.Accept()
		if aErr != nil {
			done2 <- aErr
			return
		}
		defer func() { _ = c.Close() }()
		tc, isTLS := c.(*tls.Conn)
		if !isTLS {
			done2 <- errors.New("expected *tls.Conn")
			return
		}
		done2 <- tc.Handshake()
	}()
	dialer2 := &tls.Dialer{Config: strictCliCfg}
	conn2, err := dialer2.DialContext(t.Context(), "tcp", ln2.Addr().String())
	if err != nil {
		t.Fatalf("strict tls dial: %v", err)
	}
	cliTLS2, ok := conn2.(*tls.Conn)
	if !ok {
		t.Fatal("expected *tls.Conn")
	}
	state2 := cliTLS2.ConnectionState()
	_ = conn2.Close()
	if hErr := <-done2; hErr != nil {
		t.Fatalf("strict server handshake: %v", hErr)
	}
	if state2.CurveID != tls.SecP384r1MLKEM1024 && state2.CurveID != tls.MLKEM1024 {
		t.Fatalf("strict CNSA 2.0 CurveID = %v, want SecP384r1MLKEM1024 or MLKEM1024", state2.CurveID)
	}
}

func TestCurvePreferencesContainZeroP256(t *testing.T) {
	t.Parallel()
	for _, list := range [][]tls.CurveID{pqc.CNSA2CurvePreferences(), pqc.StrictCNSA2CurvePreferences()} {
		for _, c := range list {
			if c == tls.CurveP256 || c == tls.SecP256r1MLKEM768 {
				t.Fatalf("disallowed P-256 curve %v found in CNSA 2.0 preferences", c)
			}
		}
	}
}

func TestDecodeBase64Flexible(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"aGVsbG8=", "aGVsbG8"} {
		got, err := pqc.DecodeBase64Flexible(in)
		if err != nil || string(got) != "hello" {
			t.Fatalf("DecodeBase64Flexible(%q) = %q, %v", in, got, err)
		}
	}
}

func TestMLDSA44RejectedAsMLDSA87(t *testing.T) {
	t.Parallel()
	priv44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(44): %v", err)
	}
	if _, err := pqc.VerifyingKeyFromMLDSA87(priv44.PublicKey()); !errors.Is(err, pqc.ErrInvalidMLDSA87Key) {
		t.Fatalf("expected ErrInvalidMLDSA87Key for ML-DSA-44, got %v", err)
	}
	if _, err := pqc.SignMLDSA87(priv44, []byte("msg")); !errors.Is(err, pqc.ErrInvalidMLDSA87Key) {
		t.Fatalf("expected ErrInvalidMLDSA87Key on sign with ML-DSA-44, got %v", err)
	}
}
