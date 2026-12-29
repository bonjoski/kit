package safehttp_test

import (
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/bonjoski/kit/safehttp"
	"github.com/bonjoski/kit/testkit"
)

func TestAdversarialSSRFAndLoopbackBlocking(t *testing.T) {
	t.Parallel()

	// SSRF client MUST block loopback, IMDS, and private DNS responses.
	imdsResolver := staticResolver{addrs: []netip.Addr{netip.MustParseAddr("169.254.169.254")}}
	client, err := safehttp.NewClient(
		safehttp.WithTimeout(2*time.Second),
		safehttp.WithResolver(imdsResolver),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	// Direct loopback target rejected by SSRF client.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL, nil)
	resp, err := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, safehttp.ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP dialing loopback with SSRF client, got %v", err)
	}

	// Hostname resolving to IMDS rejected before connect().
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://evil-rebind.example/latest/meta-data/", nil)
	resp2, err := client.Do(req2)
	if resp2 != nil {
		_ = resp2.Body.Close()
	}
	if !errors.Is(err, safehttp.ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP for IMDS DNS resolution, got %v", err)
	}

	// Loopback client MUST reject non-loopback public IPs.
	pubResolver := staticResolver{addrs: []netip.Addr{netip.MustParseAddr("1.1.1.1")}}
	lbClient, err := safehttp.NewLoopbackClientWithOptions(
		safehttp.WithTimeout(2*time.Second),
		safehttp.WithResolver(pubResolver),
	)
	if err != nil {
		t.Fatalf("NewLoopbackClientWithOptions: %v", err)
	}
	req3, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://external.example/", nil)
	resp3, err := lbClient.Do(req3)
	if resp3 != nil {
		_ = resp3.Body.Close()
	}
	if !errors.Is(err, safehttp.ErrNonLoopback) {
		t.Fatalf("expected ErrNonLoopback on loopback client, got %v", err)
	}
}

func TestAdversarialAntiDNSRebindingHostHeader(t *testing.T) {
	t.Parallel()

	mw := safehttp.AntiDNSRebindingMiddleware()
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	badHosts := []string{
		"",
		"attacker.com",
		"attacker.com:8080",
		"localhost.attacker.com",
		"127.0.0.1.evil.com",
		"169.254.169.254",
		"[fe80::1%eth0]:8080",
		"::1", // Unbracketed IPv6 in Host header is invalid RFC 9110
	}
	for _, host := range badHosts {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost/", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Host %q got HTTP %d, want 403 Forbidden", host, rec.Code)
		}
	}

	goodHosts := []string{"localhost", "localhost:8080", "127.0.0.1", "127.0.0.1:9000", "[::1]", "[::1]:8443"}
	for _, host := range goodHosts {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost/", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("allowed Host %q got HTTP %d, want 200 OK", host, rec.Code)
		}
	}
}

func TestAdversarialSlowlorisAndOversizedBody(t *testing.T) {
	t.Parallel()

	// Slowloris test using testkit.
	srv, err := safehttp.NewHTTPServer(safehttp.ServerConfig{
		ReadHeaderTimeout: 100 * time.Millisecond,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	})
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}
	testkit.AssertSlowlorisTimedOut(t, srv, 2*time.Second)

	// Oversized body test using testkit + MaxBytesMiddleware.
	handler := safehttp.MaxBytesMiddleware(64)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, rErr := io.ReadAll(r.Body); rErr != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	testkit.AssertOversizedBodyRejected(t, handler, http.MethodPost, "/upload", 64)
}

func TestAdversarialCrossOriginRedirectStripsCredentials(t *testing.T) {
	t.Parallel()

	// Target server verifies Authorization & Cookie were stripped.
	var gotAuth, gotCookie string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	// Origin server redirects to target (different port = different origin).
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer origin.Close()

	client, err := safehttp.NewLoopbackClientWithOptions(
		safehttp.WithTimeout(3*time.Second),
		safehttp.WithMaxRedirects(2),
		safehttp.WithAllowHTTPRedirects(true),
	)
	if err != nil {
		t.Fatalf("NewLoopbackClientWithOptions: %v", err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL, nil)
	req.Header.Set("Authorization", "Bearer top-secret")
	req.Header.Set("Cookie", "session=abc")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_ = safehttp.DrainAndClose(resp.Body, 1024)

	if gotAuth != "" || gotCookie != "" {
		t.Fatalf("cross-origin redirect leaked credentials: auth=%q cookie=%q", gotAuth, gotCookie)
	}
}

func TestAdversarialSafeControlRejectsZoneAndInvalid(t *testing.T) {
	t.Parallel()

	if err := safehttp.SafeControl("tcp", "[fe80::1%en0]:443", nil); err == nil {
		t.Fatal("expected zoned IPv6 address to be blocked")
	}
	if err := safehttp.LoopbackControl("tcp", "8.8.8.8:443", nil); !errors.Is(err, safehttp.ErrNonLoopback) {
		t.Fatalf("expected ErrNonLoopback, got %v", err)
	}
	if err := safehttp.SafeControl("tcp", "127.0.0.1:80", nil); !errors.Is(err, safehttp.ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP, got %v", err)
	}
	if err := safehttp.SafeControl("tcp", "1.1.1.1:443", nil); err != nil {
		t.Fatalf("expected public IP allowed, got %v", err)
	}
}

func TestRegressionIPv6AllowlistBlocksSpecialRanges(t *testing.T) {
	t.Parallel()

	blocked := []string{
		"::127.0.0.1",
		"::169.254.169.254",
		"::ffff:0:127.0.0.1",
		"fec0::1",
		"3fff::1",
		"2001:2::1",
		"2001:10::1",
		"2001:20::1",
		"5f00::1",
		"192.88.99.1",
	}
	for _, s := range blocked {
		if !safehttp.IsBlockedAddr(netip.MustParseAddr(s)) {
			t.Errorf("expected special-purpose address %s to be blocked", s)
		}
	}
	if safehttp.IsBlockedAddr(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Error("expected global unicast 2606:4700:4700::1111 to be allowed")
	}
}

func TestRegressionCustomTLSStripsP256AndInvalidPortRejected(t *testing.T) {
	t.Parallel()

	// Custom TLSConfig attempting to re-enable P-256 or TLS 1.2 MUST be hardened.
	srv, err := safehttp.NewHTTPServer(safehttp.ServerConfig{
		TLSConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
			CurvePreferences:   []tls.CurveID{tls.CurveP256, tls.SecP256r1MLKEM768},
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPServer: %v", err)
	}
	if srv.TLSConfig.MinVersion != tls.VersionTLS13 || srv.TLSConfig.InsecureSkipVerify {
		t.Fatalf("server TLS not hardened: min=%x skip=%v", srv.TLSConfig.MinVersion, srv.TLSConfig.InsecureSkipVerify)
	}
	for _, c := range srv.TLSConfig.CurvePreferences {
		if c == tls.CurveP256 || c == tls.SecP256r1MLKEM768 {
			t.Fatalf("server TLS retained disallowed P-256 curve %v", c)
		}
	}

	// Non-numeric or out-of-range Host ports MUST be rejected by AntiDNSRebindingMiddleware.
	mw := safehttp.AntiDNSRebindingMiddleware("localhost", "::1")
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, badHost := range []string{"localhost:notaport", "localhost:0", "localhost:99999", "[::1]:abc"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost/", nil)
		req.Host = badHost
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Host %q got HTTP %d, want 403 Forbidden", badHost, rec.Code)
		}
	}
}
