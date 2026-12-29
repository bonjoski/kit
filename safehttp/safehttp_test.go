package safehttp_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/bonjoski/kit/safehttp"
)

type staticResolver struct {
	addrs []netip.Addr
	err   error
}

func (r staticResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return r.addrs, r.err
}

func TestIsBlockedAddrAndIP(t *testing.T) {
	t.Parallel()

	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254", // Cloud IMDS
		"100.64.0.1",      // CGNAT
		"0.0.0.0",
		"224.0.0.1",
		"240.0.0.1",
		"::1",
		"::",
		"fe80::1",
		"fc00::1",
		"64:ff9b::169.254.169.254", // NAT64 IMDS
		"::ffff:127.0.0.1",         // IPv4-mapped loopback
		"::ffff:169.254.169.254",   // IPv4-mapped IMDS
		"2002:a9fe:a9fe::1",        // 6to4
		"2001:0000::1",             // Teredo
		"192.0.2.1",                // TEST-NET-1
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if !safehttp.IsBlockedAddr(addr) {
			t.Errorf("expected %s to be blocked", s)
		}
		if !safehttp.IsBlockedIP(net.ParseIP(s)) {
			t.Errorf("expected net.IP %s to be blocked", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if safehttp.IsBlockedAddr(addr) {
			t.Errorf("expected public IP %s to be allowed", s)
		}
	}
}

func TestLoopbackClientAndHardenedServerLifecycle(t *testing.T) {
	t.Parallel()

	readyFlag := true
	appMux := http.NewServeMux()
	appMux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "pong")
	})

	srv, err := safehttp.NewServer(safehttp.ServerConfig{
		Handler:           appMux,
		EnforceHostHeader: true,
		MaxBodyBytes:      1024,
		ReadinessCheck: func(context.Context) error {
			if !readyFlag {
				return errors.New("not ready")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	errCh := srv.Serve(ln)

	client := safehttp.NewLoopbackClient(5 * time.Second)
	baseURL := "http://" + ln.Addr().String()

	// /healthz -> 200
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/healthz", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, rErr := safehttp.ReadBounded(resp.Body, 1024)
	_ = safehttp.DrainAndClose(resp.Body, 1024)
	if rErr != nil || resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`"ok"`)) {
		t.Fatalf("unexpected /healthz: status=%d body=%q err=%v", resp.StatusCode, body, rErr)
	}

	// /readyz -> 200, then SetReady(false) -> 503
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/readyz", nil)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()
	_ = safehttp.DrainAndClose(resp2.Body, 1024)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("/readyz status = %d, want 200", resp2.StatusCode)
	}

	srv.SetReady(false)
	req3, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/readyz", nil)
	resp3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("GET /readyz unavailable: %v", err)
	}
	defer func() { _ = resp3.Body.Close() }()
	_ = safehttp.DrainAndClose(resp3.Body, 1024)
	if resp3.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz when unready = %d, want 503", resp3.StatusCode)
	}

	// Graceful lock-free shutdown.
	shutCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if serveErr := <-errCh; serveErr != nil {
		t.Fatalf("Serve returned unexpected error: %v", serveErr)
	}
}

func TestReadBounded(t *testing.T) {
	t.Parallel()

	data, err := safehttp.ReadBounded(bytes.NewReader([]byte("hello")), 5)
	if err != nil || string(data) != "hello" {
		t.Fatalf("ReadBounded exact = (%q, %v)", data, err)
	}
	if _, err := safehttp.ReadBounded(bytes.NewReader([]byte("hello!")), 5); !errors.Is(err, safehttp.ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge, got %v", err)
	}
}

func TestDefaultRedirectIsFailClosed(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/next", http.StatusFound)
	}))
	defer ts.Close()

	client := safehttp.NewLoopbackClient(5 * time.Second)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_ = safehttp.DrainAndClose(resp.Body, 1024)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 returned without following redirect, got %d", resp.StatusCode)
	}
}
