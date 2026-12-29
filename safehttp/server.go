package safehttp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bonjoski/kit/pqc"
)

const (
	// DefaultReadHeaderTimeout protects against Slowloris header stalls.
	DefaultReadHeaderTimeout = 5 * time.Second
	// DefaultReadTimeout bounds total request read duration.
	DefaultReadTimeout = 15 * time.Second
	// DefaultWriteTimeout bounds response write duration.
	DefaultWriteTimeout = 30 * time.Second
	// DefaultIdleTimeout bounds keep-alive idle connection duration.
	DefaultIdleTimeout = 60 * time.Second
	// DefaultMaxHeaderBytes bounds HTTP header block size (64 KiB).
	DefaultMaxHeaderBytes = 64 << 10
)

// ServerConfig configures a hardened HTTP server with all 5 mandatory timeout/header caps,
// /healthz and /readyz probes, and anti-DNS-rebinding Host validation.
type ServerConfig struct {
	Addr              string
	Handler           http.Handler
	TLSConfig         *tls.Config
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxHeaderBytes    int
	// AllowedHosts restricts accepted HTTP Host headers (hostnames or IPs without port)
	// to defeat DNS rebinding attacks. When empty, defaults to loopback hosts
	// ("localhost", "127.0.0.1", "::1") if EnforceHostHeader is true.
	AllowedHosts []string
	// EnforceHostHeader enables anti-DNS-rebinding Host header verification.
	// Enabled automatically when AllowedHosts is non-empty.
	EnforceHostHeader bool
	// MaxBodyBytes optionally wraps Handler in MaxBytesMiddleware when > 0.
	MaxBodyBytes int64
	// ReadinessCheck optionally validates dependencies during /readyz probes.
	ReadinessCheck func(context.Context) error
}

// Server wraps a hardened *http.Server with lock-free draining/Shutdown,
// WaitGroup-tracked Serve() error propagation, and /healthz + /readyz endpoints.
type Server struct {
	httpServer *http.Server
	mux        *http.ServeMux

	ready    atomic.Bool
	draining atomic.Bool
	started  atomic.Bool

	readinessCheck atomic.Pointer[func(context.Context) error]
	wg             sync.WaitGroup
}

// NewHTTPServer builds a standalone *http.Server with all 5 hardened timeout/header fields populated.
func NewHTTPServer(cfg ServerConfig) (*http.Server, error) {
	if cfg.ReadHeaderTimeout < 0 || cfg.ReadTimeout < 0 || cfg.WriteTimeout < 0 || cfg.IdleTimeout < 0 || cfg.MaxHeaderBytes < 0 {
		return nil, errors.New("safehttp: server timeouts and MaxHeaderBytes must be non-negative")
	}
	if cfg.MaxBodyBytes < 0 {
		return nil, errors.New("safehttp: MaxBodyBytes must be non-negative")
	}

	rht := cfg.ReadHeaderTimeout
	if rht == 0 {
		rht = DefaultReadHeaderTimeout
	}
	rt := cfg.ReadTimeout
	if rt == 0 {
		rt = DefaultReadTimeout
	}
	wt := cfg.WriteTimeout
	if wt == 0 {
		wt = DefaultWriteTimeout
	}
	it := cfg.IdleTimeout
	if it == 0 {
		it = DefaultIdleTimeout
	}
	mhb := cfg.MaxHeaderBytes
	if mhb == 0 {
		mhb = DefaultMaxHeaderBytes
	}

	handler := cfg.Handler
	if handler == nil {
		handler = http.NewServeMux()
	}
	if cfg.MaxBodyBytes > 0 {
		handler = MaxBytesMiddleware(cfg.MaxBodyBytes)(handler)
	}
	if cfg.EnforceHostHeader || len(cfg.AllowedHosts) > 0 {
		handler = AntiDNSRebindingMiddleware(cfg.AllowedHosts...)(handler)
	}

	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		tlsCfg = hardenTLSConfig(cfg.TLSConfig)
	}

	return &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: rht,
		ReadTimeout:       rt,
		WriteTimeout:      wt,
		IdleTimeout:       it,
		MaxHeaderBytes:    mhb,
	}, nil
}

// NewServer constructs a hardened Server with built-in /healthz and /readyz probes,
// explicit ServeMux (never http.DefaultServeMux), and lock-free graceful shutdown.
func NewServer(cfg ServerConfig) (*Server, error) {
	mux := http.NewServeMux()
	s := &Server{mux: mux}
	s.ready.Store(true)
	if cfg.ReadinessCheck != nil {
		fn := cfg.ReadinessCheck
		s.readinessCheck.Store(&fn)
	}

	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	if cfg.Handler != nil {
		mux.Handle("/", cfg.Handler)
	}

	srvCfg := cfg
	srvCfg.Handler = mux
	httpSrv, err := NewHTTPServer(srvCfg)
	if err != nil {
		return nil, err
	}
	s.httpServer = httpSrv
	return s, nil
}

// HTTPServer exposes the underlying *http.Server for inspection or testkit checks.
func (s *Server) HTTPServer() *http.Server {
	return s.httpServer
}

// Handler returns the root http.Handler wrapped with all configured middleware.
func (s *Server) Handler() http.Handler {
	return s.httpServer.Handler
}

// SetReady atomically sets whether /readyz reports ready (200) or unavailable (503).
func (s *Server) SetReady(ready bool) {
	s.ready.Store(ready)
}

// SetReadinessCheck atomically replaces the /readyz dependency check callback.
func (s *Server) SetReadinessCheck(fn func(context.Context) error) {
	if fn == nil {
		s.readinessCheck.Store(nil)
		return
	}
	s.readinessCheck.Store(&fn)
}

// Serve starts serving ln in a WaitGroup-tracked goroutine and returns a buffered
// error channel that receives any non-http.ErrServerClosed serve error and closes on exit.
func (s *Server) Serve(ln net.Listener) <-chan error {
	errCh := make(chan error, 1)
	if ln == nil {
		errCh <- errors.New("safehttp: nil listener")
		close(errCh)
		return errCh
	}
	if !s.started.CompareAndSwap(false, true) {
		errCh <- errors.New("safehttp: server already started")
		close(errCh)
		return errCh
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer close(errCh)
		var serveErr error
		if s.httpServer.TLSConfig != nil {
			serveErr = s.httpServer.ServeTLS(ln, "", "")
		} else {
			serveErr = s.httpServer.Serve(ln)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
	}()
	return errCh
}

// Shutdown executes ordered lock-free shutdown:
// 1. Atomically marks the server draining so /readyz immediately returns 503.
// 2. Calls http.Server.Shutdown(ctx) without holding any mutex across I/O.
// 3. Waits for the Serve goroutine to exit cleanly.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return errors.New("safehttp: nil shutdown context")
	}
	s.draining.Store(true)
	s.ready.Store(false)

	err := s.httpServer.Shutdown(ctx)
	if err != nil {
		_ = s.httpServer.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if s.draining.Load() || !s.ready.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"unavailable"}` + "\n"))
		return
	}
	if checkPtr := s.readinessCheck.Load(); checkPtr != nil && *checkPtr != nil {
		if err := (*checkPtr)(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"unavailable"}` + "\n"))
			return
		}
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ready"}` + "\n"))
}

// AntiDNSRebindingMiddleware rejects HTTP requests whose Host header does not match
// an exact allowlisted hostname or IP (ignoring optional port). If allowedHosts is empty,
// defaults strictly to loopback hosts ("localhost", "127.0.0.1", "::1").
func AntiDNSRebindingMiddleware(allowedHosts ...string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{})
	if len(allowedHosts) == 0 {
		allowed["localhost"] = struct{}{}
		allowed["127.0.0.1"] = struct{}{}
		allowed["::1"] = struct{}{}
	} else {
		for _, h := range allowedHosts {
			norm := normalizeHost(h)
			if norm != "" {
				allowed[norm] = struct{}{}
			}
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, err := extractHostWithoutPort(r.Host)
			if err != nil {
				http.Error(w, "forbidden host", http.StatusForbidden)
				return
			}
			if _, ok := allowed[host]; !ok {
				http.Error(w, "forbidden host", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func normalizeHost(h string) string {
	trimmed := strings.TrimSpace(h)
	trimmed = strings.TrimPrefix(trimmed, "[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(trimmed, "."))
}

func extractHostWithoutPort(hostHeader string) (string, error) {
	trimmed := strings.TrimSpace(hostHeader)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n/@\\") {
		return "", fmt.Errorf("%w: malformed host", ErrInvalidHost)
	}

	if strings.HasPrefix(trimmed, "[") {
		// Bracketed IPv6, with or without :port.
		if strings.HasSuffix(trimmed, "]") {
			inner := trimmed[1 : len(trimmed)-1]
			addr, err := netip.ParseAddr(inner)
			if err != nil || addr.Zone() != "" {
				return "", fmt.Errorf("%w: invalid IPv6 host", ErrInvalidHost)
			}
			return addr.Unmap().String(), nil
		}
		h, p, err := net.SplitHostPort(trimmed)
		if err != nil || !isValidPort(p) {
			return "", fmt.Errorf("%w: invalid IPv6 host:port", ErrInvalidHost)
		}
		addr, err := netip.ParseAddr(h)
		if err != nil || addr.Zone() != "" {
			return "", fmt.Errorf("%w: invalid IPv6 host", ErrInvalidHost)
		}
		return addr.Unmap().String(), nil
	}

	if strings.Count(trimmed, ":") == 1 {
		h, p, err := net.SplitHostPort(trimmed)
		if err != nil || h == "" || !isValidPort(p) {
			return "", fmt.Errorf("%w: invalid host:port", ErrInvalidHost)
		}
		return normalizeHost(h), nil
	}
	if strings.Contains(trimmed, ":") {
		// Unbracketed multi-colon IPv6 in Host header is invalid per RFC 9110.
		return "", fmt.Errorf("%w: unbracketed IPv6 host", ErrInvalidHost)
	}
	return normalizeHost(trimmed), nil
}

func isValidPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

// hardenTLSConfig clones cfg, enforces TLS 1.3 minimum, disables InsecureSkipVerify,
// and strips disallowed P-256 curves (falling back to pqc.CNSA2CurvePreferences).
func hardenTLSConfig(cfg *tls.Config) *tls.Config {
	cloned := cfg.Clone()
	if cloned.MinVersion < tls.VersionTLS13 {
		cloned.MinVersion = tls.VersionTLS13
	}
	cloned.InsecureSkipVerify = false
	if len(cloned.CurvePreferences) == 0 {
		cloned.CurvePreferences = pqc.CNSA2CurvePreferences()
	} else {
		filtered := make([]tls.CurveID, 0, len(cloned.CurvePreferences))
		for _, c := range cloned.CurvePreferences {
			if c == tls.CurveP256 || c == tls.SecP256r1MLKEM768 {
				continue
			}
			filtered = append(filtered, c)
		}
		if len(filtered) == 0 {
			filtered = pqc.CNSA2CurvePreferences()
		}
		cloned.CurvePreferences = filtered
	}
	return cloned
}
