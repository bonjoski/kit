package safehttp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/bonjoski/kit/pqc"
)

const (
	defaultClientTimeout         = 30 * time.Second
	defaultDialTimeout           = 10 * time.Second
	defaultResponseHeaderTimeout = 15 * time.Second
	defaultTLSHandshakeTimeout   = 10 * time.Second
	defaultIdleConnTimeout       = 90 * time.Second
	defaultMaxIdleConns          = 100
	maxAllowedRedirects          = 10
)

type clientConfig struct {
	timeout               time.Duration
	dialTimeout           time.Duration
	responseHeaderTimeout time.Duration
	tlsHandshakeTimeout   time.Duration
	idleConnTimeout       time.Duration
	maxIdleConns          int
	maxRedirects          int
	allowHTTPRedirects    bool
	loopbackOnly          bool
	tlsConfig             *tls.Config
	resolver              Resolver
	proxyFunc             func(*http.Request) (*url.URL, error)
}

// Option configures a hardened *http.Client built by NewClient or NewLoopbackClientWithOptions.
type Option func(*clientConfig)

// WithTimeout sets the overall HTTP client request timeout (default 30s).
func WithTimeout(d time.Duration) Option {
	return func(c *clientConfig) { c.timeout = d }
}

// WithDialTimeout sets the TCP dial timeout (default 10s).
func WithDialTimeout(d time.Duration) Option {
	return func(c *clientConfig) { c.dialTimeout = d }
}

// WithResponseHeaderTimeout sets http.Transport.ResponseHeaderTimeout (default 15s).
func WithResponseHeaderTimeout(d time.Duration) Option {
	return func(c *clientConfig) { c.responseHeaderTimeout = d }
}

// WithTLSConfig sets a custom *tls.Config (cloned defensively; MinVersion is kept >= TLS 1.3
// and InsecureSkipVerify is forced false).
func WithTLSConfig(cfg *tls.Config) Option {
	return func(c *clientConfig) {
		if cfg != nil {
			c.tlsConfig = cfg.Clone()
		}
	}
}

// WithMaxRedirects enables validated redirect following up to n hops (clamped to [0, 10]).
// By default maxRedirects is 0 (fail-closed: CheckRedirect returns http.ErrUseLastResponse).
func WithMaxRedirects(n int) Option {
	return func(c *clientConfig) { c.maxRedirects = n }
}

// WithAllowHTTPRedirects permits HTTP (non-HTTPS) redirect targets when redirects are enabled.
func WithAllowHTTPRedirects(allow bool) Option {
	return func(c *clientConfig) { c.allowHTTPRedirects = allow }
}

// WithResolver injects a custom DNS resolver (useful for deterministic testing).
func WithResolver(r Resolver) Option {
	return func(c *clientConfig) { c.resolver = r }
}

// WithProxy sets an explicit transport Proxy function. By default Proxy is nil (no env proxy).
func WithProxy(fn func(*http.Request) (*url.URL, error)) Option {
	return func(c *clientConfig) { c.proxyFunc = fn }
}

func defaultClientConfig() clientConfig {
	return clientConfig{
		timeout:               defaultClientTimeout,
		dialTimeout:           defaultDialTimeout,
		responseHeaderTimeout: defaultResponseHeaderTimeout,
		tlsHandshakeTimeout:   defaultTLSHandshakeTimeout,
		idleConnTimeout:       defaultIdleConnTimeout,
		maxIdleConns:          defaultMaxIdleConns,
		maxRedirects:          0,
		resolver:              net.DefaultResolver,
	}
}

// NewClient constructs an SSRF-hardened *http.Client that blocks private, loopback,
// link-local/IMDS, CGNAT, NAT64, multicast, and reserved IPs via resolved-IP pinning
// plus net.Dialer.Control. It never mutates http.DefaultClient.
func NewClient(opts ...Option) (*http.Client, error) {
	cfg := defaultClientConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return buildClient(cfg)
}

// NewLoopbackClient constructs an *http.Client strictly pinned to loopback
// destinations (127.0.0.0/8 and ::1) with Proxy disabled and redirects blocked.
func NewLoopbackClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultClientTimeout
	}
	client, err := NewLoopbackClientWithOptions(WithTimeout(timeout))
	if err != nil {
		// Unreachable with valid positive timeout; build safe fallback without panicking.
		cfg := defaultClientConfig()
		cfg.timeout = timeout
		cfg.loopbackOnly = true
		client, _ = buildClient(cfg)
	}
	return client
}

// NewLoopbackClientWithOptions constructs a loopback-pinned *http.Client with custom options.
func NewLoopbackClientWithOptions(opts ...Option) (*http.Client, error) {
	cfg := defaultClientConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	cfg.loopbackOnly = true
	// Loopback clients never route through ambient or external proxies.
	cfg.proxyFunc = nil
	return buildClient(cfg)
}

func buildClient(cfg clientConfig) (*http.Client, error) {
	if cfg.timeout <= 0 {
		return nil, fmt.Errorf("safehttp: timeout must be positive, got %v", cfg.timeout)
	}
	if cfg.dialTimeout <= 0 {
		return nil, fmt.Errorf("safehttp: dial timeout must be positive, got %v", cfg.dialTimeout)
	}
	if cfg.responseHeaderTimeout < 0 {
		return nil, fmt.Errorf("safehttp: response header timeout must be non-negative")
	}
	if cfg.maxRedirects < 0 || cfg.maxRedirects > maxAllowedRedirects {
		return nil, fmt.Errorf("safehttp: maxRedirects must be in [0, %d], got %d", maxAllowedRedirects, cfg.maxRedirects)
	}
	if cfg.resolver == nil {
		cfg.resolver = net.DefaultResolver
	}

	tlsCfg := cfg.tlsConfig
	if tlsCfg == nil {
		tlsCfg = pqc.ClientTLSConfig()
	} else {
		tlsCfg = hardenTLSConfig(tlsCfg)
	}

	controlFn := SafeControl
	if cfg.loopbackOnly {
		controlFn = LoopbackControl
	}
	dialer := &net.Dialer{
		Timeout:   cfg.dialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   controlFn,
	}

	transport := &http.Transport{
		Proxy:                 cfg.proxyFunc,
		DialContext:           pinnedDialContext(dialer, cfg.resolver, cfg.loopbackOnly),
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          cfg.maxIdleConns,
		IdleConnTimeout:       cfg.idleConnTimeout,
		TLSHandshakeTimeout:   cfg.tlsHandshakeTimeout,
		ResponseHeaderTimeout: cfg.responseHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	checkRedirect := func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if cfg.maxRedirects > 0 {
		maxHops := cfg.maxRedirects
		allowHTTP := cfg.allowHTTPRedirects
		loopbackOnly := cfg.loopbackOnly
		resolver := cfg.resolver
		checkRedirect = func(req *http.Request, via []*http.Request) error {
			return validateRedirect(req, via, maxHops, allowHTTP, loopbackOnly, resolver)
		}
	}

	return &http.Client{
		Timeout:       cfg.timeout,
		Transport:     transport,
		CheckRedirect: checkRedirect,
	}, nil
}

// pinnedDialContext resolves the host once, verifies EVERY resolved IP against
// the SSRF or loopback policy, and dials the validated IP directly so DNS rebinding
// between lookup and connect() is impossible (defense-in-depth with Dialer.Control).
func pinnedDialContext(dialer *net.Dialer, resolver Resolver, loopbackOnly bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("safehttp: invalid address %q: %w", addr, err)
		}

		addrs, err := resolveAndValidateHost(ctx, resolver, host, loopbackOnly)
		if err != nil {
			return nil, err
		}

		var lastErr error
		for _, ip := range addrs {
			target := net.JoinHostPort(ip.Unmap().String(), port)
			conn, dialErr := dialer.DialContext(ctx, network, target)
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
			if ctx.Err() != nil {
				return nil, dialErr
			}
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("safehttp: no dialable addresses for host %q", host)
	}
}

func resolveAndValidateHost(ctx context.Context, resolver Resolver, host string, loopbackOnly bool) ([]netip.Addr, error) {
	if addr, ok := parseHostAddr(host); ok {
		if err := validateAddrPolicy(addr, loopbackOnly); err != nil {
			return nil, err
		}
		return []netip.Addr{addr.Unmap()}, nil
	}

	addrs, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("safehttp: resolve host %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("safehttp: no IP addresses resolved for host %q", host)
	}

	validated := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if vErr := validateAddrPolicy(a, loopbackOnly); vErr != nil {
			return nil, fmt.Errorf("%w: host %q resolved to %s", vErr, host, a.Unmap())
		}
		validated = append(validated, a.Unmap())
	}
	return validated, nil
}

func validateAddrPolicy(addr netip.Addr, loopbackOnly bool) error {
	if loopbackOnly {
		if !IsLoopbackAddr(addr) {
			return ErrNonLoopback
		}
		return nil
	}
	if IsBlockedAddr(addr) {
		return ErrBlockedIP
	}
	return nil
}

func validateRedirect(req *http.Request, via []*http.Request, maxHops int, allowHTTP, loopbackOnly bool, resolver Resolver) error {
	if len(via) >= maxHops {
		return fmt.Errorf("%w (%d)", ErrTooManyRedirects, maxHops)
	}
	if req == nil || req.URL == nil {
		return errors.New("safehttp: redirect request has nil URL")
	}

	scheme := strings.ToLower(req.URL.Scheme)
	allowedScheme := scheme == "https" || (allowHTTP && scheme == "http")
	if !allowedScheme {
		return fmt.Errorf("%w: %q", ErrInsecureRedirectScheme, req.URL.Scheme)
	}

	host := req.URL.Hostname()
	if host == "" {
		return errors.New("safehttp: redirect URL has empty host")
	}

	if len(via) > 0 && via[0] != nil && via[0].URL != nil {
		if !sameOrigin(via[0].URL, req.URL) {
			req.Header.Del("Authorization")
			req.Header.Del("Proxy-Authorization")
			req.Header.Del("Cookie")
		}
	}

	if _, err := resolveAndValidateHost(req.Context(), resolver, host, loopbackOnly); err != nil {
		return err
	}
	return nil
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}
