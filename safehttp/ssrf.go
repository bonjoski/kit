// Package safehttp provides SSRF-hardened HTTP clients with net.Dialer.Control
// and anti-DNS-rebinding pinning, pinned loopback clients, hardened 5-timeout
// HTTP servers with /healthz and /readyz probes, and bounded body readers.
package safehttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

var (
	// ErrBlockedIP is returned when a destination resolves to a disallowed IP range.
	ErrBlockedIP = errors.New("safehttp: destination IP address blocked")
	// ErrNonLoopback is returned by a loopback client when a target is not loopback.
	ErrNonLoopback = errors.New("safehttp: destination is not a loopback address")
	// ErrTooManyRedirects is returned when the configured redirect cap is exceeded.
	ErrTooManyRedirects = errors.New("safehttp: redirect limit exceeded")
	// ErrInsecureRedirectScheme is returned when redirecting to a disallowed scheme.
	ErrInsecureRedirectScheme = errors.New("safehttp: insecure redirect scheme rejected")
	// ErrBodyTooLarge is returned when an HTTP payload exceeds the configured byte cap.
	ErrBodyTooLarge = errors.New("safehttp: body exceeds byte limit")
	// ErrInvalidHost is returned when a Host header fails anti-DNS-rebinding validation.
	ErrInvalidHost = errors.New("safehttp: host header rejected")
)

// Resolver resolves hostnames into IP addresses. net.DefaultResolver satisfies this interface.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

var ipv6GlobalUnicastPrefix = netip.MustParsePrefix("2000::/3")

var blockedIPv4Prefixes = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // IPv4 "This" network (RFC 1122)
	netip.MustParsePrefix("10.0.0.0/8"),      // IPv4 Private (RFC 1918)
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT / shared address space / cloud IMDS (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),     // IPv4 Loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // IPv4 Link-Local & Cloud Metadata (RFC 3927)
	netip.MustParsePrefix("172.16.0.0/12"),   // IPv4 Private (RFC 1918)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 (RFC 5737)
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 Relay Anycast (RFC 7526)
	netip.MustParsePrefix("192.168.0.0/16"),  // IPv4 Private (RFC 1918)
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 (RFC 5737)
	netip.MustParsePrefix("224.0.0.0/4"),     // IPv4 Multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // IPv4 Reserved & Broadcast
}

// Special-purpose sub-prefixes within IPv6 global unicast (2000::/3).
// Everything outside 2000::/3 (including ::/96, ::ffff:0:0:0/96, 64:ff9b::/96,
// 64:ff9b:1::/48, 100::/64, 5f00::/16, fc00::/7, fe80::/10, fec0::/10, ff00::/8)
// is denied by default via the 2000::/3 allowlist.
var blockedIPv6SpecialPrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("2001::/32"),     // Teredo Tunneling (RFC 4380)
	netip.MustParsePrefix("2001:2::/48"),   // Benchmarking (RFC 5180)
	netip.MustParsePrefix("2001:10::/28"),  // ORCHID (RFC 4843)
	netip.MustParsePrefix("2001:20::/28"),  // ORCHIDv2 (RFC 7343)
	netip.MustParsePrefix("2001:db8::/32"), // Documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),     // 6to4 Tunneling (RFC 3056)
	netip.MustParsePrefix("3fff::/20"),     // Documentation (RFC 9637)
}

// IsBlockedAddr reports whether addr is invalid, non-global-unicast, loopback,
// private, link-local, IMDS, CGNAT, NAT64/6to4/Teredo/SRv6, multicast, or reserved.
// For IPv6, enforces a default-deny allowlist restricted strictly to public 2000::/3
// minus IANA special-purpose sub-prefixes.
func IsBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	if addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()

	if !addr.IsGlobalUnicast() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	if addr.Is4() {
		for _, prefix := range blockedIPv4Prefixes {
			if prefix.Contains(addr) {
				return true
			}
		}
		return false
	}
	// IPv6 default-deny: must be inside global unicast 2000::/3 and not special-purpose.
	if !ipv6GlobalUnicastPrefix.Contains(addr) {
		return true
	}
	for _, prefix := range blockedIPv6SpecialPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// IsBlockedIP reports whether ip falls into any blocked SSRF range.
func IsBlockedIP(ip net.IP) bool {
	if len(ip) == 0 {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsBlockedAddr(addr)
}

// IsLoopbackAddr reports whether addr is strictly a loopback address (127.0.0.0/8 or ::1)
// with no zone identifier.
func IsLoopbackAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback()
}

func parseHostAddr(host string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr, true
	}
	return netip.Addr{}, false
}

// SafeControl is a net.Dialer.Control hook that rejects non-public/SSRF IP
// destinations immediately before socket connect().
func SafeControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("safehttp: invalid destination %q: %w", address, err)
	}
	addr, ok := parseHostAddr(host)
	if !ok {
		return fmt.Errorf("safehttp: non-IP destination %q in dialer control", host)
	}
	if IsBlockedAddr(addr) {
		return fmt.Errorf("%w: %s", ErrBlockedIP, addr.Unmap())
	}
	return nil
}

// LoopbackControl is a net.Dialer.Control hook that permits ONLY loopback IP
// destinations (127.0.0.0/8 or ::1) immediately before socket connect().
func LoopbackControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("safehttp: invalid destination %q: %w", address, err)
	}
	addr, ok := parseHostAddr(host)
	if !ok {
		return fmt.Errorf("safehttp: non-IP destination %q in loopback control", host)
	}
	if !IsLoopbackAddr(addr) {
		return fmt.Errorf("%w: %s", ErrNonLoopback, addr.Unmap())
	}
	return nil
}
