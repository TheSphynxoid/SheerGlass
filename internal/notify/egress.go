package notify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// ErrBlocked is wrapped by every refusal of a private address.
var ErrBlocked = errors.New("notify: private address")

// BlockedError is a refusal of a host that resolves to a private address.
// Its text names the host and the setting that may allow it.
type BlockedError struct{ Host string }

func (e *BlockedError) Error() string {
	return "host " + e.Host + " resolves to a private address; an operator may allow it with the server setting notify.allowed_private_hosts"
}

func (e *BlockedError) Unwrap() error { return ErrBlocked }

// blockedPrefixes are the ranges no notification may reach, besides what
// netip's own predicates cover (loopback, private, link-local, multicast,
// unspecified).
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT, Tailscale included
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), // link-local, cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), // IETF protocol assignments
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"), // multicast
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fc00::/7"),  // unique local, fd00:ec2::254 included
	netip.MustParsePrefix("fe80::/10"), // link-local
	netip.MustParsePrefix("ff00::/8"),  // multicast
	netip.MustParsePrefix("::/96"),     // IPv4-compatible (deprecated)
	// IPv4-mapped. Blocked fails closed on it, though Blocked unmaps a
	// mapped address before the check, so it is checked as IPv4.
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated (RFC 2765)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64 (RFC 8215)
}

// nat64 is the well-known NAT64 prefix: its last 32 bits are an IPv4
// address, checked as such.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Blocked reports whether ip is one no notification may reach: loopback,
// private, link-local, CGNAT, multicast, unspecified, 0.0.0.0/8, broadcast
// or cloud metadata. An IPv4-mapped IPv6 address, and an IPv4 address
// inside the NAT64 prefix, are checked as the IPv4 address they carry. An
// invalid address is blocked.
func Blocked(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap().WithZone("")
	if nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Resolver looks a host name up. *net.Resolver is one; tests pass a fake,
// so they never do real DNS.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Egress is the way out for every notification connection (Shoutrrr,
// webhook, SMTP). It refuses a private address at save (CheckHost, on the
// host typed) and at each dial (DialContext, on the address it dials), so a
// name that resolves public at save and private later is still refused.
//
// Allowed lists host names (or literal addresses) exempt from the check:
// the server setting notify.allowed_private_hosts. Resolver is nil for the
// system's.
type Egress struct {
	Allowed  []string
	Resolver Resolver
}

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// allowed reports whether host is exempt from the check.
func (e Egress) allowed(host string) bool {
	h := normHost(host)
	if h == "" {
		return false
	}
	for _, a := range e.Allowed {
		if normHost(a) == h {
			return true
		}
	}
	return false
}

func (e Egress) resolver() Resolver {
	if e.Resolver != nil {
		return e.Resolver
	}
	return net.DefaultResolver
}

// resolve returns host's addresses (a literal address as itself), and
// refuses the lot if any is blocked and the host is not allowed.
func (e Egress) resolve(ctx context.Context, network, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return nil, errors.New("notify: no host")
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		ipnet := "ip"
		switch network {
		case "tcp4", "udp4":
			ipnet = "ip4"
		case "tcp6", "udp6":
			ipnet = "ip6"
		}
		addrs, err = e.resolver().LookupNetIP(ctx, ipnet, host)
		if err != nil {
			return nil, fmt.Errorf("notify: look up %s: %w", host, err)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("notify: look up %s: no address", host)
		}
	}
	if e.allowed(host) {
		return addrs, nil
	}
	for _, a := range addrs {
		if Blocked(a) {
			return nil, &BlockedError{Host: host}
		}
	}
	return addrs, nil
}

// CheckHost refuses a host that is or resolves to a private address, unless
// it is allowed. It runs at save, on the host as typed.
func (e Egress) CheckHost(ctx context.Context, host string) error {
	_, err := e.resolve(ctx, "tcp", host)
	return err
}

// dialTimeout bounds one connection attempt.
const dialTimeout = 10 * time.Second

// DialContext resolves addr's host once, refuses it if any of its addresses
// is blocked (unless the host is allowed), and dials the checked addresses
// by IP, in order, until one answers: the address dialled is always one
// that was checked.
func (e Egress) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("notify: dial: %w", err)
	}
	addrs, err := e.resolve(ctx, network, host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: dialTimeout}
	var last error
	for _, a := range addrs {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
		if err == nil {
			return c, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

// HTTPClient is a client that connects only through DialContext, uses no
// proxy and follows no redirect: a 3xx comes back as the response.
func (e Egress) HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           e.DialContext,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   dialTimeout,
			ResponseHeaderTimeout: timeout,
			MaxIdleConns:          4,
			IdleConnTimeout:       90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
