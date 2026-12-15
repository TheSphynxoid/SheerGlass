package notify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// ErrBlocked is wrapped by every refusal of a private address.
var ErrBlocked = errors.New("notify: private address")

// BlockedError is a refusal of a host that resolves to a private address,
// or (Own) to one of this machine's. Its text names the host and the
// setting that may allow it.
type BlockedError struct {
	Host string
	Own  bool
}

func (e *BlockedError) Error() string {
	what := "a private address"
	if e.Own {
		what = "an address of the SheerGlass box itself"
	}
	return "host " + e.Host + " resolves to " + what + "; an operator may allow it with the server setting notify.allowed_private_hosts"
}

func (e *BlockedError) Unwrap() error { return ErrBlocked }

// specialRanges are the ranges no notification may reach: every block of
// IANA's special-purpose address registries (IPv4 and IPv6), multicast, the
// reserved space and the deprecated forms. One table for all of them
// (TestBlockedCoversSpecialRanges checks it against the registries).
var specialRanges = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8",         // this network
		"10.0.0.0/8",        // private
		"100.64.0.0/10",     // CGNAT, Tailscale included
		"127.0.0.0/8",       // loopback
		"169.254.0.0/16",    // link-local, cloud metadata
		"172.16.0.0/12",     // private
		"192.0.0.0/24",      // IETF protocol assignments
		"192.0.2.0/24",      // documentation
		"192.31.196.0/24",   // AS112
		"192.52.193.0/24",   // AMT relays
		"192.88.99.0/24",    // 6to4 relays (deprecated)
		"192.168.0.0/16",    // private
		"192.175.48.0/24",   // AS112
		"198.18.0.0/15",     // benchmarking
		"198.51.100.0/24",   // documentation
		"203.0.113.0/24",    // documentation
		"224.0.0.0/4",       // multicast
		"240.0.0.0/4",       // reserved, broadcast included
		"::/96",             // unspecified, loopback, IPv4-compatible (deprecated)
		"::ffff:0:0/96",     // IPv4-mapped (Blocked unmaps one first)
		"::ffff:0:0:0/96",   // IPv4-translated (RFC 2765)
		"64:ff9b:1::/48",    // local-use NAT64
		"100::/64",          // discard-only
		"100:0:0:1::/64",    // dummy prefix
		"2001::/23",         // IETF protocol assignments: Teredo, ORCHID, benchmarking
		"2001:db8::/32",     // documentation
		"2002::/16",         // 6to4, which carries any IPv4 address
		"2620:4f:8000::/48", // AS112
		"3fff::/20",         // documentation
		"5f00::/16",         // segment routing
		"fc00::/7",          // unique local, fd00:ec2::254 included
		"fe80::/10",         // link-local
		"fec0::/10",         // site-local (deprecated)
		"ff00::/8",          // multicast
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// nat64 is the well-known NAT64 prefix: its last 32 bits are an IPv4
// address, checked as such. globalV6 is the only part of IPv6 that is
// assigned for global unicast: anything else is blocked.
var (
	nat64    = netip.MustParsePrefix("64:ff9b::/96")
	globalV6 = netip.MustParsePrefix("2000::/3")
)

// carried is ip with no zone, or the IPv4 address it carries (IPv4-mapped, or
// inside the NAT64 prefix).
func carried(ip netip.Addr) netip.Addr {
	ip = ip.Unmap().WithZone("")
	if nat64.Contains(ip) {
		b := ip.As16()
		ip = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	return ip
}

// Blocked reports whether ip is one no notification may reach: anything
// but a global unicast address outside specialRanges. An IPv4-mapped IPv6
// address, and an IPv4 address inside the NAT64 prefix, are checked as the
// IPv4 address they carry. An invalid address is blocked.
func Blocked(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = carried(ip)
	if ip.Is6() && !globalV6.Contains(ip) {
		return true
	}
	for _, p := range specialRanges {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ownAddrs are this machine's addresses, on every interface.
func ownAddrs() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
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
// system's. Own lists this machine's addresses, which are refused too, its
// public ones included: a port the host's firewall closes to the outside is
// open to the box itself. nil reads them from the interfaces.
type Egress struct {
	Allowed  []string
	Resolver Resolver
	Own      func() ([]netip.Addr, error)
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
	own := e.Own
	if own == nil {
		own = ownAddrs
	}
	mine, err := own()
	if err != nil {
		return nil, fmt.Errorf("notify: read this machine's addresses: %w", err)
	}
	for _, a := range addrs {
		if slices.Contains(mine, carried(a)) {
			return nil, &BlockedError{Host: host, Own: true}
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
// proxy and follows no redirect: a 3xx comes back as the response. It asks
// for no compression and unpacks none, so what an answer holds is what came
// over the wire, and it bounds the headers; whoever reads the body bounds it
// (answerMax).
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
			DisableCompression:    true,

			MaxResponseHeaderBytes: answerMax,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
