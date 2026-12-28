package spec

import (
	"fmt"
	"net/netip"
)

// A pinned subnet becomes a bridge on the node, and the node routes the
// whole range into it: a range the node or its peers use elsewhere would be
// sent to the app's containers. A pin is therefore a private range of a
// bridge's size. What the node itself uses (its addresses and routes, the
// control plane's address, its other networks) is checked by the agent,
// live, before it makes the network.
var (
	privateV4 = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	privateV6 = netip.MustParsePrefix("fc00::/7")
	// tailscaleV6 is the range Tailscale gives its nodes (its IPv4 range,
	// 100.64.0.0/10, is not private and is refused with the rest).
	tailscaleV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// InPrivateIPv4 reports whether p is an IPv4 range within one of the
// private ranges a pin may take (10.0.0.0/8, 172.16.0.0/12,
// 192.168.0.0/16).
func InPrivateIPv4(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() {
		return false
	}
	for _, r := range privateV4 {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// Widest pins: a Docker default pool is a /16; IPv6 takes a /48 at most.
const (
	widestV4 = 16
	widestV6 = 48
)

// checkSubnet returns why s may not be pinned as a network's ipv4_subnet
// (v6 false) or ipv6_subnet (v6 true), "" when it may.
func checkSubnet(s string, v6 bool) string {
	key, family := "ipv4_subnet", "IPv4"
	if v6 {
		key, family = "ipv6_subnet", "IPv6"
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return fmt.Sprintf("%s %q is not an address range like %s", key, s, map[bool]string{false: "172.28.0.0/24", true: "fd00:1::/64"}[v6])
	}
	p = p.Masked()
	if p.Addr().Is4In6() || p.Addr().Is4() == v6 {
		return fmt.Sprintf("%s %q is not an %s range", key, s, family)
	}
	if !v6 {
		if p.Bits() < widestV4 {
			return fmt.Sprintf("%s %q is wider than a /%d", key, s, widestV4)
		}
		for _, r := range privateV4 {
			if r.Contains(p.Addr()) {
				return ""
			}
		}
		return fmt.Sprintf("%s %q is not in a private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)", key, s)
	}
	if p.Bits() < widestV6 {
		return fmt.Sprintf("%s %q is wider than a /%d", key, s, widestV6)
	}
	if !privateV6.Contains(p.Addr()) {
		return fmt.Sprintf("%s %q is not in the private range fc00::/7", key, s)
	}
	if p.Overlaps(tailscaleV6) {
		return fmt.Sprintf("%s %q overlaps Tailscale's range %s", key, s, tailscaleV6)
	}
	return ""
}
