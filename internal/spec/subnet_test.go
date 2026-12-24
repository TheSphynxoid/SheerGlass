package spec

import (
	"strings"
	"testing"
)

// TestPinnedSubnetStaysPrivate: a pinned subnet becomes a bridge on the
// node, and the node routes the whole range into it. Only a private range
// of a bridge's size may be pinned: never a public range, loopback,
// link-local, multicast, the shared range Tailscale uses, or one wider than
// a /16 (IPv4) or a /48 (IPv6). A node's own addresses and routes are
// checked by the agent, live, before it makes the network.
func TestPinnedSubnetStaysPrivate(t *testing.T) {
	net := func(v4, v6 string) *App {
		return &App{Name: "shop", Networks: map[string]Network{"default": {IPv4Subnet: v4, IPv6Subnet: v6}}}
	}
	for _, ok := range []struct{ v4, v6 string }{
		{"172.28.0.0/24", "fd00:6761:6c65::/64"},
		{"10.20.0.0/16", ""},
		{"192.168.77.0/30", ""},
		{"", "fd12:3456:789a::/48"},
		{"172.28.0.5/24", ""}, // the network's address is taken from it
	} {
		if err := net(ok.v4, ok.v6).Validate(nil); err != nil {
			t.Errorf("%s %s refused: %v", ok.v4, ok.v6, err)
		}
	}
	for _, bad := range []struct{ v4, v6, why string }{
		{"0.0.0.0/1", "", "ipv4_subnet"},
		{"0.0.0.0/0", "", "ipv4_subnet"},
		{"198.51.100.0/30", "", "private"},
		{"8.8.8.0/24", "", "private"},
		{"127.0.0.0/24", "", "private"},
		{"169.254.0.0/24", "", "private"},
		{"224.0.0.0/24", "", "private"},
		{"100.64.0.0/24", "", "private"},
		{"100.100.100.0/30", "", "private"},
		{"10.0.0.0/8", "", "/16"},
		{"172.16.0.0/12", "", "/16"},
		{"not-a-range", "", "ipv4_subnet"},
		{"fd00::/64", "", "IPv4"},
		{"::ffff:10.0.0.0/120", "", "IPv4"},
		{"", "2001:db8::/64", "private"},
		{"", "fe80::/64", "private"},
		{"", "::1/128", "private"},
		{"", "ff02::/64", "private"},
		{"", "fd7a:115c:a1e0::/64", "Tailscale"},
		{"", "fd00::/8", "/48"},
		{"", "10.0.0.0/24", "IPv6"},
	} {
		err := net(bad.v4, bad.v6).Validate(nil)
		if err == nil || !strings.Contains(err.Error(), bad.why) {
			t.Errorf("%s %s: err = %v, want one naming %q", bad.v4, bad.v6, err, bad.why)
		}
	}
}
