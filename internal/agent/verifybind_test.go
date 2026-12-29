package agent

import (
	"net"
	"net/netip"
	"testing"
)

// The verifier's socket is bound to the interface that holds sg-edge's
// gateway (its bridge), found by that address alone: none, or more than one,
// is an error, and the verifier does not listen.
func TestVerifierInterfaceIsTheGateways(t *testing.T) {
	gw := netip.MustParseAddr("172.30.0.1")
	ifs := []ifaceAddrs{
		{name: "eth0", addrs: []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)}}},
		{name: "br-0123456789ab", addrs: []net.Addr{&net.IPNet{IP: net.ParseIP("172.30.0.1"), Mask: net.CIDRMask(16, 32)},
			&net.IPNet{IP: net.ParseIP("fd00::1"), Mask: net.CIDRMask(64, 128)}}},
	}
	if name, err := gatewayInterface(gw, ifs); err != nil || name != "br-0123456789ab" {
		t.Errorf("the bridge: %q, %v", name, err)
	}
	if name, err := gatewayInterface(netip.MustParseAddr("172.31.0.1"), ifs); err == nil {
		t.Errorf("an address no interface holds: %q", name)
	}
	twice := append(ifs, ifaceAddrs{name: "br-other", addrs: []net.Addr{&net.IPNet{IP: net.ParseIP("172.30.0.1"), Mask: net.CIDRMask(16, 32)}}})
	if name, err := gatewayInterface(gw, twice); err == nil {
		t.Errorf("an address two interfaces hold: %q", name)
	}
}
