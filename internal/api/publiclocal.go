package api

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
)

// The public entry is routed (Caddy's public route in tunnel mode, the
// direct entry's upstream) to public_listen only while its address is one
// of this host's own, right now: sheerglassd runs on the ingress node, so
// sg-edge's gateway is an address of this host once the network exists. An
// address that is not (a container's, such as .128 on an sg-edge made with
// gateway .1) would hand the public entry's traffic to whoever holds it.
// The listener itself may still bind it at boot (FreeBind); only routing is
// gated.

// InterfaceAddrs returns this host's interface addresses, unmapped.
func InterfaceAddrs() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		} else if ip, err := netip.ParseAddr(a.String()); err == nil {
			out = append(out, ip.Unmap())
		}
	}
	return out, nil
}

// EdgeGatewayHere returns the address in addrs inside edgeSubnet: on the
// ingress node, sg-edge's real gateway. ok is false when there is none (the
// network does not exist yet) or edgeSubnet does not parse.
func EdgeGatewayHere(edgeSubnet string, addrs []netip.Addr) (netip.Addr, bool) {
	p, err := netip.ParsePrefix(edgeSubnet)
	if err != nil {
		return netip.Addr{}, false
	}
	p = p.Masked()
	for _, a := range addrs {
		if p.Contains(a) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// listenIsLocal reports whether listen's address is in addrs.
func listenIsLocal(listen string, addrs []netip.Addr) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && slices.Contains(addrs, ip.Unmap())
}

// PublicListenNotLocal is the problem with listen when its address is not
// one of addrs (this host's), "" when it is. It names sg-edge's gateway here
// when edgeSubnet has one in addrs, else the command that prints it.
func PublicListenNotLocal(listen, edgeSubnet string, addrs []netip.Addr) string {
	if listenIsLocal(listen, addrs) {
		return ""
	}
	_, port, _ := net.SplitHostPort(listen)
	if gw, ok := EdgeGatewayHere(edgeSubnet, addrs); ok {
		return fmt.Sprintf("public_listen %s is not an address of this host; sg-edge's gateway here is %s, so set public_listen to %s",
			listen, gw, net.JoinHostPort(gw.String(), port))
	}
	return fmt.Sprintf("public_listen %s is not an address of this host (yet: sg-edge may not exist); set it to sg-edge's gateway, which `%s` prints",
		listen, edgeGatewayCommand)
}

// publicListenProblem is PublicListenNotLocal of this server's
// public_listen now, "" when it is local (or unset). A failed lookup is a
// problem too: the entry is not routed on a guess.
func (s *Service) publicListenProblem(edgeSubnet string) string {
	if s.publicListen == "" {
		return ""
	}
	lookup := s.localAddrs
	if lookup == nil {
		lookup = InterfaceAddrs
	}
	addrs, err := lookup()
	if err != nil {
		return fmt.Sprintf("public_listen %s: this host's addresses could not be read (%v)", s.publicListen, err)
	}
	return PublicListenNotLocal(s.publicListen, edgeSubnet, addrs)
}
