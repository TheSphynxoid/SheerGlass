package api

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// The public entry is routed (Caddy's public route in tunnel mode, the
// sg-caddy-public container in direct mode) to public_listen only when its
// address is sg-edge's real gateway, as the ingress node's agent last
// reported it (Report.EdgeGateway, read from Docker). Any other address on
// sg-edge may be a container's (.128 is the first container's on a network
// made with gateway .1), which would then get the public entry's traffic.
//
//   - Known and equal: routed.
//   - Known and different: not routed (the route is removed), and Status
//     names the reported gateway. A save turning the entry on is refused.
//   - Unknown (no report since this server started, or an agent too old to
//     send it): what is stored is kept, neither added nor removed, and
//     Status says why.
//
// A report whose gateway differs from the last known one recomposes the
// ingress node, so a recreated sg-edge or a reboot heals without a deploy.
// The gateways are kept in memory only: a node reports within seconds of a
// start. Cloudflare's side (the tunnel's route to Caddy, the DNS record)
// does not depend on it: Caddy answers 404 for a host it does not route.

// reportedGateways is the last sg-edge gateway each node reported since start.
type reportedGateways struct {
	mu sync.Mutex
	m  map[string]netip.Addr // nodeKey(org, node) -> gateway; absent: unknown
	// changes counts the changes note reported, so a decision made from
	// get can tell whether a gateway moved since (see epoch).
	changes uint64
}

// note records gw for org's node and reports whether it is a gateway that
// differs from the last one known. An empty or invalid gw (an older agent,
// or sg-edge not there) changes nothing: the last known one stands until
// another is reported.
func (g *reportedGateways) note(org, nodeID, gw string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m == nil {
		g.m = map[string]netip.Addr{}
	}
	k := nodeKey(org, nodeID)
	a, err := netip.ParseAddr(gw)
	if err != nil || !a.Is4() {
		return false
	}
	old, ok := g.m[k]
	g.m[k] = a
	if !ok || old != a {
		g.changes++
		return true
	}
	return false
}

// epoch changes whenever a gateway is newly known or moves.
func (g *reportedGateways) epoch() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.changes
}

// get returns org's node's last reported gateway; ok is false when unknown.
func (g *reportedGateways) get(org, nodeID string) (netip.Addr, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok := g.m[nodeKey(org, nodeID)]
	return a, ok
}

// listenAddr is public_listen's IP (invalid when it does not parse).
func listenAddr(listen string) netip.Addr {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return netip.Addr{}
	}
	a, _ := netip.ParseAddr(host)
	return a
}

// gatePublic returns the public entries the ingress node nodeID is
// composed with (see the top of this file): pub and direct when
// public_listen is its reported gateway, none when it is not, and, when the
// gateway is unknown, those its stored assignment already routes.
func (s *Service) gatePublic(ctx context.Context, org, nodeID string, pub *ingress.PublicEntry, direct *ingress.DirectEntry) (*ingress.PublicEntry, *ingress.DirectEntry, error) {
	if pub == nil && direct == nil {
		return nil, nil, nil
	}
	if gw, ok := s.edgeGW.get(org, nodeID); ok {
		if gw == listenAddr(s.publicListen) {
			return pub, direct, nil
		}
		return nil, nil, nil
	}
	a, err := s.assignment(ctx, org, nodeID)
	if err != nil || a == nil {
		return nil, nil, err
	}
	dial := `"` + s.publicListen + `"`
	routes := func(name string) bool {
		for _, c := range a.Containers {
			if c.Name != name {
				continue
			}
			for _, f := range c.Files {
				if strings.Contains(string(f.Content), dial) {
					return true
				}
			}
		}
		return false
	}
	if pub != nil && !routes(ingress.CaddyName) {
		pub = nil
	}
	if direct != nil && !routes(ingress.CaddyPublicName) {
		direct = nil
	}
	return pub, direct, nil
}

// publicGatewayProblem is why the public entry of snap is not routed as
// configured ("" when it is, or it is off): public_listen is not the
// gateway the ingress node reported, or the ingress node has not reported
// one. kind is the Status warning's kind.
func (s *Service) publicGatewayProblem(ctx context.Context, org string, snap *settings.Snapshot) (kind, msg string, err error) {
	if snap.Public.Mode == settings.PublicOff || s.publicListen == "" || org != s.settings.DefaultOrg() {
		return "", "", nil
	}
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return "", "", err
	}
	id := ingressNodeID(snap, nodes)
	if id == "" {
		return "", "", nil
	}
	gw, ok := s.edgeGW.get(org, id)
	if !ok {
		return WarnEdgeGatewayUnknown, fmt.Sprintf("The public entry is on and waiting for node %s to report sg-edge's gateway, which it has not done since sheerglassd started "+
			"(its agent may be older than 0.11.1, or sg-edge does not exist yet). Until it does, a route already in place is kept and none is added, "+
			"so the entry may not be reachable yet; the report routes it when public_listen is that gateway", snap.Ingress.Node), nil
	}
	if gw == listenAddr(s.publicListen) {
		return "", "", nil
	}
	_, port, _ := net.SplitHostPort(s.publicListen)
	return WarnPublicListenNotGateway, fmt.Sprintf("public_listen %s is not sg-edge's gateway %s (reported by node %s), so the public entry is not routed: "+
		"set public_listen to %s in sheerglassd.yaml, run `sheerglassd install-units` and restart sheerglassd",
		s.publicListen, gw, snap.Ingress.Node, net.JoinHostPort(gw.String(), port)), nil
}

// noteEdgeGateway records the sg-edge gateway nodeID reported and, when it
// is a known one that changed and nodeID is org's ingress node with the
// public entry on, recomposes it so the route follows. Failures are logged:
// the report is not refused for them.
func (s *Service) noteEdgeGateway(ctx context.Context, org, nodeID, gw string) {
	if !s.edgeGW.note(org, nodeID, gw) {
		return
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil || snap.Public.Mode == settings.PublicOff || s.publicListen == "" {
		return
	}
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil || ingressNodeID(snap, nodes) != nodeID {
		return
	}
	if _, err := s.recompose(ctx, org, []string{nodeID}, false); err != nil {
		log.Printf("sheerglassd: node %s: recompose after its sg-edge gateway changed: %v", nodeID, err)
	}
}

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
// ingress node, sg-edge's gateway. ok is false when there is none (the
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

// PublicListenNotGatewayHere is the problem with listen when sg-edge's
// gateway on this host (an address of addrs in edgeSubnet) is another
// address, "" when it is listen's or sg-edge is not there: install-units
// and upgrade warn of it.
func PublicListenNotGatewayHere(listen, edgeSubnet string, addrs []netip.Addr) string {
	gw, ok := EdgeGatewayHere(edgeSubnet, addrs)
	if !ok || gw == listenAddr(listen) {
		return ""
	}
	_, port, _ := net.SplitHostPort(listen)
	return fmt.Sprintf("public_listen %s is not sg-edge's gateway %s on this host, so set public_listen to %s",
		listen, gw, net.JoinHostPort(gw.String(), port))
}
