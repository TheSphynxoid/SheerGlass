package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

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
// The gateways are kept in state_dir (EdgeGatewaysFile), so a restart of
// sheerglassd starts with the last ones known; a node that has not reported
// since this server started is asked to (ReportRequestHeader on its poll's
// answer), so a gateway that moved while the server was down is heard
// without waiting for the node's next event. Cloudflare's side (the
// tunnel's route to Caddy, the DNS record) does not depend on it: Caddy
// answers 404 for a host it does not route.

// EdgeGatewaysFile is the file in state_dir that keeps the gateways the
// nodes last reported (Options.EdgeGatewaysFile).
const EdgeGatewaysFile = "edge-gateways.json"

// ReportRequestHeader, set to "1" on a poll's answer, asks the agent to
// report after the poll: the server has not heard from the node since it
// started. An agent older than it ignores it.
const ReportRequestHeader = "Sheerglass-Report-Request"

// reportAskEvery is how often a node that has not reported since start is
// asked again (an agent older than the request never answers it).
const reportAskEvery = time.Minute

// reportedGateways is the last sg-edge gateway each node reported, loaded
// from file at start and written to it at each change.
type reportedGateways struct {
	mu sync.Mutex
	m  map[string]netip.Addr // node id -> gateway; absent: unknown
	// changes counts the changes note reported, so a decision made from
	// get can tell whether a gateway moved since (see epoch).
	changes uint64
	// file is where m is kept ("": memory only).
	file string
	// heard holds the nodes that reported since start; asked, when each
	// node not heard from was last asked to report.
	heard map[string]bool
	asked map[string]time.Time
	// refused is, by node, the gateway it last reported that is none of
	// sg-edge's gateway addresses (edgeGateways): it is never recorded, and
	// while it stands what dials the gateway (routes to the host, the
	// verifier) is closed. Memory only: the node's next report decides again.
	refused map[string]netip.Addr
}

// gatewaysFile is the form of EdgeGatewaysFile.
type gatewaysFile struct {
	Gateways []gatewayEntry `json:"gateways"`
}

// Org is what a file written before A2b names (a node then served one
// organisation); it is read and no longer written: a gateway is the node's.
type gatewayEntry struct {
	Org     string `json:"org,omitempty"`
	Node    string `json:"node"`
	Gateway string `json:"gateway"`
}

// load reads the gateways kept in file into g, which then keeps them there.
// A missing file is none known; an unreadable or malformed one is logged
// (by path) and none known: the gateways are then unknown, as before the
// file existed. Called before g is used.
func (g *reportedGateways) load(file string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.file = file
	if file == "" {
		return
	}
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var f gatewaysFile
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		log.Printf("sheerglassd: %s is not usable, so sg-edge's gateway is unknown until the ingress node reports it: %v", file, err)
		return
	}
	for _, e := range f.Gateways {
		a, err := netip.ParseAddr(e.Gateway)
		if err != nil || !a.Is4() || e.Node == "" {
			continue
		}
		if g.m == nil {
			g.m = map[string]netip.Addr{}
		}
		g.m[e.Node] = a
	}
}

// save writes m to file (atomically, 0600, owned like the state directory
// when run as root). Called with mu held. A failure is logged: the gateway
// is known in memory all the same.
func (g *reportedGateways) save() {
	if g.file == "" {
		return
	}
	f := gatewaysFile{Gateways: []gatewayEntry{}}
	for node, a := range g.m {
		f.Gateways = append(f.Gateways, gatewayEntry{Node: node, Gateway: a.String()})
	}
	slices.SortFunc(f.Gateways, func(a, b gatewayEntry) int { return strings.Compare(a.Node, b.Node) })
	b, err := json.MarshalIndent(f, "", "  ")
	if err == nil {
		err = writeGateways(g.file, append(b, '\n'))
	}
	if err != nil {
		// The file no longer says what is known: remove it, so the next
		// start treats the gateways as unknown rather than trusting a
		// stale one.
		if rerr := os.Remove(g.file); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			log.Printf("sheerglassd: keep the reported sg-edge gateways: %v; removing the stale %s also failed: %v", err, g.file, rerr)
			return
		}
		log.Printf("sheerglassd: keep the reported sg-edge gateways: %v; removed %s, so the next start waits for a report", err, g.file)
		return
	}
	chownLike(filepath.Dir(g.file), g.file)
}

// writeGateways writes EdgeGatewaysFile (a test may make it fail).
var writeGateways = func(path string, data []byte) error {
	return writeFileAtomic("edge gateways", path, data)
}

// heardFrom records that node nodeID reported since start.
func (g *reportedGateways) heardFrom(nodeID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.heard == nil {
		g.heard = map[string]bool{}
	}
	g.heard[nodeID] = true
	delete(g.asked, nodeID)
}

// askReport reports whether a poll's answer to node nodeID should ask it
// to report: it has not reported since start and was not asked within
// reportAskEvery. It records the ask.
func (g *reportedGateways) askReport(nodeID string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	k := nodeID
	if g.heard[k] {
		return false
	}
	if t, ok := g.asked[k]; ok && now.Sub(t) < reportAskEvery && now.Sub(t) >= 0 {
		return false
	}
	if g.asked == nil {
		g.asked = map[string]time.Time{}
	}
	g.asked[k] = now
	return true
}

// note records gw for node nodeID when it is one of allowed (sg-edge's
// gateway addresses, edgeGateways) and reports whether that changes what is
// known: a gateway newly known or moved, or a refusal made or lifted. An
// empty or invalid gw (an older agent, or sg-edge not there) changes
// nothing: the last known one stands until another is reported. A gw that
// is none of allowed (loopback, 0.0.0.0, another node's, any outside
// address) is never recorded: it is held as refused (refusedOf), and the
// last known one stands.
func (g *reportedGateways) note(nodeID, gw string, allowed []netip.Addr) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m == nil {
		g.m = map[string]netip.Addr{}
	}
	k := nodeID
	a, err := netip.ParseAddr(gw)
	if err != nil || !a.Is4() {
		return false
	}
	if !slices.Contains(allowed, a) {
		if g.refused == nil {
			g.refused = map[string]netip.Addr{}
		}
		was, had := g.refused[k]
		g.refused[k] = a
		if !had || was != a {
			g.changes++
			return true
		}
		return false
	}
	_, lifted := g.refused[k]
	delete(g.refused, k)
	old, ok := g.m[k]
	g.m[k] = a
	if !ok || old != a {
		g.changes++
		g.save()
		return true
	}
	if lifted {
		g.changes++
	}
	return lifted
}

// refusedOf returns the gateway node nodeID last reported that note
// refused, while no allowed one was reported since.
func (g *reportedGateways) refusedOf(nodeID string) (netip.Addr, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok := g.refused[nodeID]
	return a, ok
}

// epoch changes whenever a gateway is newly known or moves.
func (g *reportedGateways) epoch() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.changes
}

// get returns node nodeID's last reported gateway; ok is false when
// unknown.
func (g *reportedGateways) get(nodeID string) (netip.Addr, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a, ok := g.m[nodeID]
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
func (s *Service) gatePublic(ctx context.Context, nodeID string, pub *ingress.PublicEntry, direct *ingress.DirectEntry) (*ingress.PublicEntry, *ingress.DirectEntry, error) {
	if pub == nil && direct == nil {
		return nil, nil, nil
	}
	if gw, ok := s.edgeGW.get(nodeID); ok {
		if gw == listenAddr(s.publicListen) {
			return pub, direct, nil
		}
		return nil, nil, nil
	}
	a, err := s.assignment(ctx, nodeID)
	if unreadable(err) {
		// Neither guessed on, to an address that may not be sg-edge's, nor
		// off, which would stop the public Caddy: the node's next report has
		// the gateway.
		err = fmt.Errorf("the public entry's route can't be told before the node reports sg-edge's gateway: %w", err)
	}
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
	gw, ok := s.edgeGW.get(id)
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

// noteEdgeGateway records the sg-edge gateway nodeID reported, only when it
// is one of ingress.edge_subnet's gateway addresses (edgeGatewaysOf), and,
// when what is known of it changed and nodeID is the box's ingress node with the
// public entry (the default organisation's) on, or whose agent runs the
// verifier (which listens there, verify.go), or that hosts a route to its
// own host (which dials it, hostroutes.go), recomposes it so the route
// follows. Failures are logged: the report is not refused for them.
func (s *Service) noteEdgeGateway(ctx context.Context, nodeID, gw string) {
	def := s.settings.DefaultOrg()
	snap, err := s.snapshot(ctx, def)
	if err != nil {
		// What sg-edge's gateway may be can't be told: the report changes
		// nothing, and the gateway recorded before (or its refusal) stands
		// until a report that can be checked.
		logOnce("sheerglassd: node " + nodeID + " reported sg-edge's gateway, and the settings can't be read to check it; the gateway recorded before stands")
		return
	}
	if !s.edgeGW.note(nodeID, gw, edgeGatewaysOf(snap.Ingress.EdgeSubnet)) {
		return
	}
	if a, ok := s.edgeGW.refusedOf(nodeID); ok {
		log.Printf("sheerglassd: node %s reported %s as sg-edge's gateway, which is none of ingress.edge_subnet's gateway addresses; it is not recorded", nodeID, a)
	}
	public := snap.Public.Mode != settings.PublicOff && s.publicListen != ""
	verifies, err := s.st.NodeVerify(ctx, nodeID)
	if err != nil {
		return
	}
	if !public && !verifies {
		// A route to the node's own host dials the gateway (hostroutes.go).
		if used, err := s.boxRoutePorts(ctx, nodeID); err != nil || len(used) == 0 {
			return
		}
	}
	nodes, err := s.boxNodes(ctx)
	if err != nil || ingressNodeID(snap, nodes) != nodeID {
		return
	}
	if public {
		// Only the public entry's own route moving restarts its quiet
		// window (publicquiet.go).
		s.watchPublic()
	}
	if _, err := s.recompose(ctx, []string{nodeID}, nil, false); err != nil {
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
