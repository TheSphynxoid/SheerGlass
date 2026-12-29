package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Routes to a port of the ingress host (spec.App.Routes, v0.21.0): a domain
// sg-caddy sends to "<edge gateway>:<port>", for something SheerGlass does
// not run (an owner's backoffice), behind the route's own list. The edge
// gateway is the one the ingress node reported (publiclocal.go), never
// loopback (Caddy's own), a container or another node. Only an operator
// deploys an app that has routes, and only in the default organisation:
// the host is the box's. A route never reaches a port of SheerGlass's own
// listeners or Docker's API (boxPorts). A route that can't be served (no
// gateway known, a port refused since, a list that can't be built) is
// closed, the fixed 403, and Status says why (WarnRouteClosed).

// The words of a closed route: why it answers the fixed 403 to every
// request. WarnRouteClosed's message names one in parentheses.
const (
	RouteGatewayUnknown  = "gateway-unknown"
	RouteGatewayRefused  = "gateway-refused"
	RoutePortRefused     = "port-refused"
	RouteListUnbuildable = "list-unbuildable"
	RouteOutsideBoxOrg   = "outside-box-org"
	RouteSpecUnreadable  = "spec-unreadable"
)

// serverPorts are this server's own listeners: the private listener
// (listen) and the public one (public_listen), as sheerglassd.yaml gives
// them.
type serverPorts struct {
	listen, publicListen string
}

// serverPorts are s's listeners.
func (s *Service) serverPorts() serverPorts {
	return serverPorts{listen: s.listen, publicListen: s.publicListen}
}

// boxPorts are the ports no route may reach, each with whose it is: the
// server's listeners (srv), the verifier's, Caddy's local port and the
// telemetry stores' under snap (the default organisation's settings; nil
// for none), the public entry's 80 and 443, and Docker's API (2375, 2376),
// which a host may have opened.
func boxPorts(snap *settings.Snapshot, srv serverPorts) map[int]string {
	out := map[int]string{}
	add := func(p int, whose string) {
		if _, ok := out[p]; p > 0 && p <= 65535 && !ok {
			out[p] = whose
		}
	}
	listener := func(addr string) int {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return 0
		}
		// A service name (CheckListen lets one through) is the port the
		// listener binds.
		p, err := net.LookupPort("tcp", port)
		if err != nil {
			return 0
		}
		return p
	}
	add(listener(srv.listen), "the private listener's port (listen)")
	add(listener(srv.publicListen), "the public listener's port (public_listen)")
	if snap != nil {
		add(snap.Ingress.VerifyPort, "the verifier's port (ingress.verify_port)")
		add(snap.Ingress.LocalPort, "Caddy's local port (ingress.local_port)")
		add(snap.Telemetry.VMPort, "the metrics store's port (telemetry.vm_port)")
		add(snap.Telemetry.VLPort, "the logs store's port (telemetry.vl_port)")
	}
	add(80, "the public entry's port 80")
	add(443, "the public entry's port 443")
	add(2375, "Docker's API port")
	add(2376, "Docker's API port (TLS)")
	add(2377, "Docker swarm's port")
	add(9323, "Docker's metrics port")
	return out
}

// hostRouting is what a route to the ingress host is built with: the
// default organisation (the only one whose routes are served), sg-edge's
// gateway as the ingress node reported it (invalid when unknown) and the
// ports no route may reach.
type hostRouting struct {
	def string
	gw  netip.Addr
	// gwWord is why gw is invalid: RouteGatewayUnknown or RouteGatewayRefused.
	gwWord string
	own    map[int]string
}

// edgeGatewayFor is sg-edge's gateway on node nodeID for what dials it (a
// route to the host, the verifier), under edgeSubnet (ingress.edge_subnet):
// the one the node reported, only while it is one of edgeSubnet's gateway
// addresses and no report since was refused. why is RouteGatewayUnknown
// when the node has reported none, RouteGatewayRefused when what it
// reported is not one of them, "" when gw is the gateway.
func (s *Service) edgeGatewayFor(nodeID, edgeSubnet string) (gw netip.Addr, why string) {
	if _, refused := s.edgeGW.refusedOf(nodeID); refused {
		return netip.Addr{}, RouteGatewayRefused
	}
	gw, ok := s.edgeGW.get(nodeID)
	switch {
	case !ok:
		return netip.Addr{}, RouteGatewayUnknown
	case !slices.Contains(edgeGatewaysOf(edgeSubnet), gw):
		return netip.Addr{}, RouteGatewayRefused
	}
	return gw, ""
}

// hostRoutingFor is the hostRouting of the ingress node nodeID under snap,
// the default organisation's settings.
func (s *Service) hostRoutingFor(nodeID string, snap *settings.Snapshot) *hostRouting {
	hr := &hostRouting{def: s.settings.DefaultOrg(), own: boxPorts(snap, s.serverPorts())}
	subnet := config.DefaultEdgeSubnet
	if snap != nil {
		subnet = snap.Ingress.EdgeSubnet
	}
	hr.gw, hr.gwWord = s.edgeGatewayFor(nodeID, subnet)
	return hr
}

// closedWhy is the word of why org's route e (its HostRoutes entry) of a
// can't be served under hr, "" when it can be.
func (hr *hostRouting) closedWhy(org string, a *spec.App, e ingress.Exposed) string {
	switch {
	case org != hr.def:
		return RouteOutsideBoxOrg
	case !hr.gw.IsValid():
		if hr.gwWord == "" {
			return RouteGatewayUnknown
		}
		return hr.gwWord
	case !ingress.DialableGateway(hr.gw):
		return RouteGatewayRefused
	case hr.own[a.Routes[e.HostRoute].Port] != "", a.Routes[e.HostRoute].Port < 1, a.Routes[e.HostRoute].Port > 65535:
		return RoutePortRefused
	case e.Route.Closed:
		return RouteListUnbuildable
	}
	return ""
}

// hostRoutesOf are the hosted routes of org's app a to the ingress host:
// with hr, each to the edge gateway, or closed with its word (closedWhy);
// with hr nil, the domains alone (no upstream), for the checks.
func hostRoutesOf(org, app string, a *spec.App, hr *hostRouting) []hostedRoute {
	gw := netip.Addr{}
	if hr != nil {
		gw = hr.gw
	}
	var out []hostedRoute
	for _, e := range ingress.HostRoutes(a, gw) {
		if !hostname.Valid(e.Route.Domain) {
			continue // Validate refuses it; never routed
		}
		h := hostedRoute{org: org, app: app, host: e.HostRoute, route: e.Route, allTailnet: allTailnet(e.List(a))}
		if hr == nil {
			h.route = ingress.Route{Domain: e.Route.Domain}
		} else if h.closed = hr.closedWhy(org, a, e); h.closed != "" {
			h.route = ingress.Route{Domain: e.Route.Domain, Closed: true}
		}
		if !h.route.Closed && h.route.Upstream != "" {
			h.tailnet, _ = hostedTailnet(a, e) // on the tailnet too, dialling the same port
		}
		out = append(out, h)
	}
	return out
}

// The refusals of who deploys routes: an app with routes by anyone but an
// operator; an agent's deploy of one whose person is no operator, which no
// approval of theirs could let through; taking an app's routes away by
// anyone but an operator.
const (
	routesRefusedOperator = "an app with routes is deployed by an operator: a route reaches a port of the box's own host"
	routesRefusedPerson   = "; an agent's deploy of one is held for its person's approval, and its person is no operator"
	routesRefusedRemove   = "taking an app's routes away is an operator's: it stops what they reach on the box's host"
)

// routesBefore is what the stored spec a deploy replaces had of routes.
type routesBefore struct {
	routes map[string]spec.HostRoute
	// unknown: the stored spec can't be read, so the routes are compared as
	// changed.
	unknown bool
	// had: it had routes; when unknown, one of its fragments that can be
	// read keeps some (HostRoutes). A fragment that can't be read counts as
	// none: a route it carried is closed (carriedRoutes), so taking it away
	// stops nothing.
	had bool
}

// readRoutesBefore is what app's stored spec has of routes, read through
// sc (the store, or the deploy's transaction).
func readRoutesBefore(ctx context.Context, sc *store.Scoped, app string) (routesBefore, error) {
	prev, unread, err := replacedSpec(ctx, sc, app)
	if err != nil {
		return routesBefore{}, err
	}
	if !unread {
		var b routesBefore
		if prev != nil {
			b.routes = prev.Routes
		}
		b.had = len(b.routes) > 0
		return b, nil
	}
	b := routesBefore{unknown: true}
	rows, err := appFragmentRows(ctx, sc, app)
	if err != nil {
		return routesBefore{}, err
	}
	for _, r := range rows {
		var f model.Assignment
		if r.damaged == nil && json.Unmarshal([]byte(r.fragment), &f) == nil && len(f.HostRoutes) > 0 {
			b.had = true
		}
	}
	return b, nil
}

// checkRoutes returns why sp, the app org deploys as a over the stored
// spec's routes before, can't have its routes under snap, org's settings
// ("" and nil when it can, or it has none and had none). A refusal of who
// deploys is an errDeployForbidden: routes outside the default
// organisation; taking them away, or an app with routes, by anyone but an
// operator (an agent only with an approval of its person, who must be an
// operator: such a deploy is held, deployRisk). A port of boxPorts is the
// returned text, naming whose it is. An ingress node with no gateway to
// dial is an errDeployConflict. No ingress node is checkExposed's to say.
func (s *Service) checkRoutes(ctx context.Context, a Actor, org string, before routesBefore, sp *spec.App, snap *settings.Snapshot) (string, error) {
	return s.routesCheck(ctx, s.st, a, org, before, sp, snap, false)
}

// checkRoutesIn is checkRoutes reading the operator flag and the ingress
// node through q (the store, or the deploy's transaction).
func (s *Service) checkRoutesIn(ctx context.Context, q *store.Store, a Actor, org string, before routesBefore, sp *spec.App, snap *settings.Snapshot) (string, error) {
	return s.routesCheck(ctx, q, a, org, before, sp, snap, false)
}

// judgeRoutes is checkRoutes for an agent's deploy that is judged before it
// is held, so that a deploy no approval could let through is refused at
// once (TestImpossibleRequestIsNotHeld): the approval is not asked for, but
// its person must be an operator now, in the default organisation.
func (s *Service) judgeRoutes(ctx context.Context, a Actor, org string, before routesBefore, sp *spec.App, snap *settings.Snapshot) (string, error) {
	return s.routesCheck(ctx, s.st, a, org, before, sp, snap, true)
}

// judgeAgentRoutes refuses at once a's deploy of next, app's spec as served,
// that no approval could let through for its routes (judgeRoutes), with the
// kind and the words the deploy itself refuses it with; nil when an
// approval may. a is an agent.
func (s *Service) judgeAgentRoutes(ctx context.Context, sc *store.Scoped, a Actor, app string, next *spec.App) error {
	before, err := readRoutesBefore(ctx, sc, app)
	if err != nil {
		return err
	}
	snap, err := s.snapshot(ctx, a.Org)
	if unreadable(err) {
		return nil // held as every deploy then is; the deploy checks again
	}
	if err != nil {
		return err
	}
	msg, err := s.judgeRoutes(ctx, a, a.Org, before, next, snap)
	var forbidden errDeployForbidden
	var conflict errDeployConflict
	switch {
	case errors.As(err, &forbidden):
		return serviceErr(KindForbidden, "%s", forbidden.msg)
	case errors.As(err, &conflict):
		return serviceErr(KindConflict, "%s", conflict.msg)
	case err != nil:
		return err
	case msg != "":
		return serviceErr(KindInvalid, "%s", msg)
	}
	return nil
}

// routesCheck is checkRoutes through q; judging, an agent's approval is not
// asked for (judgeRoutes).
func (s *Service) routesCheck(ctx context.Context, q *store.Store, a Actor, org string, before routesBefore, sp *spec.App, snap *settings.Snapshot, judging bool) (string, error) {
	if org != s.settings.DefaultOrg() {
		if len(sp.Routes) > 0 {
			return "", errDeployForbidden{"routes reach the box's own host: only the box's organisation may have them"}
		}
		if sp.UsesTailnet() {
			return "", errDeployForbidden{tailnetRefusedOutsideBoxOrg}
		}
		return "", nil
	}
	if len(sp.Routes) == 0 && !before.had {
		return "", nil
	}
	if len(sp.Routes) == 0 {
		if err := s.routesOperator(ctx, q, a, judging, routesRefusedRemove); err != nil {
			return "", err
		}
		return "", nil
	}
	if err := s.routesOperator(ctx, q, a, judging, routesRefusedOperator); err != nil {
		return "", err
	}
	own := boxPorts(snap, s.serverPorts())
	for _, rn := range slices.Sorted(maps.Keys(sp.Routes)) {
		p := sp.Routes[rn].Port
		if whose := own[p]; whose != "" {
			return fmt.Sprintf("routes.%s.port %d is %s, which a route never reaches; give the route another port of the ingress host", rn, p, whose), nil
		}
	}
	box, ingID, err := s.boxIngress(ctx, q)
	if err != nil || ingID == "" {
		return "", err
	}
	switch _, why := s.edgeGatewayFor(ingID, box.Ingress.EdgeSubnet); why {
	case RouteGatewayUnknown:
		return "", errDeployConflict{fmt.Sprintf("app %s has routes, and the ingress node %s has not reported its edge gateway yet; start its agent", sp.Name, box.Ingress.Node)}
	case RouteGatewayRefused:
		return "", errDeployConflict{fmt.Sprintf("app %s has routes, and the ingress node %s reported an edge gateway that is none of ingress.edge_subnet's gateway addresses, so no route dials it; check the node", sp.Name, box.Ingress.Node)}
	}
	return "", nil
}

// routesOperator refuses a's deploy that keeps, changes or takes away
// routes, with refusal, unless a is an operator, as read through q now: an
// agent (never an operator itself) only with an approval given by its
// person, who must be an operator (judging, the approval is not asked for
// yet: the deploy is held for it).
func (s *Service) routesOperator(ctx context.Context, q *store.Store, a Actor, judging bool, refusal string) error {
	if !a.IsAgent() {
		if err := freshOperator(ctx, q, a); err != nil {
			return errDeployForbidden{refusal}
		}
		return nil
	}
	if _, ok := approvalSummary(ctx); !judging && !ok || a.Account == "" {
		return errDeployForbidden{refusal + "; an agent's deploy of one waits for an operator's approval"}
	}
	acc, err := q.Account(ctx, a.Account)
	if errors.Is(err, store.ErrNotFound) || err == nil && !acc.Operator {
		return errDeployForbidden{refusal + routesRefusedPerson}
	}
	return err
}

// routesFragment gives sp's routes their fragment on the ingress node ingID
// in frags: an app with routes and no container there (a routes-only app)
// gets an empty one, which compose takes like any other. The fragment keeps
// the routes' domains (HostRoutes), so an app whose spec can't be read
// later keeps its routes' domains, closed with RouteSpecUnreadable
// (carriedRoutes), and taking them away is still an operator's
// (readRoutesBefore).
func routesFragment(sp *spec.App, ingID string, frags map[string]*model.Assignment) {
	if len(sp.Routes) == 0 || ingID == "" {
		return
	}
	f := frags[ingID]
	if f == nil {
		f = &model.Assignment{NodeID: ingID, Containers: []model.Container{}, Networks: []model.NetworkSpec{}, Volumes: []model.VolumeSpec{}}
		frags[ingID] = f
	}
	f.HostRoutes = nil
	for _, e := range ingress.ExposedDomains(sp) {
		if e.HostRoute != "" {
			f.HostRoutes = append(f.HostRoutes, e.Route.Domain)
		}
	}
}

// placedNodeIDs are the nodes app runs on, for its placement
// (resolve.Input.Current): the nodes of its fragments (appNodeIDs) but one
// whose fragment holds no container, volume or network, which its routes to
// the ingress host keep there alone (routesFragment) and which places
// nothing. A fragment that can't be read counts as placed.
func placedNodeIDs(ctx context.Context, sc *store.Scoped, app string) ([]string, error) {
	rows, err := appFragmentRows(ctx, sc, app)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rows {
		var f model.Assignment
		if r.damaged == nil && json.Unmarshal([]byte(r.fragment), &f) == nil &&
			len(f.Containers) == 0 && len(f.Volumes) == 0 && len(f.Networks) == 0 {
			continue
		}
		out = append(out, r.node)
	}
	return out, nil
}

// routeClosedWarnings are Status's WarnRouteClosed warnings of sc's apps
// (only app's unless app is ""): each route to the ingress host that
// answers the fixed 403 to every request, with its word and what to do.
// Only the default organisation has routes.
func (s *Service) routeClosedWarnings(ctx context.Context, sc *store.Scoped, app string) ([]Warning, error) {
	box, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" {
		return nil, err
	}
	var rows []fragmentRow
	if app != "" {
		rows, err = appFragmentRows(ctx, sc, app)
	} else {
		rows, err = fragmentRows(ctx, sc)
	}
	if err != nil {
		return nil, err
	}
	hr := s.hostRoutingFor(ingID, box)
	var out []Warning
	warn := func(app, what, word, todo string) {
		out = append(out, Warning{Kind: WarnRouteClosed, Key: app,
			Message: fmt.Sprintf("app %s: %s answers 403 to every request (%s): %s", app, what, word, todo)})
	}
	for _, r := range rows {
		if r.node != ingID {
			continue
		}
		raw, _, err := sc.LatestSpec(ctx, r.app)
		var sp *spec.App
		if err == nil {
			sp, err = effectiveSpec(ctx, sc, r.app, raw)
		}
		// An access override that can't be read holds back its service's
		// route, not the routes (WarnAccessUnreadable says so).
		unreadAcc := unreadAccessOf(err)
		if unreadAcc != nil {
			err = nil
		}
		if unreadable(err) {
			// Its routes are closed as compose carries them (carriedRoutes).
			var f model.Assignment
			if r.damaged != nil || json.Unmarshal([]byte(r.fragment), &f) != nil {
				continue
			}
			for _, d := range f.HostRoutes {
				warn(r.app, "the route to "+d, RouteSpecUnreadable, "the app's spec can't be read, so its routes are closed; deploy it again")
			}
			continue
		}
		if err != nil {
			continue
		}
		hosted := hostRoutesOf(sc.Org(), r.app, sp, hr)
		if _, err := ingress.Exposures(withoutServices(sp, unreadAcc), nil); err != nil {
			for i := range hosted { // as nodeRoutesAs closes them
				hosted[i].closed = RouteListUnbuildable
			}
		}
		for _, h := range hosted {
			if h.closed == "" {
				continue
			}
			p := sp.Routes[h.host].Port
			var todo string
			switch h.closed {
			case RouteGatewayUnknown:
				todo = fmt.Sprintf("the ingress node %s has not reported sg-edge's gateway yet; start its agent", box.Ingress.Node)
			case RouteGatewayRefused:
				todo = fmt.Sprintf("the ingress node %s reported an address that is none of ingress.edge_subnet's gateway addresses as sg-edge's gateway, so no route dials it; check the node (its next report of the real gateway routes it again)", box.Ingress.Node)
			case RoutePortRefused:
				if whose := hr.own[p]; whose != "" {
					todo = fmt.Sprintf("its port %d is %s now; give the route another port and deploy again", p, whose)
				} else {
					todo = fmt.Sprintf("its port %d is no port from 1 to 65535; give the route another port and deploy again", p)
				}
			case RouteOutsideBoxOrg:
				todo = "routes are the box's organisation's alone; take them out of the spec and deploy again"
			default:
				todo = "a list of the app (the route's own or a service's) can't be built; deploy the app again"
			}
			warn(r.app, fmt.Sprintf("route %s to port %d of the ingress host", h.host, p), h.closed, todo)
		}
	}
	return out, nil
}

// boxRoutePorts are the ports of the routes to the host of node nodeID (the
// ingress node) that the default organisation's apps there have, each with
// "route <name> of app <app>": a gateway the node reports anew recomposes
// it when there is one, and a save that would give one of them to
// SheerGlass is refused. An app whose fragment or spec can't be read is
// passed over (its routes are kept as stored, carriedRoutes).
func (s *Service) boxRoutePorts(ctx context.Context, nodeID string) (map[int]string, error) {
	all := s.systemScope(s.settings.DefaultOrg())
	rows, err := nodeFragmentRows(ctx, all, nodeID)
	if err != nil {
		return nil, err
	}
	out := map[int]string{}
	for _, r := range rows {
		if r.damaged != nil {
			continue
		}
		raw, _, err := all.LatestSpec(ctx, r.app)
		if err != nil {
			continue
		}
		sp, err := listsAside(effectiveSpec(ctx, all, r.app, raw))
		if err != nil {
			continue
		}
		for _, rn := range slices.Sorted(maps.Keys(sp.Routes)) {
			if p := sp.Routes[rn].Port; out[p] == "" {
				out[p] = fmt.Sprintf("route %s of app %s", rn, r.app)
			}
		}
	}
	return out, nil
}

// routePortKeys are the settings that name a port no route may reach.
var routePortKeys = []string{"ingress.verify_port", "ingress.local_port", "telemetry.vm_port", "telemetry.vl_port"}

// checkRoutePortSave refuses a save (values, of org) that gives a port a
// route to the ingress host reaches to SheerGlass under proposed: the route
// would be closed, a stop nobody chose. Only the default organisation's
// saves carry these settings' values.
func (s *Service) checkRoutePortSave(ctx context.Context, org string, values map[string]json.RawMessage, proposed *settings.Snapshot) error {
	if org != s.settings.DefaultOrg() || !slices.ContainsFunc(routePortKeys, func(k string) bool { _, ok := values[k]; return ok }) {
		return nil
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" {
		return err
	}
	used, err := s.boxRoutePorts(ctx, ingID)
	if err != nil {
		return err
	}
	own := boxPorts(proposed, s.serverPorts())
	for _, p := range slices.Sorted(maps.Keys(used)) {
		if whose := own[p]; whose != "" {
			return serviceErr(KindInvalid, "the save makes port %d %s, which %s reaches on the ingress host, and the route would answer 403; give the route another port first, or choose another port",
				p, whose, used[p])
		}
	}
	return nil
}

// routesStayRefusal is the refusal of moving app, whose spec sp has routes,
// out of the default organisation ("" when it has none).
func routesStayRefusal(app string, sp *spec.App) string {
	if sp == nil || len(sp.Routes) == 0 {
		return ""
	}
	names := slices.Sorted(maps.Keys(sp.Routes))
	return fmt.Sprintf("app %q has routes (%s), which reach the box's own host, so it stays in the box's organisation: remove them and deploy it before the move",
		app, strings.Join(names, ", "))
}
