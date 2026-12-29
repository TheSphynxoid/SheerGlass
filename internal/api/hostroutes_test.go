package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// Routes to a port of the ingress host (hostroutes.go).

// edgeGateway is the sg-edge gateway the tests' ingress node reports.
const edgeGateway = "10.254.254.1"

// routedSpec is app office, whose route back sends domain to port of the
// ingress host, with no service.
func routedSpec(domain string, port int) string {
	return fmt.Sprintf("version: 2\nname: office\nroutes:\n  back:\n    domain: %s\n    port: %d\n", domain, port)
}

// routedFixture is a fixture whose ingress node reported sg-edge's gateway.
func routedFixture(t *testing.T, opt func(*fixtureConf)) (*fixture, *Service) {
	t.Helper()
	f := newFixtureWith(t, time.Second, opt)
	svc := f.srv.Service()
	svc.edgeGW.note(f.nodeID, edgeGateway, edgeGatewaysOf(config.DefaultEdgeSubnet))
	return f, svc
}

// wantRouteRefused fails unless err is a ServiceError of kind whose message
// holds every one of parts.
func wantRouteRefused(t *testing.T, what string, err error, kind Kind, parts ...string) {
	t.Helper()
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != kind {
		t.Errorf("%s: err = %v, want kind %d", what, err, kind)
		return
	}
	for _, p := range parts {
		if !strings.Contains(se.Message, p) {
			t.Errorf("%s: %q does not say %q", what, se.Message, p)
		}
	}
}

// caddyConf is sg-caddy's configuration in the ingress node's assignment.
func caddyConf(t *testing.T, f *fixture) (string, *model.Assignment) {
	t.Helper()
	a, err := f.node.Assignment(context.Background(), f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := container(a, ingress.CaddyName)
	if !ok || len(c.Files) == 0 {
		t.Fatalf("no sg-caddy in %v", containerNames(a))
	}
	return string(c.Files[0].Content), a
}

func TestRoutesRefusals(t *testing.T) {
	ctx := context.Background()
	f, svc := routedFixture(t, nil)
	y := routedSpec("back.example.com", 9100)
	deploy := func(a Actor, ctx context.Context) error {
		_, err := svc.Deploy(ctx, a, "office", DeployRequest{Spec: y})
		return err
	}

	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{
		"domain": "acme.test", "registry": "ghcr.io/acme"}), false); err != nil {
		t.Fatal(err)
	}
	wantRouteRefused(t, "outside the default organisation", deploy(OwnerActor(acme.ID, SourceCLI), ctx), KindForbidden,
		"routes reach the box's own host: only the box's organisation may have them")

	member := Actor{Org: org, Name: "ada", Source: SourceCLI, Access: orgOwnerAccess(org)}
	wantRouteRefused(t, "without the operator flag", deploy(member, ctx), KindForbidden, "an app with routes is deployed by an operator")
	// An account whose flag was taken away since its request was let in.
	was := putMember(t, f.st, org, "olga", RoleOwner, false)
	stale := Actor{Org: org, Name: "olga", Account: was.ID, Source: SourceCLI, Access: orgOwnerAccess(org), Operator: true}
	wantRouteRefused(t, "an operator no longer", deploy(stale, ctx), KindForbidden, "an app with routes is deployed by an operator")

	// An agent: never without an approval, whatever it holds (its deploy is
	// held for one, deployRisk); with one, only as an operator's.
	wantRouteRefused(t, "an agent without approval", deploy(agentActor(), ctx), KindForbidden, routesRefusedOperator, "waits for an operator's approval")
	approved := withApproval(ctx, "deploy office")
	agentOf := func(acc string) Actor {
		a := agentActor()
		a.Account, a.Operator = acc, false
		return a
	}
	op := putMember(t, f.st, org, "otto", RoleOwner, true)
	wantRouteRefused(t, "an approved agent of a person who is no operator", deploy(agentOf(was.ID), approved), KindForbidden, routesRefusedOperator+routesRefusedPerson)

	for _, p := range []int{2375, 2376, 80, 443} {
		_, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.com", p)})
		wantRouteRefused(t, "port "+strconv.Itoa(p), err, KindInvalid, "routes.back.port "+strconv.Itoa(p))
	}
	_, err = svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.com", 2375)})
	wantRouteRefused(t, "Docker's port", err, KindInvalid, "Docker's API")

	// No gateway reported yet.
	g := newFixture(t, time.Second)
	_, err = g.srv.Service().Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: y})
	wantRouteRefused(t, "no gateway", err, KindConflict, "has not reported its edge gateway yet; start its agent", "box")

	// None of the refusals stored anything.
	if raw, _, err := allApps(f.st, org).LatestSpec(ctx, "office"); err == nil {
		t.Fatalf("a refused deploy stored %s", raw)
	}

	// An operator deploys it. An approved agent of an operator may deploy
	// it again, with its routes as they are or changed, and take them away.
	if err := deploy(OwnerActor(org, SourceCLI), ctx); err != nil {
		t.Fatal(err)
	}
	if err := deploy(agentOf(op.ID), approved); err != nil {
		t.Fatalf("an approved agent of an operator, routes unchanged: %v", err)
	}
	if _, err := svc.Deploy(approved, agentOf(op.ID), "office", DeployRequest{Spec: routedSpec("back.example.com", 9200)}); err != nil {
		t.Errorf("an approved agent of an operator, routes changed: %v", err)
	}
	// Taking the routes away stops what they reach: an operator's too.
	_, err = svc.Deploy(ctx, member, "office", DeployRequest{Spec: "name: office\nservices: {}\n"})
	wantRouteRefused(t, "a member taking the routes away", err, KindForbidden, "taking an app's routes away is an operator's")
	_, err = svc.Deploy(approved, agentOf(was.ID), "office", DeployRequest{Spec: "name: office\nservices: {}\n"})
	wantRouteRefused(t, "the approved agent of a person who is no operator taking the routes away", err, KindForbidden, routesRefusedRemove+routesRefusedPerson)
	if _, err := svc.Deploy(approved, agentOf(op.ID), "office", DeployRequest{Spec: "name: office\nservices: {}\n"}); err != nil {
		t.Errorf("an approved agent of an operator taking the routes away: %v", err)
	}
	if err := deployAs2(svc, OwnerActor(org, SourceCLI), routedSpec("back.example.com", 9100)); err != nil {
		t.Fatal(err)
	}
	if err := deployAs2(svc, OwnerActor(org, SourceCLI), "name: office\nservices: {}\n"); err != nil {
		t.Errorf("an operator taking the routes away: %v", err)
	}
}

// deployAs2 is a's deploy of office as y.
func deployAs2(svc *Service, a Actor, y string) error {
	_, err := svc.Deploy(context.Background(), a, "office", DeployRequest{Spec: y})
	return err
}

// Review Focus 5: no route reaches a port that controls the box. The ports
// are read from a server started with odd ones (its listeners and its
// settings), never copied from the code.
func TestRouteRefusesEveryOwnPort(t *testing.T) {
	ctx := context.Background()
	f, svc := routedFixture(t, func(o *fixtureConf) {
		o.Listen = "127.0.0.1:7543"
		o.PublicListen = edgeGateway + ":7544"
		o.Settings["ingress.verify_port"] = 711
		o.Settings["ingress.local_port"] = 18181
		o.Settings["telemetry.vm_port"] = 18555
		o.Settings["telemetry.vl_port"] = 19555
	})
	snap, err := svc.snapshot(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	port := func(addr string) int {
		_, p, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatalf("%q: %v", addr, err)
		}
		n, _ := strconv.Atoi(p)
		return n
	}
	cases := []struct {
		port  int
		whose string
	}{
		{port(svc.listen), "listen"},
		{port(svc.publicListen), "public_listen"},
		{snap.Ingress.VerifyPort, "ingress.verify_port"},
		{snap.Ingress.LocalPort, "ingress.local_port"},
		{snap.Telemetry.VMPort, "telemetry.vm_port"},
		{snap.Telemetry.VLPort, "telemetry.vl_port"},
		{80, "the public entry's port 80"},
		{443, "the public entry's port 443"},
		{2375, "Docker's API"},
		{2376, "Docker's API"},
		{2377, "Docker swarm's port"},
		{9323, "Docker's metrics port"},
	}
	odd := []int{7543, 7544, 711, 18181, 18555, 19555}
	for i, c := range cases {
		if i < len(odd) && c.port != odd[i] {
			t.Fatalf("%s is %d, not the odd port %d the server was started with", c.whose, c.port, odd[i])
		}
		_, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.com", c.port)})
		wantRouteRefused(t, c.whose, err, KindInvalid, fmt.Sprintf("routes.back.port %d is ", c.port), c.whose)
	}
	// A listener's port given as a service name is the port it binds.
	if named := boxPorts(nil, serverPorts{listen: "100.64.0.1:https"}); named[443] != "the private listener's port (listen)" {
		t.Errorf("a named listen port: %v", named)
	}
	// Each one is in boxPorts, and nothing else but them.
	own := boxPorts(snap, svc.serverPorts())
	for _, c := range cases {
		if own[c.port] == "" {
			t.Errorf("boxPorts lacks %d (%s)", c.port, c.whose)
		}
	}
	if len(own) != len(cases) {
		t.Errorf("boxPorts = %v, want the %d ports above", own, len(cases))
	}
	// Any other port is the owner's.
	if _, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.com", 9100)}); err != nil {
		t.Fatal(err)
	}
	// A save that would give the route's port to SheerGlass is refused,
	// naming the route: closing it would be a stop nobody chose.
	err = saveAs(t, f, operatorOf(org), map[string]any{"telemetry.vm_port": 9100}, false)
	wantRouteRefused(t, "a save taking the route's port", err, KindInvalid, "port 9100", "telemetry.vm_port", "route back of app office")
	// Taken anyway (the settings stored without the save's checks, as a
	// listener moved in sheerglassd.yaml would be), it closes the route,
	// never opens it to SheerGlass's, and Status says why.
	taken := *snap
	taken.Telemetry.VMPort = 9100
	f.holder.Set(org, &taken)
	if _, err := svc.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	conf, _ := caddyConf(t, f)
	if strings.Contains(conf, ":9100\"") {
		t.Errorf("sg-caddy still dials port 9100 once it is the metrics store's:\n%s", conf)
	}
	if !strings.Contains(conf, "back.example.com") {
		t.Errorf("the closed route's host is gone (it must answer the fixed 403):\n%s", conf)
	}
	if w := warningOf(t, f, WarnRouteClosed); !strings.Contains(w, "("+RoutePortRefused+")") || !strings.Contains(w, "telemetry.vm_port") {
		t.Errorf("route-closed warning = %q", w)
	}
}

// A route's domain is an exposed domain for every check: another app's,
// the public hostname, a managed zone, a domain override.
func TestRouteDomainIsAnExposedDomain(t *testing.T) {
	ctx := context.Background()
	cf := newFakeCloudflare()
	_, svc := routedFixture(t, func(o *fixtureConf) {
		o.Cloudflare = cf
		o.PublicListen = edgeGateway + ":8443"
		o.Settings["cloudflare.enabled"] = true
		o.Settings["cloudflare.account_id"] = "0123456789abcdef0123456789abcdef"
		o.Settings["cloudflare.api_token"] = "cf-t0ken-value"
		o.Settings["public.mode"] = "tunnel"
		o.Settings["public.hostname"] = "panel.example.com"
	})
	op := OwnerActor(org, SourceCLI)
	if _, err := svc.Deploy(ctx, op, "shop", DeployRequest{Spec: shopSpec}); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Deploy(ctx, op, "office", DeployRequest{Spec: routedSpec("shop.example.test", 9100)})
	wantRouteRefused(t, "another app's service domain", err, KindInvalid, "shop.example.test", "shop")
	_, err = svc.Deploy(ctx, op, "office", DeployRequest{Spec: routedSpec("panel.example.com", 9100)})
	wantRouteRefused(t, "the public hostname", err, KindInvalid, "public entry's hostname")
	_, err = svc.Deploy(ctx, op, "office", DeployRequest{Spec: routedSpec("back.example.org", 9100)})
	wantRouteRefused(t, "no managed zone", err, KindInvalid, "back.example.org", "no managed Cloudflare zone")

	if _, err := svc.Deploy(ctx, op, "office", DeployRequest{Spec: routedSpec("back.example.test", 9100)}); err != nil {
		t.Fatal(err)
	}
	// Taken by the route: another app's service, and an override of
	// shop's domain.
	copySpec := strings.NewReplacer("name: shop", "name: copy", "shop.example.test", "back.example.test").Replace(shopSpec)
	_, err = svc.Deploy(ctx, op, "copy", DeployRequest{Spec: copySpec})
	wantRouteRefused(t, "the route's domain for a service", err, KindInvalid, "back.example.test", "office")
	if _, err := svc.SetDomain(ctx, op, "shop", "web", "back.example.test", false); err == nil {
		t.Error("a domain override took the route's domain")
	} else if !strings.Contains(err.Error(), "office") {
		t.Errorf("override refusal = %v", err)
	}
	// Another route of the same app may not take a service's domain of its own.
	both := "version: 2\nname: office\nservices:\n  web:\n    image: nginx:1.27\n    expose: {port: 80, domain: www.example.test}\nroutes:\n  back:\n    domain: back.example.test\n    port: 9100\n"
	if _, err := svc.Deploy(ctx, op, "office", DeployRequest{Spec: both}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetDomain(ctx, op, "office", "web", "back.example.test", false); err == nil || !strings.Contains(err.Error(), "route") {
		t.Errorf("override onto its own route's domain: %v", err)
	}
	// Published: the tunnel routes it and its record points at the tunnel.
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if cf.cnames["back.example.test"] == "" {
		t.Errorf("no record for the route's domain: %v", cf.cnames)
	}
	var routed bool
	for _, hosts := range cf.ingress {
		routed = routed || slices.Contains(hosts, "back.example.test")
	}
	if !routed {
		t.Errorf("the tunnel does not route the route's domain: %v", cf.ingress)
	}
}

// An app with routes and no service gets its route and its record; its
// fragment on the ingress node has no container, and the merge, the remove
// guard and the deploy's end take it.
func TestRoutesOnlyAppIsRouted(t *testing.T) {
	ctx := context.Background()
	cf := newFakeCloudflare()
	f, svc := routedFixture(t, func(o *fixtureConf) { o.Cloudflare = cf })
	op := OwnerActor(org, SourceCLI)
	res, err := svc.Deploy(ctx, op, "office", DeployRequest{Spec: routedSpec("back.example.test", 9100)})
	if err != nil {
		t.Fatal(err)
	}
	conf, a := caddyConf(t, f)
	if !strings.Contains(conf, `"`+edgeGateway+`:9100"`) || !strings.Contains(conf, "back.example.test") {
		t.Errorf("sg-caddy does not route the route to the gateway:\n%s", conf)
	}
	if a.RefusesRemoveAll() {
		t.Error("the ingress node's assignment would be refused as removing everything")
	}
	cf.mu.Lock()
	cname := cf.cnames["back.example.test"]
	cf.mu.Unlock()
	if cname == "" {
		t.Error("no record for the route's domain")
	}
	// Its fragment: on the ingress node, with no container, and the domains.
	rows, err := appFragmentRows(ctx, allApps(f.st, org), "office")
	if err != nil || len(rows) != 1 || rows[0].node != f.nodeID {
		t.Fatalf("fragments = %+v, %v", rows, err)
	}
	if !strings.Contains(rows[0].fragment, `"host_routes":["back.example.test"]`) || !strings.Contains(rows[0].fragment, `"containers":[]`) {
		t.Errorf("fragment = %s", rows[0].fragment)
	}
	// The deployment ends once the node applied it: nothing to wait for.
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation, Containers: []ContainerState{}, Events: []Event{}}); err != nil {
		t.Fatal(err)
	}
	d, err := svc.Deployment(ctx, op, res.DeploymentID)
	if err != nil || d.State != DeployDone {
		t.Errorf("deployment = %+v, %v; want done", d, err)
	}

	// The merge: another app's deploy keeps the route beside its own.
	if _, err := svc.Deploy(ctx, op, "shop", DeployRequest{Spec: shopSpec}); err != nil {
		t.Fatal(err)
	}
	conf, a = caddyConf(t, f)
	if !strings.Contains(conf, `"`+edgeGateway+`:9100"`) || !strings.Contains(conf, "shop.example.test") {
		t.Errorf("after shop's deploy:\n%s", conf)
	}
	if _, ok := container(a, objName(t, f.st, org, "shop", "web")); !ok {
		t.Errorf("shop's container missing: %v", containerNames(a))
	}
	// The route never joins sg-caddy to a network of its own.
	c, _ := container(a, ingress.CaddyName)
	if !slices.Equal(c.Networks, []string{ingress.EdgeNetwork, objName(t, f.st, org, "shop", "default")}) {
		t.Errorf("sg-caddy networks = %v", c.Networks)
	}

	// Cleanup: the route taken out of the spec leaves Caddy, and the app's
	// fragment goes with its last route.
	if _, err := svc.Deploy(ctx, op, "office", DeployRequest{Spec: "name: office\nservices: {}\n"}); err != nil {
		t.Fatal(err)
	}
	conf, _ = caddyConf(t, f)
	if strings.Contains(conf, "back.example.test") || strings.Contains(conf, ":9100\"") {
		t.Errorf("the removed route is still served:\n%s", conf)
	}
	if rows, err := appFragmentRows(ctx, allApps(f.st, org), "office"); err != nil || len(rows) != 0 {
		t.Errorf("fragments after the route went = %+v, %v", rows, err)
	}
}

// Any deploy of an app with routes needs the operator, a redeploy too.
func TestRedeployOfARoutedAppNeedsOperator(t *testing.T) {
	ctx := context.Background()
	_, svc := routedFixture(t, nil)
	if _, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.com", 9100)}); err != nil {
		t.Fatal(err)
	}
	member := Actor{Org: org, Name: "ada", Source: SourceCLI, Access: orgOwnerAccess(org)}
	_, err := svc.Redeploy(ctx, member, "office", RedeployRequest{})
	wantRouteRefused(t, "a member's redeploy", err, KindForbidden, "an app with routes is deployed by an operator")
	if _, err := svc.Redeploy(ctx, OwnerActor(org, SourceCLI), "office", RedeployRequest{}); err != nil {
		t.Errorf("an operator's redeploy: %v", err)
	}
}

// An app with routes stays in the box's organisation.
func TestMoveRefusesRoutesOutOfTheDefaultOrg(t *testing.T) {
	ctx := context.Background()
	r := newMoveRig(t, nil)
	r.svc.edgeGW.note(r.nodeID, edgeGateway, edgeGatewaysOf(config.DefaultEdgeSubnet))
	if _, err := r.svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.net", 9100)}); err != nil {
		t.Fatal(err)
	}
	se := r.planErr(t, r.op, "office", "acme")
	if se.Kind != KindConflict || !strings.Contains(se.Message, "routes (back)") || !strings.Contains(se.Message, "stays in the box's organisation") {
		t.Errorf("plan = %+v", se)
	}
	_, err := r.svc.MoveApp(ctx, r.op, "office", MoveRequest{To: "acme", Plan: "x"})
	wantRouteRefused(t, "the move", err, KindConflict, "stays in the box's organisation")
	if ids := orgAppNames(t, r.st, r.acme.ID); slices.Contains(ids, "office") {
		t.Errorf("acme has office: %v", ids)
	}
}

// A gateway the server no longer knows closes the route (Status says why),
// and the node's next report routes it again, with no deploy.
func TestRouteFollowsTheReportedGateway(t *testing.T) {
	ctx := context.Background()
	f, svc := routedFixture(t, nil)
	if _, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.com", 9100)}); err != nil {
		t.Fatal(err)
	}
	svc.edgeGW.mu.Lock()
	delete(svc.edgeGW.m, f.nodeID)
	svc.edgeGW.mu.Unlock()
	if _, err := svc.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	conf, _ := caddyConf(t, f)
	if strings.Contains(conf, ":9100\"") || !strings.Contains(conf, "back.example.com") {
		t.Errorf("without a gateway the route must be closed, not dial or vanish:\n%s", conf)
	}
	if w := warningOf(t, f, WarnRouteClosed); !strings.Contains(w, "("+RouteGatewayUnknown+")") || !strings.Contains(w, "back") {
		t.Errorf("route-closed warning = %q", w)
	}
	svc.noteEdgeGateway(ctx, f.nodeID, "10.254.254.128")
	conf, _ = caddyConf(t, f)
	if !strings.Contains(conf, `"10.254.254.128:9100"`) {
		t.Errorf("the reported gateway is not dialled:\n%s", conf)
	}
	if w := warningOf(t, f, WarnRouteClosed); w != "" {
		t.Errorf("route-closed warning once routed = %q", w)
	}
}

// Review Focus 1 and 4: a routed app whose spec can't be read has its
// routes closed with a word, never carried open to what it dialled: a
// verifier moved onto the route's port is never reached through it. Its
// domain stays taken.
func TestCarriedHostRouteIsClosed(t *testing.T) {
	ctx := context.Background()
	f, svc := routedFixture(t, nil)
	y := routedSpec("back.example.com", 703) + "    allow:\n      - ips: [203.0.113.0/24]\n"
	if _, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: y}); err != nil {
		t.Fatal(err)
	}
	if conf, _ := caddyConf(t, f); !strings.Contains(conf, `"`+edgeGateway+`:703"`) {
		t.Fatalf("the route is not served:\n%s", conf)
	}
	damageSpecOf(t, f, org, "office")
	// The save's check can't read the route's port: it is let through.
	if err := saveAs(t, f, operatorOf(org), map[string]any{"ingress.verify_port": 703}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	conf, _ := caddyConf(t, f)
	if strings.Contains(conf, ":703\"") {
		t.Errorf("sg-caddy dials the verifier's new port for the unreadable app's route:\n%s", conf)
	}
	if !strings.Contains(conf, "back.example.com") {
		t.Error("the closed route's host is gone (it must answer the fixed 403)")
	}
	if w := warningOf(t, f, WarnRouteClosed); !strings.Contains(w, "("+RouteSpecUnreadable+")") || !strings.Contains(w, "back.example.com") {
		t.Errorf("route-closed warning = %q", w)
	}
	// Still the app's: no other app takes the domain.
	copySpec := strings.NewReplacer("name: shop", "name: copy", "shop.example.test", "back.example.com").Replace(shopSpec)
	_, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "copy", DeployRequest{Spec: copySpec})
	wantRouteRefused(t, "the closed route's domain", err, KindInvalid, "back.example.com")
}

// A token on a route is checked by the verifier as a service's is: its MAC
// for the route's domain in the node's table, sg-caddy asking the verifier
// before it dials the host; a missing token names the route's list, and a
// token's deletion plan names the route's gate.
func TestRouteTokenIsVerified(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	const domain = "back.example.test"
	y := "version: 2\nname: gate\nroutes:\n  back:\n    domain: " + domain + "\n    port: 9100\n    allow:\n      - token: GATE\n"
	_, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "gate", DeployRequest{Spec: strings.Replace(y, "GATE", "NOPE", 1)})
	wantRouteRefused(t, "a missing token", err, KindInvalid, "the token of entry 1 of route back names no secret of app gate")
	deployAs(t, f, org, "gate", y, nil)

	a, _ := nodeAssignment(t, f, f.nodeID)
	_, conf := caddyOf(t, a)
	if !strings.Contains(conf, `"`+gateEdge+`:702"`) || !strings.Contains(conf, `"`+gateEdge+`:9100"`) {
		t.Errorf("sg-caddy does not ask the verifier, or dial the host:\n%s", conf)
	}
	if a.Verify == nil {
		t.Fatal("no verifier table")
	}
	key := openVerifyKey(t, k, a.Verify)
	got := onNode(a.Verify, domain)
	if len(got) != 1 || got[0].MAC != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", gateValue) || !got[0].Bearer {
		t.Errorf("the verifier's entries of %s are %+v", domain, got)
	}
	p, err := svc.PlanDeleteSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE")
	if err != nil {
		t.Fatal(err)
	}
	var named bool
	for _, u := range p.Uses {
		named = named || (u.Kind == UseGate && u.Name == "routes.back" && strings.Contains(u.Text, "routes.back.allow"))
	}
	if !named {
		t.Errorf("the deletion plan does not name the route's gate: %+v", p.Uses)
	}
	// Setting the token replaces the route's MAC at once; deleting it takes
	// the route's entry away at once.
	const next = "n3w-gate-t0ken-0123456789abcdef0123456789"
	if _, err := svc.SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", next); err != nil {
		t.Fatal(err)
	}
	if got := gateMAC(t, f, domain); got != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", next) {
		t.Error("setting the token did not replace the route's MAC at once")
	}
	p, err = svc.PlanDeleteSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", p.Digest); err != nil {
		t.Fatal(err)
	}
	a, _ = nodeAssignment(t, f, f.nodeID)
	if slices.ContainsFunc(onNode(a.Verify, domain), func(e model.VerifyEntry) bool { return e.Header == "Authorization" }) {
		t.Error("the deleted token still opens the route")
	}
	if _, conf := caddyOf(t, a); strings.Contains(conf, `"`+gateEdge+`:9100"`) && !strings.Contains(conf, `"`+gateEdge+`:702"`) {
		t.Errorf("the route is open without its verifier:\n%s", conf)
	}
}

// The fragment a route keeps on the ingress node places nothing: an app
// whose service runs on another node stays there, and is not drawn onto
// the ingress node by its routes.
func TestRoutesFragmentPlacesNothing(t *testing.T) {
	ctx := context.Background()
	f, svc := routedFixture(t, nil)
	join, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, join, NodeInfo{
		Name: "laptop", Arch: "amd64", Location: "home", Availability: "best-effort", CPUs: 4, MemoryMB: 8192,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	base := "version: 2\nname: office\nservices:\n  worker:\n    image: nginx:1.27\n%sroutes:\n  back:\n    domain: back.example.com\n    port: 9100\n"
	op := OwnerActor(org, SourceCLI)
	if _, err := svc.Deploy(ctx, op, "office", DeployRequest{Spec: fmt.Sprintf(base, "    placement:\n      node: laptop\n")}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deploy(ctx, op, "office", DeployRequest{Spec: fmt.Sprintf(base, "")}); err != nil {
		t.Fatal(err)
	}
	frags, err := appFrags(ctx, allApps(f.st, org), "office")
	if err != nil {
		t.Fatal(err)
	}
	if l := frags[reg.NodeID]; l == nil || len(l.Containers) != 1 {
		t.Errorf("the worker left laptop: %+v", frags)
	}
	if b := frags[f.nodeID]; b == nil || len(b.Containers) != 0 || !slices.Equal(b.HostRoutes, []string{"back.example.com"}) {
		t.Errorf("the ingress node's fragment = %+v", b)
	}
	// An approval says what is true: the same spec again leaves no node, so
	// an agent's deploy of it is not held for one.
	sp, err := spec.Parse([]byte(fmt.Sprintf(base, "")))
	if err != nil {
		t.Fatal(err)
	}
	if moves, err := svc.nodeChange(ctx, allApps(f.st, org), "office", sp); err != nil || len(moves) != 0 {
		t.Errorf("node change = %q, %v; want none", moves, err)
	}
	r, err := svc.deployRisk(ctx, OwnerActor(org, SourceCLI), "office", "deploy", sp, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.Summary+strings.Join(r.Lines, "\n"), "moves from") {
		t.Errorf("the same spec again is judged %+v", r)
	}
}

// No predictable downtime: adding, changing or removing a route reloads
// sg-caddy (its Reload file) and recreates nothing.
func TestRouteRecreatesNothing(t *testing.T) {
	ctx := context.Background()
	f, svc := routedFixture(t, nil)
	op := OwnerActor(org, SourceCLI)
	if _, err := svc.Deploy(ctx, op, "shop", DeployRequest{Spec: shopSpec}); err != nil {
		t.Fatal(err)
	}
	hashes := func() map[string]string {
		_, a := caddyConf(t, f)
		out := map[string]string{}
		for _, c := range a.Containers {
			out[c.Name] = c.ConfigHash + " " + strings.Join(c.Networks, ",")
		}
		return out
	}
	before := hashes()
	for _, y := range []string{
		routedSpec("back.example.com", 9100),
		routedSpec("back.example.com", 9200) + "    allow:\n      - ips: [203.0.113.0/24]\n",
		"name: office\nservices: {}\n",
	} {
		if _, err := svc.Deploy(ctx, op, "office", DeployRequest{Spec: y}); err != nil {
			t.Fatal(err)
		}
		if now := hashes(); !reflect.DeepEqual(now, before) {
			t.Errorf("after %q the containers changed:\n%v\nwant\n%v", y, now, before)
		}
	}
}

// A route's domain and another organisation's are refused alike both ways:
// another organisation can't take a route's host, and a route can't take a
// host assigned to another organisation, used or not.
func TestRouteDomainAcrossOrganisations(t *testing.T) {
	ctx := context.Background()
	f, acme := twoOrgs(t, true)
	svc := f.srv.Service()
	svc.edgeGW.note(f.nodeID, edgeGateway, edgeGatewaysOf(config.DefaultEdgeSubnet))
	deployAs(t, f, org, "office", routedSpec("back.example.com", 9100), nil)
	deployAs(t, f, acme.ID, "shop", acmeShopSpec, nil)

	taken := strings.Replace(acmeShopSpec, "shop.acme.test", "back.example.com", 1)
	_, err := svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: taken})
	if err == nil || !strings.Contains(err.Error(), "back.example.com") || strings.Contains(err.Error(), "office") || strings.Contains(err.Error(), "route") {
		t.Errorf("acme taking the route's host: %v", err)
	}
	for _, host := range []string{"shop.acme.test", "other.acme.test"} {
		_, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec(host, 9100)})
		if err == nil || !strings.Contains(err.Error(), host) {
			t.Errorf("a route on acme's host %s: %v", host, err)
		}
	}
	if conf, _ := caddyConf(t, f); !strings.Contains(conf, `"`+edgeGateway+`:9100"`) || strings.Contains(conf, "acme.test\"],\"handle\":[{\"handler\":\"reverse_proxy\",\"upstreams\":[{\"dial\":\""+edgeGateway) {
		t.Errorf("the route or acme's host moved:\n%s", conf)
	}
}

// In direct mode the box serves a route's domain itself, as a service's:
// sg-caddypublic takes it, and sg-caddy dials the ingress host's port.
func TestDirectModeServesARoute(t *testing.T) {
	ctx := context.Background()
	f, _, dns, _ := directBox(t, false)
	svc := f.srv.Service()
	dns.set("back.example.test", boxAddr)
	if _, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.test", 9100)}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(directServed(t, f), "back.example.test") {
		t.Errorf("sg-caddypublic serves %v, not the route's domain", directServed(t, f))
	}
	gw, ok := svc.edgeGW.get(f.nodeID)
	if !ok {
		t.Fatal("no gateway")
	}
	if conf, _ := caddyConf(t, f); !strings.Contains(conf, `"`+gw.String()+`:9100"`) {
		t.Errorf("sg-caddy does not dial the host's port:\n%s", conf)
	}
}

// With the stored spec unreadable, only a fragment that keeps routes
// (HostRoutes) counts as the app having had them: a damaged fragment
// doesn't, so the recovery deploy of an app that never had routes is
// refused to nobody for its routes. A readable fragment that keeps routes
// still makes taking them away an operator's.
func TestRecoveryDeployOfAnAppWithoutRoutes(t *testing.T) {
	ctx := context.Background()
	f, svc := routedFixture(t, nil)
	const plain = "name: shop\nservices:\n  web:\n    image: nginx:1.27\n"
	if _, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "shop", DeployRequest{Spec: plain}); err != nil {
		t.Fatal(err)
	}
	damageSpecOf(t, f, org, "shop")
	damageFragmentOf(t, f, org, "shop")
	before, err := readRoutesBefore(ctx, allApps(f.st, org), "shop")
	if err != nil {
		t.Fatal(err)
	}
	if before.had {
		t.Error("a damaged fragment counts as routes the app had")
	}
	snap, err := svc.snapshot(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := spec.Parse([]byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.checkRoutes(ctx, agentActor(), org, before, sp, snap); err != nil {
		t.Errorf("an agent's recovery deploy of an app without routes: %v", err)
	}
	member := Actor{Org: org, Name: "ada", Source: SourceCLI, Access: orgOwnerAccess(org)}
	if _, err := svc.Deploy(ctx, member, "shop", DeployRequest{Spec: plain}); err != nil {
		t.Errorf("a member's recovery deploy of an app without routes: %v", err)
	}

	if _, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.com", 9100)}); err != nil {
		t.Fatal(err)
	}
	damageSpecOf(t, f, org, "office")
	_, err = svc.Deploy(ctx, member, "office", DeployRequest{Spec: "name: office\nservices: {}\n"})
	wantRouteRefused(t, "a member taking unreadable routes away", err, KindForbidden, routesRefusedRemove)
}
