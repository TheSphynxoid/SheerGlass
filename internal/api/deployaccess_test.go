package api

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
)

// What a deploy changes of who may reach an app (deployaccess.go).

// cutOff is what a first list on a served service says, for one range.
const cutOff = "everybody not in this list is cut off, live users included: it admits only requests from `203.0.113.0/24`"

// deployStart is the deploy.start entry of deployment id.
func deployStart(t *testing.T, f *fixture, id string) audit.Entry {
	t.Helper()
	for _, e := range f.auditActions(t) {
		if e.Action == "deploy.start" && e.Data["deployment"] == id {
			return e
		}
	}
	t.Fatalf("no deploy.start of %s", id)
	return audit.Entry{}
}

// throughJSON is v through JSON, as the audit log keeps it.
func throughJSON(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// A first list on a service that is served cuts off everybody else, those
// using it now too: the approval says so first, as a loss, and it is held.
// A service that gets its domain with its list opens to that list, a
// change; a list on a service that keeps no domain is no list to tell.
func TestFirstListOnAPublicServiceSaysItCutsOff(t *testing.T) {
	f := newFixture(t, time.Second)
	const was = "version: 2\nname: shop\nservices:\n  web:\n    image: nginx:1.27\n    expose: {port: 80, domain: shop.example.net}\n  api:\n    image: nginx:1.27\n"
	deployAs(t, f, org, "shop", was, nil)
	markDone(t, f, "shop")
	next := strings.Replace(was, "domain: shop.example.net}", "domain: shop.example.net, allow: [{ips: [203.0.113.0/24]}]}", 1)
	got := deployLines(t, f, was, next, nil)
	if want := []string{"deploy `shop`", "`web`: " + cutOff}; !slices.Equal(got, want) {
		t.Errorf("the approval says\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// A new domain with its list: nobody used it, so nobody is cut off.
	next = strings.Replace(was, "  api:\n    image: nginx:1.27\n", "  api:\n    image: nginx:1.27\n    expose: {port: 80, domain: api.example.net, allow: [{ips: [203.0.113.0/24]}]}\n", 1)
	got = deployLines(t, f, was, next, nil)
	if want := []string{"deploy `shop`", "`api`: opens to requests from `203.0.113.0/24`", "`api` domain changes to `api.example.net`", "the exposed port of `api` changes to `80`"}; !slices.Equal(got, want) {
		t.Errorf("a new domain with its list:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Losses first: a first list's cut-off comes before what an agent adds, a
// list that admits more and many services that each open to a list.
func TestDeployApprovalSaysListLossesFirst(t *testing.T) {
	f := newFixture(t, time.Second)
	const was = "version: 2\nname: shop\nservices:\n  web:\n    image: nginx:1.27\n    expose: {port: 80, domain: shop.example.net}\n" +
		"  zed:\n    image: nginx:1.27\n    expose: {port: 80, domain: zed.example.net, allow: [{ips: [198.51.100.0/24]}]}\n"
	deployAs(t, f, org, "shop", was, nil)
	markDone(t, f, "shop")
	next := "version: 2\nname: shop\nservices:\n"
	for _, n := range []string{"a1", "a2", "a3", "a4", "a5"} {
		next += "  " + n + ":\n    image: nginx:1.27\n    expose: {port: 80, domain: " + n + ".example.net, allow: [{ips: [192.0.2.0/24]}]}\n"
	}
	next += "  web:\n    image: nginx:1.27\n    expose: {port: 80, domain: shop.example.net, allow: [{ips: [203.0.113.0/24]}]}\n" +
		"  zed:\n    image: nginx:1.27\n    expose: {port: 80, domain: zed.example.net, allow: [{ips: [198.51.100.0/24, 192.0.2.0/24]}]}\n"
	got := deployLines(t, f, was, next, nil)
	if len(got) < 3 || got[1] != "`web`: "+cutOff {
		t.Fatalf("the cut-off is not the first line:\n%s", strings.Join(got, "\n"))
	}
	if got[2] != "`a1`: opens to requests from `192.0.2.0/24`" || !slices.Contains(got, "and 3 more openings") {
		t.Errorf("what opens is not after it, a few of it:\n%s", strings.Join(got, "\n"))
	}
	if slices.Contains(got, "`zed`: admits requests from `192.0.2.0/24`") {
		t.Errorf("a widened list stands past the few shown:\n%s", strings.Join(got, "\n"))
	}
}

// routeBox is a fixture whose ingress node reported sg-edge's gateway, app
// office deployed by an operator with route back to port 9100, and an
// operator whose agent the tests use.
func routeBox(t *testing.T) (*fixture, *Service, Actor) {
	t.Helper()
	f, svc := routedFixture(t, nil)
	if _, err := svc.Deploy(context.Background(), OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.com", 9100)}); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "office")
	op := putMember(t, f.st, org, "otto", RoleOwner, true)
	return f, svc, agentOf(op.ID)
}

// routedHoldFixture is a hold fixture whose ingress node reported sg-edge's
// gateway, with app office deployed by an operator with route back to port
// 9100, and whose person, an operator, has the agent.
func routedHoldFixture(t *testing.T) *holdFixture {
	t.Helper()
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.Settings["public.hostname"] = "sg.example.com" })
	svc := f.srv.Service()
	svc.edgeGW.note(f.nodeID, edgeGateway, edgeGatewaysOf(config.DefaultEdgeSubnet))
	if _, err := svc.Deploy(context.Background(), OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: routedSpec("back.example.com", 9100)}); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "office")
	op := putMember(t, f.st, org, "otto", RoleOwner, true)
	return &holdFixture{fixture: f, person: op, agent: putAgent(t, f.st, org, op.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{})}
}

// heldDeploy is h's agent's deploy of app as y, held: its approval's id.
func heldDeploy(t *testing.T, h *holdFixture, app, y string) string {
	t.Helper()
	code, _, out := h.call(t, h.agent.Token, "POST", "/v1/apps/"+app+"/deploy", jsonBody(DeployRequest{Spec: y}), nil)
	var hb heldBody
	if code != http.StatusForbidden || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("an agent's deploy of %s = %d %s, want held", app, code, out)
	}
	return hb.ApprovalID
}

// routesTicketRechecksTheOperator: an approved deploy of an app with
// routes does not go through once its person is no operator, and the
// approval is not spent.
func routesTicketRechecksTheOperator(t *testing.T) {
	h := routedHoldFixture(t)
	y := routedSpec("back.example.com", 9200)
	id := heldDeploy(t, h, "office", y)
	h.approve(t, id)
	if err := h.st.SetAccountOperator(context.Background(), h.person.ID, false); err != nil {
		t.Fatal(err)
	}
	code, _, out := h.call(t, h.agent.Token, "POST", "/v1/apps/office/deploy", jsonBody(DeployRequest{Spec: y}), map[string]string{"Approval": id})
	if code != http.StatusForbidden || !strings.Contains(out, "its person is no operator") {
		t.Errorf("after the operator flag was taken = %d %s", code, out)
	}
	if got, _ := h.st.Hold(context.Background(), id); got.State != "approved" {
		t.Errorf("state = %s, want approved", got.State)
	}
	if raw, _, _ := allApps(h.st, org).LatestSpec(context.Background(), "office"); strings.Contains(string(raw), "9200") {
		t.Error("the route moved")
	}
}

// deployTicketVoidOnceTheListChanged: an approved deploy does not go
// through once who may reach the app changed since, by a person's override:
// what the approval said it opens and closes is another change then.
func deployTicketVoidOnceTheListChanged(t *testing.T) {
	ctx := context.Background()
	const domain = "gate.example.test"
	// A wider list and another image: the image keeps it held once the
	// override makes the file's list no change.
	y := strings.Replace(strings.Replace(ipsSpec("gate", domain), "[203.0.113.0/24]", "[203.0.113.0/24, 198.51.100.0/24]", 1), "nginx:1.27", "nginx:1.28", 1)
	// Without a change meanwhile the approval goes through: the control.
	// With a person's override meanwhile, it is refused as an approval for
	// another target, and not spent.
	for _, changed := range []bool{false, true} {
		f, _ := gateBox(t, func(c *fixtureConf) { c.Settings["public.hostname"] = "sg.example.com" })
		p := putMember(t, f.st, org, "dana", RoleOwner, false)
		h := &holdFixture{fixture: f, person: p, agent: putAgent(t, f.st, org, p.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{})}
		deployAs(t, f, org, "gate", ipsSpec("gate", domain), nil)
		markDone(t, f, "gate")
		id := heldDeploy(t, h, "gate", y)
		h.approve(t, id)
		if changed {
			if _, err := f.srv.Service().SetAccess(ctx, OwnerActor(org, SourceCLI), "gate", "web", listOf(AccessEntry{IPs: []string{"192.0.2.0/24"}})); err != nil {
				t.Fatal(err)
			}
		}
		code, _, out := h.call(t, h.agent.Token, "POST", "/v1/apps/gate/deploy", jsonBody(DeployRequest{Spec: y}), map[string]string{"Approval": id})
		got, _ := h.st.Hold(ctx, id)
		switch {
		case !changed && (code != http.StatusOK || got.State != "used"):
			t.Errorf("with nothing changed meanwhile = %d %s (%s)", code, out, got.State)
		case changed && (code != http.StatusForbidden || !strings.Contains(out, CodeApprovalRefused) || got.State != "approved"):
			t.Errorf("after the list changed = %d %s (%s)", code, out, got.State)
		}
	}
}

// An agent's held route names its domain and the port of the ingress host
// it reaches (Review Focus 5): an added route, a moved one, one taken
// away, and one kept, since every deploy of an app with routes is an
// operator's.
func TestRouteApprovalNamesThePort(t *testing.T) {
	f, _, a := routeBox(t)
	deploy := func(y string) Risk {
		return assess(t, f, a, "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", pathOf("app", "office"), nil, DeployRequest{Spec: y}))
	}
	two := routedSpec("back.example.com", 9100) + "  admin:\n    domain: admin.example.com\n    port: 9200\n    allow:\n      - ips: [203.0.113.0/24]\n"
	for what, c := range map[string]struct {
		spec string
		want []string
	}{
		"kept": {routedSpec("back.example.com", 9100), []string{"deploy `office`",
			"route `back` stays on port `9100` of the ingress host at `back.example.com`, for everybody"}},
		"added": {two, []string{"deploy `office`",
			"route `admin` reaches port `9200` of the ingress host at `admin.example.com`, for requests from `203.0.113.0/24`",
			"route `back` stays on port `9100` of the ingress host at `back.example.com`, for everybody"}},
		"moved": {routedSpec("back.example.com", 9300), []string{"deploy `office`",
			"route `back` at `back.example.com` moves from port `9100` to port `9300` of the ingress host, for everybody"}},
		"moved behind a list": {routedSpec("back.example.com", 9300) + "    allow:\n      - ips: [203.0.113.0/24]\n", []string{"deploy `office`",
			"route `back`: " + cutOff,
			"route `back` at `back.example.com` moves from port `9100` to port `9300` of the ingress host, for requests from `203.0.113.0/24`"}},
		"another domain": {routedSpec("rear.example.com", 9100), []string{"deploy `office`",
			"route `back` domain changes from `back.example.com` to `rear.example.com`, at port `9100` of the ingress host, for everybody"}},
		"another domain and port": {routedSpec("rear.example.com", 9300), []string{"deploy `office`",
			"route `back` at `rear.example.com` moves from port `9100` to port `9300` of the ingress host, for everybody",
			"route `back` domain changes from `back.example.com` to `rear.example.com`, at port `9300` of the ingress host, for everybody"}},
		"taken away": {"name: office\nservices: {}\n", []string{"deploy `office`",
			"route `back` to port `9100` of the ingress host goes, and its domain `back.example.com`, which admitted everybody"}},
		"a list": {routedSpec("back.example.com", 9100) + "    allow:\n      - ips: [203.0.113.0/24]\n", []string{"deploy `office`",
			"route `back`: " + cutOff,
			"route `back` stays on port `9100` of the ingress host at `back.example.com`, for requests from `203.0.113.0/24`"}},
	} {
		r := deploy(c.spec)
		got := strings.Split(holdSummary(r), "\n")
		if !r.Risky || !slices.Equal(got, c.want) {
			t.Errorf("%s: risky %v\n%s\nwant\n%s", what, r.Risky, strings.Join(got, "\n"), strings.Join(c.want, "\n"))
		}
		// Each line of a route names its domain, the port of the ingress
		// host and who reaches it, whatever the change.
		for _, l := range got[1:] {
			if strings.HasPrefix(l, "route `") && !strings.Contains(l, "`: ") &&
				(!strings.Contains(l, " port `9") || !strings.Contains(l, ".example.com`") || !strings.Contains(l, "for ") && !strings.Contains(l, "admitted ")) {
				t.Errorf("%s: a route's line leaves out its domain, port or list: %s", what, l)
			}
		}
	} // A stored spec that can't be read: what goes can't be told, a route
	// among it.
	damageSpecOf(t, f, org, "office")
	if r := deploy("name: office\nservices: {}\n"); !strings.Contains(holdSummary(r), "can't be told (a volume, a database, a service, a route)") {
		t.Errorf("an unreadable stored spec:\n%s", holdSummary(r))
	}
}

// An agent's deploy of an app with routes is held for its person, and goes
// through once approved, if that person is an operator then; one no approval
// could let through is refused at once, with nothing held: its person is no
// operator, or its organisation is not the box's.
func TestAgentDeployOfRoutesIsHeld(t *testing.T) {
	ctx := context.Background()
	h := routedHoldFixture(t)
	f, svc, op := h.fixture, h.srv.Service(), h.person
	moved := jsonBody(DeployRequest{Spec: routedSpec("back.example.com", 9200)})
	code, _, out := h.call(t, h.agent.Token, "POST", "/v1/apps/office/deploy", moved, nil)
	var hb heldBody
	if code != http.StatusForbidden || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("an agent's route moved = %d %s, want held", code, out)
	}
	hold, err := f.st.Hold(ctx, hb.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hold.Summary, "route `back` at `back.example.com` moves from port `9100` to port `9200` of the ingress host") {
		t.Errorf("the approval says %q", hold.Summary)
	}
	h.approve(t, hb.ApprovalID)
	if code, _, out := h.call(t, h.agent.Token, "POST", "/v1/apps/office/deploy", moved, map[string]string{"Approval": hb.ApprovalID}); code != http.StatusOK {
		t.Fatalf("approved = %d %s", code, out)
	}
	raw, _, err := allApps(f.st, org).LatestSpec(ctx, "office")
	if err != nil || !strings.Contains(string(raw), "port: 9200") {
		t.Errorf("the approved deploy stored %s (%v)", raw, err)
	}

	// The person is no operator: no approval of theirs lets it through.
	dana := putMember(t, f.st, org, "dana", RoleOwner, false)
	other := putAgent(t, f.st, org, dana.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{})
	for what, y := range map[string]string{
		"kept":       routedSpec("back.example.com", 9200),
		"moved":      routedSpec("back.example.com", 9300),
		"taken away": "name: office\nservices: {}\n",
	} {
		code, _, out := h.call(t, other.Token, "POST", "/v1/apps/office/deploy", jsonBody(DeployRequest{Spec: y}), nil)
		if code != http.StatusForbidden || strings.Contains(out, CodeApprovalRequired) || !strings.Contains(out, "its person is no operator") {
			t.Errorf("%s by the agent of a person who is no operator = %d %s, want refused at once", what, code, out)
		}
	}
	if hs, err := allApps(f.st, org).Holds(ctx, dana.ID, "pending"); err != nil || len(hs) != 0 {
		t.Errorf("held: %+v, %v", hs, err)
	}

	// Another organisation: never routes, whoever approves.
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{"domain": "acme.test", "registry": "ghcr.io/acme"}), false); err != nil {
		t.Fatal(err)
	}
	a := agentOf(op.ID)
	a.Org, a.Access = acme.ID, testAccess(acme.ID, op.ID, RoleOwner, "read", "deploy", "write", "secrets")
	_, err = svc.assessRisk(ctx, a, "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", pathOf("app", "office"), nil, DeployRequest{Spec: routedSpec("back.example.com", 9100)}))
	wantRouteRefused(t, "an agent's routes in another organisation", err, KindForbidden, "only the box's organisation may have them")
}

// What a deploy changes of who may reach the app is in its deploy.start
// entry: per service what opens and closes and the list it leaves, by
// kinds, ranges as written and tokens' names, never their values; per route
// its change and port.
func TestDeployAuditNamesAccessKindsNeverTokens(t *testing.T) {
	f, _ := gateBox(t, nil)
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", exposedSpec("gate", domain), nil)
	resp, err := f.srv.Service().Deploy(context.Background(), OwnerActor(org, SourceCLI), "gate", DeployRequest{Spec: gatedSpec("gate", domain)})
	if err != nil {
		t.Fatal(err)
	}
	e := deployStart(t, f, resp.DeploymentID)
	allow := []any{
		map[string]any{"kinds": []any{"ips"}, "ips": []any{"203.0.113.0/24"}},
		map[string]any{"kinds": []any{"token"}, "token": "GATE"},
		map[string]any{"kinds": []any{"ips", "token"}, "ips": []any{"198.51.100.0/24"}, "token": "OPS", "header": "X-Ops-Token"},
	}
	want := []any{map[string]any{"service": "web", "allow": allow, "closes": []any{
		"everybody not in this list is cut off, live users included: it admits only requests from `203.0.113.0/24`; or requests with the token `GATE` as a Bearer token; or requests from `198.51.100.0/24` with the token `OPS` in `X-Ops-Token`"}}}
	if got := throughJSON(t, e.Data["access"]); !reflect.DeepEqual(got, want) {
		t.Errorf("access = %v\nwant %v", got, want)
	}
	if _, ok := e.Data["routes"]; ok {
		t.Errorf("routes = %v, want none", e.Data["routes"])
	}
	all, _ := json.Marshal(f.auditActions(t))
	for _, v := range []string{gateValue, opsValue, gateValue[:8], opsValue[:8]} {
		if strings.Contains(string(all), v) {
			t.Errorf("the audit log carries a token's value (%.4s…)", v)
		}
	}
	// Nothing changed: no access key.
	resp, err = f.srv.Service().Deploy(context.Background(), OwnerActor(org, SourceCLI), "gate", DeployRequest{Spec: gatedSpec("gate", domain)})
	if err != nil {
		t.Fatal(err)
	}
	if e := deployStart(t, f, resp.DeploymentID); e.Data["access"] != nil {
		t.Errorf("an unchanged list is audited: %v", e.Data["access"])
	}

	// Routes: each by its change and its port, the one it had for a move.
	g, svc, _ := routeBox(t)
	op := OwnerActor(org, SourceCLI)
	for _, c := range []struct {
		spec string
		want []any
	}{
		{routedSpec("back.example.com", 9300) + "  admin:\n    domain: admin.example.com\n    port: 9200\n", []any{
			map[string]any{"name": "admin", "change": "added", "port": float64(9200), "allow": "everybody"},
			map[string]any{"name": "back", "change": "port", "port": float64(9300), "was": float64(9100)}}},
		{"name: office\nservices: {}\n", []any{
			map[string]any{"name": "admin", "change": "removed", "port": float64(9200)},
			map[string]any{"name": "back", "change": "removed", "port": float64(9300)}}},
	} {
		resp, err := svc.Deploy(context.Background(), op, "office", DeployRequest{Spec: c.spec})
		if err != nil {
			t.Fatal(err)
		}
		if got := throughJSON(t, deployStart(t, g, resp.DeploymentID).Data["routes"]); !reflect.DeepEqual(got, c.want) {
			t.Errorf("routes = %v\nwant %v", got, c.want)
		}
	}
}

// A person's deploy says in its warnings what the agent's approval would:
// what a list closes and opens, and a route added, moved or taken away.
func TestDeployWarnsWhatOpensAndCloses(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", exposedSpec("gate", domain), nil)
	warns := func(y string) []string {
		t.Helper()
		resp, err := f.srv.Service().Deploy(ctx, OwnerActor(org, SourceCLI), "gate", DeployRequest{Spec: y})
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(resp.Warnings, func(w string) bool { return !strings.HasPrefix(w, "app gate: `web`") })
	}
	if got, want := warns(ipsSpec("gate", domain)), []string{"app gate: `web` closes: " + cutOff}; !slices.Equal(got, want) {
		t.Errorf("a first list warns %q, want %q", got, want)
	}
	wider := strings.Replace(ipsSpec("gate", domain), "[203.0.113.0/24]", "[203.0.113.0/24, 198.51.100.0/24]", 1)
	if got, want := warns(wider), []string{"app gate: `web` opens: admits requests from `198.51.100.0/24`"}; !slices.Equal(got, want) {
		t.Errorf("a wider list warns %q, want %q", got, want)
	}
	if got, want := warns(ipsSpec("gate", domain)), []string{"app gate: `web` closes: no longer admits requests from `198.51.100.0/24`"}; !slices.Equal(got, want) {
		t.Errorf("a narrower list warns %q, want %q", got, want)
	}
	if got := warns(ipsSpec("gate", domain)); len(got) != 0 {
		t.Errorf("the same list warns %q", got)
	}
	if got, want := warns(exposedSpec("gate", domain)), []string{"app gate: `web` opens: opens it to everybody: anyone may reach it, not only requests from `203.0.113.0/24`"}; !slices.Equal(got, want) {
		t.Errorf("no list warns %q, want %q", got, want)
	}

	g, svc, _ := routeBox(t)
	op := OwnerActor(org, SourceCLI)
	for _, c := range []struct{ spec, want string }{
		{routedSpec("back.example.com", 9100) + "  admin:\n    domain: admin.example.com\n    port: 9200\n",
			"app office: route `admin` reaches port `9200` of the ingress host at `admin.example.com`, for everybody"},
		{routedSpec("back.example.com", 9300), "app office: route `back` at `back.example.com` moves from port `9100` to port `9300` of the ingress host, for everybody"},
		{"name: office\nservices: {}\n", "app office: route `back` to port `9300` of the ingress host goes, and its domain `back.example.com`, which admitted everybody"},
	} {
		resp, err := svc.Deploy(ctx, op, "office", DeployRequest{Spec: c.spec})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(resp.Warnings, c.want) {
			t.Errorf("warnings %q, want %q", resp.Warnings, c.want)
		}
	}
	_ = g
}
