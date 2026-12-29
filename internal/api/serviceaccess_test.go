package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// everybodyOn is who may reach service at domain when neither the file
// nor an override has a list.
func everybodyOn(service, domain string) ServiceAccess {
	return ServiceAccess{Service: service, Domain: domain, Everybody: true, Allow: []AccessEntry{}, FileEverybody: true, FileAllow: []AccessEntry{}}
}

// officeAndGate is a list of an office's range and the gate's Bearer token.
var officeAndGate = []AccessEntry{{IPs: []string{"203.0.113.0/24"}}, {Token: "GATE"}}

// undigested is l with each Digest blanked, to compare with a value
// written out (TestAccessFromRefusesAChangeMadeMeanwhile checks digests).
func undigested(l []ServiceAccess) []ServiceAccess {
	out := slices.Clone(l)
	for i := range out {
		out[i].Digest = ""
	}
	return out
}

// undigestedExposed is l with each Access.Digest blanked.
func undigestedExposed(l []ExposedDomain) []ExposedDomain {
	out := slices.Clone(l)
	for i := range out {
		out[i].Access.Digest = ""
	}
	return out
}

func listOf(es ...AccessEntry) ServiceAccessRequest { return ServiceAccessRequest{Allow: es} }

// hashesOnNode are the config hashes of the node's containers, by name.
func hashesOnNode(t *testing.T, f *fixture) map[string]string {
	t.Helper()
	a, _ := nodeAssignment(t, f, f.nodeID)
	return configHashes(a)
}

func deploymentCount(t *testing.T, f *fixture, app string) int {
	t.Helper()
	deps, err := allApps(f.st, org).Deployments(context.Background(), app)
	if err != nil {
		t.Fatal(err)
	}
	return len(deps)
}

// The access of a service is shown, planned, set and cleared, through the
// service and the API: the plan stores nothing, a change stores the
// override and redeploys, so that sg-caddy serves the list (and the
// verifier the token's hash) with no container recreated, and the clear
// goes back to the file's.
func TestAccessSetClearShow(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", exposedSpec("gate", domain), nil)
	was, deps := hashesOnNode(t, f), deploymentCount(t, f, "gate")

	got, err := svc.AppAccess(ctx, owner, "gate")
	if err != nil || !reflect.DeepEqual(undigested(got), []ServiceAccess{everybodyOn("web", domain)}) {
		t.Fatalf("access = %+v, %v", got, err)
	}
	plan, err := svc.PlanAccessChange(ctx, owner, "gate", "web", &ServiceAccessRequest{Allow: officeAndGate}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Closes) != 1 || !strings.Contains(plan.Closes[0], "everybody not in this list is cut off, live users included") ||
		!strings.Contains(plan.Closes[0], "`203.0.113.0/24`") || !strings.Contains(plan.Closes[0], "`GATE`") || len(plan.Opens) != 0 {
		t.Errorf("plan = %+v", plan)
	}
	if !plan.From.Everybody || plan.To.Everybody || !reflect.DeepEqual(plan.To.Allow, officeAndGate) || !plan.To.Overridden {
		t.Errorf("plan from %+v to %+v", plan.From, plan.To)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "gate"); len(o) != 0 {
		t.Fatalf("the plan stored %+v", o)
	}

	res, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(officeAndGate...))
	if err != nil {
		t.Fatal(err)
	}
	if res.DeploymentID == "" || res.Plan.Service != "web" || len(res.Plan.Closes) != 1 {
		t.Errorf("answer = %+v", res)
	}
	if n := deploymentCount(t, f, "gate"); n != deps+1 {
		t.Errorf("deployments %d -> %d, want one redeploy", deps, n)
	}
	r := ingressRoutes(t, f)[domain]
	if r.Closed || r.Allow == nil || len(r.Allow.Entries) != 2 || !r.Allow.NeedsVerifier() {
		t.Errorf("the route is %+v", r)
	}
	if a, _ := nodeAssignment(t, f, f.nodeID); a.Verify == nil || len(onNode(a.Verify, domain)) != 1 {
		t.Errorf("the verifier's entries are %+v", a.Verify)
	}
	if now := hashesOnNode(t, f); !reflect.DeepEqual(now, was) {
		t.Errorf("containers changed: %v, were %v", now, was)
	}
	want := ServiceAccess{Service: "web", Domain: domain, Allow: officeAndGate, FileEverybody: true, FileAllow: []AccessEntry{}, Overridden: true}
	if got, err := svc.AppAccess(ctx, owner, "gate"); err != nil || !reflect.DeepEqual(undigested(got), []ServiceAccess{want}) {
		t.Errorf("access = %+v, %v", got, err)
	}
	if det, err := svc.App(ctx, owner, "gate"); err != nil || len(det.Exposed) != 1 || !reflect.DeepEqual(undigestedExposed(det.Exposed)[0].Access, want) {
		t.Errorf("the app's exposed = %+v, %v", det.Exposed, err)
	}
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(officeAndGate...)); kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "already") {
		t.Errorf("the same list again: %v", err)
	}

	// Through the API: the list, a plan, the clear's plan and the clear.
	tok := f.owner.Token
	code, body := gateCall(t, f, "GET", "/v1/apps/gate/access", tok, "")
	var shown []ServiceAccess
	if code != http.StatusOK || json.Unmarshal([]byte(body), &shown) != nil || !reflect.DeepEqual(undigested(shown), []ServiceAccess{want}) {
		t.Errorf("GET access = %d %s", code, body)
	}
	code, body = gateCall(t, f, "PUT", "/v1/apps/gate/access/web?dry_run=true", tok, `{"everybody": true}`)
	var p AccessPlan
	if code != http.StatusOK || json.Unmarshal([]byte(body), &p) != nil || len(p.Opens) != 1 || !strings.Contains(p.Opens[0], "opens it to everybody") || !p.To.Everybody {
		t.Errorf("PUT dry run = %d %s", code, body)
	}
	code, body = gateCall(t, f, "DELETE", "/v1/apps/gate/access/web?dry_run=true", tok, "")
	if code != http.StatusOK || json.Unmarshal([]byte(body), &p) != nil || !p.To.Everybody || p.To.Overridden {
		t.Errorf("DELETE dry run = %d %s", code, body)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "gate"); len(o) != 1 {
		t.Errorf("a dry run changed the overrides: %+v", o)
	}
	code, body = gateCall(t, f, "DELETE", "/v1/apps/gate/access/web", tok, "")
	var cleared AccessChangeResponse
	if code != http.StatusOK || json.Unmarshal([]byte(body), &cleared) != nil || cleared.DeploymentID == "" {
		t.Errorf("DELETE = %d %s", code, body)
	}
	if r := ingressRoutes(t, f)[domain]; r.Allow != nil || r.Closed {
		t.Errorf("the route after the clear is %+v", r)
	}
	if got, err := svc.AppAccess(ctx, owner, "gate"); err != nil || !reflect.DeepEqual(undigested(got), []ServiceAccess{everybodyOn("web", domain)}) {
		t.Errorf("access after the clear = %+v, %v", got, err)
	}
	if now := hashesOnNode(t, f); !reflect.DeepEqual(now, was) {
		t.Errorf("containers changed: %v, were %v", now, was)
	}
	if _, err := svc.ClearAccess(ctx, owner, "gate", "web", ""); kindOf(err) != KindNotFound {
		t.Errorf("a second clear: %v", err)
	}
	code, body = gateCall(t, f, "PUT", "/v1/apps/gate/access/web", tok, `{"allow":[{"ips":["198.51.100.0/24"]}]}`)
	if code != http.StatusOK {
		t.Errorf("PUT = %d %s", code, body)
	}
	if r := ingressRoutes(t, f)[domain]; r.Allow == nil || len(r.Allow.Entries) != 1 || r.Allow.NeedsVerifier() {
		t.Errorf("the route after PUT is %+v", r)
	}
}

// What can't be served is refused before anything is stored: a service with
// no expose or no domain, a list a file could not hold (each empty form as
// JSON too), both a list and everybody, a token the app does not have or
// that is short, and a token where the ingress node can't check one.
func TestAccessRefusedBeforeAnythingIsStored(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	deployAs(t, f, org, "gate", `name: gate
services:
  web:
    image: nginx:1.27
    expose:
      port: 8080
      domain: gate.example.test
  inner:
    image: nginx:1.27
    expose:
      port: 8080
  worker:
    image: nginx:1.27
`, nil)
	if err := f.vault.Set(ctx, allApps(f.st, org), "gate", "SHORT", "too-short", "owner"); err != nil {
		t.Fatal(err)
	}
	deps := deploymentCount(t, f, "gate")
	for _, c := range []struct {
		service string
		req     ServiceAccessRequest
		want    string
	}{
		{"worker", listOf(officeAndGate...), "has no expose"},
		{"nope", listOf(officeAndGate...), "has no service"},
		{"inner", listOf(officeAndGate...), "has no domain"},
		{"web", ServiceAccessRequest{}, "give the entries of allow, or everybody"},
		{"web", ServiceAccessRequest{Allow: []AccessEntry{}}, "allow is empty"},
		{"web", ServiceAccessRequest{Allow: officeAndGate, Everybody: true}, "not both"},
		{"web", listOf(AccessEntry{IPs: []string{"0.0.0.0/0"}}), "is every address"},
		{"web", listOf(AccessEntry{}), "holds no condition"},
		{"web", listOf(AccessEntry{Token: "MISSING"}), "the token of entry 1 of service web names no secret of app gate"},
		{"web", listOf(AccessEntry{Token: "SHORT"}), "which is 9 bytes"},
		{"web", listOf(AccessEntry{Token: "GATE", Header: "Authorization"}), "leave header out"},
		{"web.expose", listOf(officeAndGate...), "service name"},
	} {
		_, err := svc.SetAccess(ctx, owner, "gate", c.service, c.req)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %+v: %v, want %q", c.service, c.req, err, c.want)
		}
	}
	// Every form a file refuses as empty, sent as JSON.
	for _, body := range []string{
		`{"allow": [null]}`,
		`{"allow": [{}]}`,
		`{"allow": [{"ips": []}]}`,
		`{"allow": [{"ips": null, "token": "GATE"}]}`,
		`{"allow": [{"ips": [], "token": "GATE"}]}`,
		`{"allow": [{"ips": ["203.0.113.0/24"], "token": ""}]}`,
		`{"allow": [{"ips": ["203.0.113.0/24"], "token": null}]}`,
		`{"allow": [{"token": "GATE", "header": ""}]}`,
		`{"allow": [{"ips": ["203.0.113.0/24", null]}]}`,
		`{"allow": [{"IPS": ["203.0.113.0/24"]}]}`,
		`{"Allow": [{"ips": ["203.0.113.0/24"]}]}`,
		`{"allow": [{"ips": ["203.0.113.0/24"]}], "more": 1}`,
		`{"allow": []}`,
		`{}`,
		`{"allow": [{"token": "hunter2-Super/Secret+Value=="}]}`,
	} {
		code, out := gateCall(t, f, "PUT", "/v1/apps/gate/access/web", f.owner.Token, body)
		if code != http.StatusBadRequest || strings.Contains(out, "hunter2") {
			t.Errorf("PUT %s = %d %s, want 400", body, code, out)
		}
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "gate"); len(o) != 0 {
		t.Errorf("overrides = %+v", o)
	}
	if n := deploymentCount(t, f, "gate"); n != deps {
		t.Errorf("deployments %d -> %d", deps, n)
	}
	if _, ok := findEntry(f.auditActions(t), "access.set"); ok {
		t.Error("access.set audited")
	}

	// An ingress node whose agent can't check tokens takes a list of
	// addresses, never one with a token.
	if err := f.srv.noteVerify(ctx, f.nodeID, "node", false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(officeAndGate...)); err == nil || !strings.Contains(err.Error(), "can't check tokens") {
		t.Errorf("a token list on an older agent: %v", err)
	}
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(officeAndGate[0])); err != nil {
		t.Errorf("an address list on an older agent: %v", err)
	}
}

// The override outlives a deploy of the file: the next deploy, with the
// file's own list or none, serves the override's.
func TestAccessOverrideOutlivesAFileDeploy(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
	ctx := context.Background()
	const domain = "office.example.test"
	deployAs(t, f, org, "office", exposedSpec("office", domain), nil)
	if _, err := f.srv.Service().SetAccess(ctx, OwnerActor(org, SourceCLI), "office", "web", listOf(AccessEntry{IPs: []string{"198.51.100.0/24"}})); err != nil {
		t.Fatal(err)
	}
	for _, sp := range []string{exposedSpec("office", domain), ipsSpec("office", domain), strings.Replace(exposedSpec("office", domain), "nginx:1.27", "nginx:1.28", 1)} {
		deployAs(t, f, org, "office", sp, nil)
		r := ingressRoutes(t, f)[domain]
		if r.Allow == nil || len(r.Allow.Entries) != 1 || !slices.Equal(r.Allow.Entries[0].Prefixes, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}) {
			t.Errorf("after a file deploy the route is %+v", r)
		}
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "office"); len(o) != 1 || o[0].Path != "web.expose.allow" {
		t.Errorf("overrides = %+v", o)
	}
	// A deploy of another app keeps it too: the compose reads it.
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	if r := ingressRoutes(t, f)[domain]; r.Allow == nil || len(r.Allow.Entries) != 1 {
		t.Errorf("after another app's deploy the route is %+v", r)
	}
}

// A file deploy whose own list changed and differs from the override says
// so; the same file again says nothing.
func TestFileListDiffersFromOverrideWarns(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
	ctx := context.Background()
	const domain = "office.example.test"
	deployAs(t, f, org, "office", ipsSpec("office", domain), nil)
	if _, err := f.srv.Service().SetAccess(ctx, OwnerActor(org, SourceCLI), "office", "web", listOf(AccessEntry{IPs: []string{"198.51.100.0/24"}})); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(ipsSpec("office", domain), "203.0.113.0/24", "192.0.2.0/24", 1)
	res := deployAs(t, f, org, "office", changed, nil)
	w := "web.expose.allow is overridden in the dashboard (ips=198.51.100.0/24); the file now says ips=192.0.2.0/24"
	if !slices.Contains(res.Warnings, w) {
		t.Errorf("warnings = %q", res.Warnings)
	}
	if res := deployAs(t, f, org, "office", changed, nil); len(res.Warnings) != 0 {
		t.Errorf("the same file again warns %q", res.Warnings)
	}
	res = deployAs(t, f, org, "office", exposedSpec("office", domain), nil)
	if w := "web.expose.allow is overridden in the dashboard (ips=198.51.100.0/24); the file now says everybody"; !slices.Contains(res.Warnings, w) {
		t.Errorf("warnings = %q", res.Warnings)
	}
	// A file that comes to say what the override says: nothing to warn of.
	res = deployAs(t, f, org, "office", strings.Replace(ipsSpec("office", domain), "203.0.113.0/24", "198.51.100.0/24", 1), nil)
	if len(res.Warnings) != 0 {
		t.Errorf("a file equal to the override warns %q", res.Warnings)
	}
}

// A deploy refused after its checks stores nothing of the change: the old
// list is stored and served, and a compose meanwhile (another app's deploy)
// serves it too, never the list whose deploy was not accepted.
func TestAccessRefusedDeployLeavesTheOldList(t *testing.T) {
	f, _ := cfFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := Actor{Org: org, Name: "owner", Account: "acc", Access: testAccess(org, "acc", RoleOwner)}
	snap, err := svc.snapshot(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	node := snap.Ingress.Node
	const domain = "galerie.example.net"
	if _, err := svc.SetAccess(ctx, owner, "galerie", "caddy", listOf(AccessEntry{IPs: []string{"203.0.113.0/24"}})); err != nil {
		t.Fatal(err)
	}
	stored, _ := allApps(f.st, org).Overrides(ctx, "galerie")
	sets := len(auditActions(t, f, "access.set"))
	var served ingress.Route
	refuse := func() {
		if _, err := svc.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
			t.Error(err)
		}
		served = ingressRoutes(t, f)[domain]
		mustSaveSettings(t, f, map[string]any{"ingress.node": "edge"}, false)
	}
	for _, c := range []struct {
		name   string
		change func() error
	}{
		{"everybody", func() error {
			_, err := svc.SetAccess(ctx, owner, "galerie", "caddy", ServiceAccessRequest{Everybody: true})
			return err
		}},
		{"the clear", func() error { _, err := svc.ClearAccess(ctx, owner, "galerie", "caddy", ""); return err }},
	} {
		served = ingress.Route{}
		svc.beforeDeployTx.Store(&refuse)
		err := c.change()
		svc.beforeDeployTx.Store(nil)
		mustSaveSettings(t, f, map[string]any{"ingress.node": node}, false)
		if err == nil {
			t.Fatalf("%s went through", c.name)
		}
		if served.Allow == nil || len(served.Allow.Entries) != 1 {
			t.Errorf("%s: a compose before its deploy was accepted served %+v", c.name, served)
		}
		if o, _ := allApps(f.st, org).Overrides(ctx, "galerie"); len(o) != 1 || o[0].Value != stored[0].Value {
			t.Errorf("%s: overrides = %+v, want %+v", c.name, o, stored)
		}
		if n := len(auditActions(t, f, "access.set")); n != sets {
			t.Errorf("%s: %d access.set entries, want %d", c.name, n, sets)
		}
		if n := len(auditActions(t, f, "access.clear")); n != 0 {
			t.Errorf("%s: %d access.clear entries", c.name, n)
		}
		if r := ingressRoutes(t, f)[domain]; r.Allow == nil || len(r.Allow.Entries) != 1 {
			t.Errorf("%s: afterwards the route is %+v", c.name, r)
		}
	}
}

// servesOnly reports whether r admits requests from prefix alone.
func servesOnly(r ingress.Route, prefix string) bool {
	return !r.Closed && r.Allow != nil && len(r.Allow.Entries) == 1 && len(r.Allow.Entries[0].Prefixes) == 1 &&
		r.Allow.Entries[0].Prefixes[0].String() == prefix && r.Allow.Entries[0].Slot < 0
}

// routedGateSpec is ipsSpec's app gate with a route to port 9100 of the
// ingress host: every deploy of it is an operator's.
func routedGateSpec(domain string) string {
	return ipsSpec("gate", domain) + "routes:\n  back:\n    domain: back.example.test\n    port: 9100\n"
}

// Review I1: a change is checked as its deploy is, in full, before anything
// is stored. A person who may not deploy the app as it would become (a
// member who is no operator, on an app with routes) is refused; nothing is
// stored or audited, and no compose serves the list.
func TestAccessNeedsWhatItsDeployNeeds(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	svc.edgeGW.note(f.nodeID, edgeGateway, edgeGatewaysOf(config.DefaultEdgeSubnet))
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", routedGateSpec(domain), nil)
	member := Actor{Org: org, Name: "ada", Source: SourceCLI, Access: orgOwnerAccess(org)}
	_, err := svc.SetAccess(ctx, member, "gate", "web", ServiceAccessRequest{Everybody: true})
	wantRouteRefused(t, "a member's everybody", err, KindForbidden, "an app with routes is deployed by an operator")
	if o, _ := allApps(f.st, org).Overrides(ctx, "gate"); len(o) != 0 {
		t.Errorf("the refused change stored %+v", o)
	}
	if es := append(auditActions(t, f, "access.set"), auditActions(t, f, "access.clear")...); len(es) != 0 {
		t.Errorf("the refused change was audited: %+v", es)
	}
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	if r := ingressRoutes(t, f)[domain]; r.Allow == nil || len(r.Allow.Entries) != 1 {
		t.Errorf("after the refused change the route is %+v", r)
	}
	// The clear is the deploy of the file's list: the member may not either.
	if _, err := svc.SetAccess(ctx, OwnerActor(org, SourceCLI), "gate", "web", listOf(AccessEntry{IPs: []string{"198.51.100.0/24"}})); err != nil {
		t.Fatal(err)
	}
	stored, _ := allApps(f.st, org).Overrides(ctx, "gate")
	_, err = svc.ClearAccess(ctx, member, "gate", "web", "")
	wantRouteRefused(t, "a member's clear", err, KindForbidden, "an app with routes is deployed by an operator")
	if o, _ := allApps(f.st, org).Overrides(ctx, "gate"); len(o) != 1 || o[0].Value != stored[0].Value {
		t.Errorf("after the refused clear overrides = %+v", o)
	}
	if n := len(auditActions(t, f, "access.clear")); n != 0 {
		t.Errorf("the refused clear was audited %d times", n)
	}
	if r := ingressRoutes(t, f)[domain]; !servesOnly(r, "198.51.100.0/24") {
		t.Errorf("after the refused clear the route is %+v", r)
	}
}

// Review I2: two people change one list at once, both from what they saw.
// One wins; the other is refused with the list as it is now, and nothing of
// its change is stored or served: a range one of them took out is never
// served again.
func TestAccessChangesMeanwhileOneWins(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	const domain, office, bad, other = "gate.example.test", "203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24"
	deployAs(t, f, org, "gate", exposedSpec("gate", domain), nil)
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(AccessEntry{IPs: []string{office}}, AccessEntry{IPs: []string{bad}})); err != nil {
		t.Fatal(err)
	}
	var first error
	hook := func() {
		svc.beforeDeployTx.Store(nil)
		_, first = svc.SetAccess(ctx, owner, "gate", "web", listOf(AccessEntry{IPs: []string{office}}))
	}
	svc.beforeDeployTx.Store(&hook)
	_, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(AccessEntry{IPs: []string{office}}, AccessEntry{IPs: []string{bad}}, AccessEntry{IPs: []string{other}}))
	svc.beforeDeployTx.Store(nil)
	if first != nil {
		t.Fatalf("the first change: %v", first)
	}
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindConflict || se.Code != CodePlanChanged || !strings.Contains(se.Message, office) ||
		strings.Contains(se.Message, other) || strings.Contains(se.Message, bad) {
		t.Errorf("the second change: %v, want refused with the list as it is now", err)
	}
	got, err := svc.AppAccess(ctx, owner, "gate")
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0].Allow, []AccessEntry{{IPs: []string{office}}}) {
		t.Errorf("access = %+v, %v", got, err)
	}
	served := func(when string) {
		t.Helper()
		r := ingressRoutes(t, f)[domain]
		if !servesOnly(r, office) {
			t.Errorf("%s the route is %+v", when, r)
		}
	}
	served("after the refusal")
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	served("after another app's deploy")
	// A change planned on a list replaced before its redeploy began is
	// refused at once, as one replaced during it.
	stale := &accessWrite{app: "gate", service: "web", value: accessValue{everybody: true}.encode(), audit: map[string]any{}}
	_, err = svc.redeployApp(ctx, owner, "gate", RedeployRequest{}, redeploy{access: stale})
	if !errors.As(err, &se) || se.Code != CodePlanChanged || !strings.Contains(se.Message, office) {
		t.Errorf("a change planned on no override: %v", err)
	}
	served("after the stale change")
	if n := len(auditActions(t, f, "access.set")); n != 2 {
		t.Errorf("%d access.set entries, want 2", n)
	}
}

// Review Focus 1: an access override that can't be read never serves the
// service open. The app is not deployed while it can't be read, a compose
// for another app keeps the route's list as it was served, and the access
// answer says it can't be read; setting it again repairs it.
func TestUnreadableAccessOverrideNeverOpens(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", exposedSpec("gate", domain), nil)
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(officeAndGate...)); err != nil {
		t.Fatal(err)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	macs := onNode(a.Verify, domain)
	damageCell(t, f, "overrides", "value_enc", "org_id=? AND app=? AND path=?", org, "gate", "web.expose.allow")

	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	r := ingressRoutes(t, f)[domain]
	if r.Allow == nil || len(r.Allow.Entries) != 2 || !r.Allow.NeedsVerifier() {
		t.Fatalf("with its override unreadable the route is %+v: served open or lost its list", r)
	}
	a, _ = nodeAssignment(t, f, f.nodeID)
	if a.Verify == nil || !slices.EqualFunc(onNode(a.Verify, domain), macs, func(x, y model.VerifyEntry) bool { return x.MAC == y.MAC }) {
		t.Errorf("the verifier's entries are %+v, want %+v", a.Verify, macs)
	}
	_, err := svc.Deploy(ctx, owner, "gate", DeployRequest{Spec: exposedSpec("gate", domain)})
	if err == nil || !strings.Contains(err.Error(), "access override of service \"web\" can't be read") {
		t.Errorf("a deploy over an unreadable override: %v", err)
	}
	if _, err := svc.Redeploy(ctx, owner, "gate", RedeployRequest{}); err == nil {
		t.Error("a redeploy over an unreadable override went through")
	}
	got, err := svc.AppAccess(ctx, owner, "gate")
	if err != nil || len(got) != 1 || !got[0].Unreadable || got[0].Everybody || len(got[0].Allow) != 0 || !got[0].Overridden {
		t.Errorf("access = %+v, %v", got, err)
	}
	if r := ingressRoutes(t, f)[domain]; r.Allow == nil || len(r.Allow.Entries) != 2 {
		t.Errorf("after the refused deploys the route is %+v", r)
	}
	// Setting it again repairs it, and says it can't tell what it opens.
	res, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(officeAndGate[0]))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Plan.Closes) != 1 || !strings.Contains(res.Plan.Closes[0], "can't be read") {
		t.Errorf("plan = %+v", res.Plan)
	}
	if r := ingressRoutes(t, f)[domain]; r.Allow == nil || len(r.Allow.Entries) != 1 || r.Allow.NeedsVerifier() {
		t.Errorf("after the repair the route is %+v", r)
	}
}

// A stored value that opens but is no list counts as unreadable: it never
// serves the service open either.
func TestMalformedAccessOverrideIsUnreadable(t *testing.T) {
	sp, err := spec.Parse([]byte(exposedSpec("gate", "gate.example.test")))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{`{"everybody":false}`, `{"everybody":false,"allow":[{}]}`, `{"everybody":true,"allow":[{"ips":["10.0.0.0/8"]}]}`, `[]`, `{"everybody":false,"allow":[{"ips":["10.0.0.0/8"]}],"x":1}`} {
		_, err := effectiveApp(sp, []store.Override{{Path: "web.expose.allow", Value: v}})
		var u errUnreadAccess
		if !errors.As(err, &u) || !unreadable(err) {
			t.Errorf("%s: %v", v, err)
		}
	}
}

// The audit log names the change by entry: its kinds, its ranges and its
// token's name, and what it replaced. No token's value, hash or the
// override's stored value is in it.
func TestAccessAuditNamesKindsNeverTokens(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", exposedSpec("gate", domain), nil)
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(AccessEntry{IPs: []string{"198.51.100.0/24"}, Token: "OPS", Header: "X-Ops-Token"})); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ClearAccess(ctx, owner, "gate", "web", ""); err != nil {
		t.Fatal(err)
	}
	set, clear := auditActions(t, f, "access.set"), auditActions(t, f, "access.clear")
	if len(set) != 1 || len(clear) != 1 {
		t.Fatalf("access.set %+v, access.clear %+v", set, clear)
	}
	entry := []any{map[string]any{"kinds": []any{"ips", "token"}, "ips": []any{"198.51.100.0/24"}, "token": "OPS", "header": "X-Ops-Token"}}
	if d := set[0].Data; d["service"] != "web" || d["was"] != "everybody" || !reflect.DeepEqual(d["entries"], entry) || d["value"] != nil {
		t.Errorf("access.set data = %+v", d)
	}
	if d := clear[0].Data; d["entries"] != "everybody" || !reflect.DeepEqual(d["was"], entry) {
		t.Errorf("access.clear data = %+v", d)
	}
	key := openVerifyKey(t, k, gateServedAfterSet(t, f, svc, owner, domain))
	mac := macOf(key, routeKey(t, f, org, "gate", domain), "X-Ops-Token", opsValue)
	b, _ := json.Marshal(f.auditActions(t))
	for _, s := range []string{opsValue, opsValue[:12], mac, `\"everybody\"`} {
		if strings.Contains(string(b), s) {
			t.Errorf("the audit log holds %.20s", s)
		}
	}
}

// gateServedAfterSet sets the OPS entry again and returns the node's
// verifier table, whose key opens the hashes made.
func gateServedAfterSet(t *testing.T, f *fixture, svc *Service, owner Actor, domain string) *model.VerifyTable {
	t.Helper()
	if _, err := svc.SetAccess(context.Background(), owner, "gate", "web", listOf(AccessEntry{IPs: []string{"198.51.100.0/24"}, Token: "OPS", Header: "X-Ops-Token"})); err != nil {
		t.Fatal(err)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	if a.Verify == nil || len(onNode(a.Verify, domain)) != 1 {
		t.Fatalf("the verifier's table is %+v", a.Verify)
	}
	return a.Verify
}

// heldAccess is the agent's request, held: the hold's id and summary.
func heldAccess(t *testing.T, h *holdFixture, method, path, body string) (string, string) {
	t.Helper()
	code, _, out := h.call(t, h.agent.Token, method, path, body, nil)
	var hb heldBody
	if code != http.StatusForbidden || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("%s %s = %d %s, want a hold", method, path, code, out)
	}
	stored, err := h.st.Hold(context.Background(), hb.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	return hb.ApprovalID, stored.Summary
}

// Every change an agent makes to who may reach a service is held, and the
// approval says what it closes, then what it opens: a first list cuts off
// everybody else, live users included, and taking the last away opens it to
// everybody. An invalid list is refused at once, never held. The person's
// own change is not held.
func TestAccessHeldForAgents(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	h.keyNode(t)
	announceVerifier(t, h.fixture)
	if _, err := h.owner.Deploy(ctx, "office", exposedSpec("office", "office.example.test"), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "office")
	const path = "/v1/apps/office/access/web"
	id, sum := heldAccess(t, h, "PUT", path, `{"allow":[{"ips":["203.0.113.0/24"]}]}`)
	lines := strings.Split(sum, "\n")
	if len(lines) != 2 || lines[0] != "change who may reach `office/web`" ||
		lines[1] != "everybody not in this list is cut off, live users included: it admits only requests from `203.0.113.0/24`" {
		t.Errorf("summary = %q", sum)
	}
	if o, _ := allApps(h.st, org).Overrides(ctx, "office"); len(o) != 0 {
		t.Fatalf("a held change stored %+v", o)
	}
	h.approve(t, id)
	code, _, out := h.call(t, h.agent.Token, "PUT", path, `{"allow":[{"ips":["203.0.113.0/24"]}]}`, map[string]string{"Approval": id})
	if code != http.StatusOK {
		t.Fatalf("the approved change = %d %s", code, out)
	}
	if o, _ := allApps(h.st, org).Overrides(ctx, "office"); len(o) != 1 {
		t.Fatalf("the approved change stored %+v", o)
	}
	// Another list: held, saying what it closes, then what it opens.
	if err := h.vault.Set(ctx, allApps(h.st, org), "office", "GATE", gateValue, "dana"); err != nil {
		t.Fatal(err)
	}
	_, sum = heldAccess(t, h, "PUT", path, `{"allow":[{"ips":["198.51.100.0/24"]},{"token":"GATE","header":"X-Gate"}]}`)
	if want := "change who may reach `office/web`\nno longer admits requests from `203.0.113.0/24`\n" +
		"admits requests from `198.51.100.0/24`\nadmits the token `GATE` in `X-Gate` from any address"; sum != want {
		t.Errorf("summary = %q, want %q", sum, want)
	}
	// Everybody, and the clear: held, opening it to everybody.
	for _, c := range []struct{ method, body string }{{"PUT", `{"everybody":true}`}, {"DELETE", ""}} {
		_, sum := heldAccess(t, h, c.method, path, c.body)
		if want := "change who may reach `office/web`\nopens it to everybody: anyone may reach it, not only requests from `203.0.113.0/24`"; sum != want {
			t.Errorf("%s: summary = %q, want %q", c.method, sum, want)
		}
	}
	// What can never go through is refused with its reason, not held.
	before, _ := allApps(h.st, org).Holds(ctx, h.person.ID, "pending")
	for body, want := range map[string]string{
		`{"allow":[{"ips":["0.0.0.0/0"]}]}`:                   "is every address",
		`{"allow":[{"ips":[], "token":"GATE"}]}`:              "is empty",
		`{"allow":[{"token":"NONE"}]}`:                        "names no secret of app office",
		`{"allow":[{"ips":["10.0.0.0/8"]}],"everybody":true}`: "not both",
	} {
		code, _, out := h.call(t, h.agent.Token, "PUT", path, body, nil)
		if code != http.StatusBadRequest || !strings.Contains(out, want) || strings.Contains(out, CodeApprovalRequired) {
			t.Errorf("%s = %d %s, want 400 saying %q", body, code, out, want)
		}
	}
	if after, _ := allApps(h.st, org).Holds(ctx, h.person.ID, "pending"); len(after) != len(before) {
		t.Errorf("an impossible change was held: %d -> %d", len(before), len(after))
	}
	// A dry run is the plan alone: it changes nothing and is not held.
	code, _, out = h.call(t, h.agent.Token, "PUT", path+"?dry_run=true", `{"everybody":true}`, nil)
	if code != http.StatusOK {
		t.Errorf("an agent's dry run = %d %s", code, out)
	}
	// The person's own change is not held.
	code, _, out = h.call(t, h.own, "PUT", path, `{"everybody":true}`, nil)
	if code != http.StatusOK {
		t.Errorf("the person's change = %d %s", code, out)
	}
}

// accessTicketRefusesAnotherList: an approval of one list is no approval of
// another on the same service.
func accessTicketRefusesAnotherList(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	if _, err := h.owner.Deploy(ctx, "office", exposedSpec("office", "office.example.test"), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "office")
	const path = "/v1/apps/office/access/web"
	id, _ := heldAccess(t, h, "PUT", path, `{"allow":[{"ips":["203.0.113.0/24"]}]}`)
	h.approve(t, id)
	for _, body := range []string{`{"allow":[{"ips":["198.51.100.0/24"]}]}`, `{"allow":[{"ips":["203.0.113.0/24"]},{"ips":["0.0.0.0/1"]}]}`, `{"everybody":true}`} {
		if code, _, out := h.call(t, h.agent.Token, "PUT", path, body, map[string]string{"Approval": id}); code != http.StatusForbidden {
			t.Errorf("another list on the ticket = %d %s", code, out)
		}
	}
	if code, _, out := h.call(t, h.agent.Token, "DELETE", path, "", map[string]string{"Approval": id}); code/100 == 2 {
		t.Errorf("a clear on the ticket = %d %s", code, out)
	}
	if o, _ := allApps(h.st, org).Overrides(ctx, "office"); len(o) != 0 {
		t.Errorf("a refused ticket stored %+v", o)
	}
	if code, _, out := h.call(t, h.agent.Token, "PUT", path, `{"allow":[{"ips":["203.0.113.0/24"]}]}`, map[string]string{"Approval": id}); code != http.StatusOK {
		t.Errorf("the approved list = %d %s", code, out)
	}
}

// The ingress routes of the box keep a route's list from the file alone:
// no override names a route.
func TestAccessCoversServicesOnly(t *testing.T) {
	if p := accessPath("web"); p != "web.expose.allow" {
		t.Errorf("path = %s", p)
	}
	if got := accessOverrides([]store.Override{{Path: "routes.back.allow"}, {Path: "web.expose.allow"}, {Path: "a.b.expose.allow"}}); len(got) != 1 || got["web"].Path != "web.expose.allow" {
		t.Errorf("overrides = %+v", got)
	}
}

// Who may not read an app's secrets names none as a token that the app's
// lists did not name: the gate would tell a guess from the value. A list of
// addresses, and a token already in a list, are theirs to set.
func TestAccessTokenNeedsSecretsRead(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	deployAs(t, f, org, "gate", ipsSpec("gate", "gate.example.test"), nil)
	deployer := Actor{Org: org, Name: "dee", Account: "dee", Access: testAccess(org, "dee", RoleDeployer)}
	_, err := svc.SetAccess(ctx, deployer, "gate", "web", listOf(officeAndGate...))
	if kindOf(err) != KindForbidden || !strings.Contains(err.Error(), "the token of entry 2 of service web") || !strings.Contains(err.Error(), "secrets.read") {
		t.Errorf("a deployer's token list: %v", err)
	}
	if _, err := svc.PlanAccessChange(ctx, deployer, "gate", "web", &ServiceAccessRequest{Allow: officeAndGate}, ""); kindOf(err) != KindForbidden {
		t.Errorf("a deployer's plan of a token list: %v", err)
	}
	if o, _ := allApps(f.st, org).Overrides(ctx, "gate"); len(o) != 0 {
		t.Fatalf("overrides = %+v", o)
	}
	if _, err := svc.SetAccess(ctx, deployer, "gate", "web", listOf(AccessEntry{IPs: []string{"198.51.100.0/24"}})); err != nil {
		t.Errorf("a deployer's address list: %v", err)
	}
	if _, err := svc.SetAccess(ctx, OwnerActor(org, SourceCLI), "gate", "web", listOf(officeAndGate...)); err != nil {
		t.Fatal(err)
	}
	// GATE is in a list now: narrowing to it is the deployer's to do.
	if _, err := svc.SetAccess(ctx, deployer, "gate", "web", listOf(AccessEntry{Token: "GATE"})); err != nil {
		t.Errorf("a deployer's list of a token already named: %v", err)
	}
}

// A token named only by an override is a use of its secret: the deletion
// plan says so.
func TestDeleteSecretNamesItsOverriddenGateUse(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	deployAs(t, f, org, "gate", exposedSpec("gate", "gate.example.test"), nil)
	if _, err := f.srv.Service().SetAccess(ctx, OwnerActor(org, SourceCLI), "gate", "web", listOf(AccessEntry{Token: "OPS", Header: "X-Ops-Token"})); err != nil {
		t.Fatal(err)
	}
	p, err := f.srv.Service().PlanDeleteSecret(ctx, OwnerActor(org, SourceCLI), "gate", "OPS")
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(p.Uses, func(u SecretUse) bool { return u.Kind == UseGate }); i < 0 || p.Uses[i].Name != "web" {
		t.Errorf("the plan's uses %+v name no gate", p.Uses)
	}
}

// A token named only by an override is regated as a file's is: a new
// value replaces the old at once, and a deletion refuses it at once.
func TestTokenOfAnOverrideRegatesAtOnce(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", exposedSpec("gate", domain), nil)
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(AccessEntry{Token: "OPS", Header: "X-Ops-Token"})); err != nil {
		t.Fatal(err)
	}
	const newValue = opsValue + "-new"
	if _, err := svc.SetSecret(ctx, owner, "gate", "OPS", newValue); err != nil {
		t.Fatal(err)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	key := openVerifyKey(t, k, a.Verify)
	if es := onNode(a.Verify, domain); len(es) != 1 || es[0].MAC != macOf(key, routeKey(t, f, org, "gate", domain), "X-Ops-Token", newValue) {
		t.Errorf("after the set the entries are %+v", es)
	}
	p, err := svc.PlanDeleteSecret(ctx, owner, "gate", "OPS")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteSecret(ctx, owner, "gate", "OPS", p.Digest); err != nil {
		t.Fatal(err)
	}
	if a, _ := nodeAssignment(t, f, f.nodeID); a.Verify != nil && len(onNode(a.Verify, domain)) != 0 {
		t.Errorf("after the deletion the entries are %+v", onNode(a.Verify, domain))
	}
}

// An access override that can't be read is never silent: Status and the
// app's page warn access-unreadable, naming the service and what to do.
// The app's routes to the ingress host are not taken for routes of a spec
// that can't be read: they are served, and no route-closed warning says
// otherwise. The service's route keeps the list it was served with.
func TestUnreadableAccessHasItsWord(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	svc.edgeGW.note(f.nodeID, edgeGateway, edgeGatewaysOf(config.DefaultEdgeSubnet))
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", routedGateSpec(domain), nil)
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(officeAndGate...)); err != nil {
		t.Fatal(err)
	}
	damageCell(t, f, "overrides", "value_enc", "org_id=? AND app=? AND path=?", org, "gate", "web.expose.allow")

	w := warningOf(t, f, "access-unreadable")
	for _, part := range []string{"(access-unreadable)", "gate", `"web"`, "sheerglass access set gate web", "sheerglass access clear gate web"} {
		if !strings.Contains(w, part) {
			t.Errorf("access-unreadable warning %q does not say %q", w, part)
		}
	}
	if w := warningOf(t, f, WarnRouteClosed); w != "" {
		t.Errorf("route-closed warning = %q, want none", w)
	}
	det, err := svc.App(ctx, owner, "gate")
	if err != nil || !slices.ContainsFunc(det.Warnings, func(w Warning) bool { return w.Kind == "access-unreadable" && w.Key == "gate" }) {
		t.Errorf("the app's warnings = %+v, %v", det.Warnings, err)
	}
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	rs := ingressRoutes(t, f)
	if r := rs[domain]; r.Closed || r.Allow == nil || len(r.Allow.Entries) != 2 || !r.Allow.NeedsVerifier() {
		t.Errorf("the service's route is %+v: served open or lost its list", r)
	}
	if r := rs["back.example.test"]; r.Closed || len(r.Upstream) == 0 {
		t.Errorf("the route to the ingress host is %+v, want served", r)
	}
}

// Review M1: an access override that can't be read blocks only what needs
// the list (the app's deploys). The app's domains are listed and the box's
// DNS work reads its hosts. A move or a rename is refused, as the store
// refuses to move any value of the app that can't be opened, so that the
// row can be put back from a backup (internal/store's TestRehomeFailsWhole):
// a conflict naming the service and the way out, never an internal error.
// A run and the env view are refused alike. Once the override is cleared,
// all of them go through.
func TestDamagedAccessBlocksOnlyWhatNeedsIt(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	if _, err := r.svc.SetAccess(ctx, r.op, "galerie", "caddy", listOf(AccessEntry{IPs: []string{"203.0.113.0/24"}})); err != nil {
		t.Fatal(err)
	}
	markDone(t, r.fixture, "galerie")
	damageCell(t, r.fixture, "overrides", "value_enc", "org_id=? AND app=? AND path=?", org, "galerie", "caddy.expose.allow")
	apps, err := r.svc.Apps(ctx, r.op)
	if i := slices.IndexFunc(apps, func(a AppSummary) bool { return a.Name == "galerie" }); err != nil || i < 0 || len(apps[i].Domains) == 0 {
		t.Errorf("apps = %+v, %v; want galerie's domains", apps, err)
	}
	if hosts, err := r.svc.hostAppsStrict(ctx, org); err != nil || len(hosts) == 0 {
		t.Errorf("the hosts in use = %v, %v", hosts, err)
	}
	wayOut := func(what string, err error) {
		t.Helper()
		var se *ServiceError
		if !errors.As(err, &se) || se.Kind != KindConflict {
			t.Errorf("%s: %v, want a conflict", what, err)
			return
		}
		for _, part := range []string{`"caddy"`, "can't be read", "sheerglass access set galerie caddy", "sheerglass access clear galerie caddy"} {
			if !strings.Contains(se.Message, part) {
				t.Errorf("%s: %q does not say %q", what, se.Message, part)
			}
		}
	}
	_, err = r.svc.RenameApp(ctx, r.op, "galerie", RenameRequest{Name: "gallery"})
	wayOut("rename", err)
	p, err := r.svc.PlanMove(ctx, r.op, "galerie", MoveRequest{To: "acme", Name: "perline"})
	if err == nil {
		_, err = r.svc.MoveApp(ctx, r.op, "galerie", MoveRequest{To: "acme", Name: "perline", Plan: p.Digest})
	}
	wayOut("move", err)
	_, err = r.svc.StartRun(ctx, r.op, "galerie", RunRequest{Service: "api", Command: []string{"true"}})
	wayOut("run", err)
	_, err = r.svc.Env(ctx, OwnerActor(org, SourceCLI), "galerie")
	wayOut("env", err)
	if _, err := r.svc.ClearAccess(ctx, r.op, "galerie", "caddy", ""); err != nil {
		t.Fatalf("the clear of the unreadable override: %v", err)
	}
	markDone(t, r.fixture, "galerie")
	r.move(t, "perline")
	inAcme := r.actor(t, r.acme.ID, r.olga.ID, "olga", true)
	if _, err := r.svc.RenameApp(ctx, inAcme, "perline", RenameRequest{Name: "gallery"}); err != nil {
		t.Fatalf("rename: %v", err)
	}
}

// Review M2: an approval is of the list as it was: once a person changed
// it, the agent's approved request is refused, and the person's list stays.
func TestAccessApprovalVoidOnceTheListChanged(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	if _, err := h.owner.Deploy(ctx, "office", exposedSpec("office", "office.example.test"), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "office")
	const path = "/v1/apps/office/access/web"
	const asked = `{"allow":[{"ips":["203.0.113.0/24"]}]}`
	id, _ := heldAccess(t, h, "PUT", path, asked)
	h.approve(t, id)
	if code, _, out := h.call(t, h.own, "PUT", path, `{"allow":[{"ips":["198.51.100.0/24"]}]}`, nil); code != http.StatusOK {
		t.Fatalf("the person's change = %d %s", code, out)
	}
	if code, _, out := h.call(t, h.agent.Token, "PUT", path, asked, map[string]string{"Approval": id}); code/100 == 2 {
		t.Errorf("the approval after the list changed = %d %s", code, out)
	}
	got, err := h.fixture.srv.Service().AppAccess(ctx, OwnerActor(org, SourceCLI), "office")
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0].Allow, []AccessEntry{{IPs: []string{"198.51.100.0/24"}}}) {
		t.Errorf("access = %+v, %v", got, err)
	}
}

// An agent's approved clear is void once the file's list changed: the
// approval said what the clear opens to, the file's list it showed.
func TestAccessApprovalVoidOnceTheFileChanged(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	const domain = "office.example.test"
	if _, err := h.owner.Deploy(ctx, "office", ipsSpec("office", domain), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "office")
	const path = "/v1/apps/office/access/web"
	if code, _, out := h.call(t, h.own, "PUT", path, `{"allow":[{"ips":["198.51.100.0/24"]}]}`, nil); code != http.StatusOK {
		t.Fatalf("the person's change = %d %s", code, out)
	}
	markDone(t, h.fixture, "office")
	id, _ := heldAccess(t, h, "DELETE", path, "")
	h.approve(t, id)
	if _, err := h.owner.Deploy(ctx, "office", exposedSpec("office", domain), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "office")
	if code, _, out := h.call(t, h.agent.Token, "DELETE", path, "", map[string]string{"Approval": id}); code/100 == 2 {
		t.Errorf("the approved clear after the file changed = %d %s", code, out)
	}
	got, err := h.fixture.srv.Service().AppAccess(ctx, OwnerActor(org, SourceCLI), "office")
	if err != nil || len(got) != 1 || !got[0].Overridden {
		t.Errorf("access = %+v, %v", got, err)
	}
}

// Review M4: a deployer who may not read secrets clears an override back to
// the file's list, which names a token: the token is the app's already, as
// a deploy of that file would have it.
func TestDeployerClearsBackToAFileWithAToken(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", ipsSpec("gate", domain)+"        - token: GATE\n", nil)
	if _, err := svc.SetAccess(ctx, OwnerActor(org, SourceCLI), "gate", "web", listOf(AccessEntry{IPs: []string{"198.51.100.0/24"}})); err != nil {
		t.Fatal(err)
	}
	deployer := Actor{Org: org, Name: "dee", Account: "dee", Access: testAccess(org, "dee", RoleDeployer)}
	if _, err := svc.PlanAccessChange(ctx, deployer, "gate", "web", nil, ""); err != nil {
		t.Errorf("a deployer's plan of the clear: %v", err)
	}
	if _, err := svc.ClearAccess(ctx, deployer, "gate", "web", ""); err != nil {
		t.Errorf("a deployer's clear: %v", err)
	}
	if r := ingressRoutes(t, f)[domain]; r.Allow == nil || len(r.Allow.Entries) != 2 || !r.Allow.NeedsVerifier() {
		t.Errorf("after the clear the route is %+v", r)
	}
}

// A domain change is still stored before its redeploy (changeDomain), so a
// compose meanwhile serves the service on its new host. Its list follows
// it, never wider: the same entries, and none of the verifier's token
// entries, whose hashes are of the old host until the redeploy, so a token
// is refused there. A refused redeploy puts the old host back.
func TestDomainChangeWindowKeepsTheList(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	const domain, moved = "gate.example.test", "gate2.example.test"
	deployAs(t, f, org, "gate", exposedSpec("gate", domain), nil)
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(officeAndGate...)); err != nil {
		t.Fatal(err)
	}
	snap, err := svc.snapshot(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	var served ingress.Route
	var macs int
	window := func() {
		svc.beforeDeployTx.Store(nil)
		if _, err := svc.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
			t.Error(err)
		}
		served = ingressRoutes(t, f)[moved]
		if a, _ := nodeAssignment(t, f, f.nodeID); a.Verify != nil {
			macs = len(onNode(a.Verify, moved))
		}
		mustSaveSettings(t, f, map[string]any{"ingress.node": "edge"}, false)
	}
	svc.beforeDeployTx.Store(&window)
	_, err = svc.SetDomain(ctx, owner, "gate", "web", moved, false)
	svc.beforeDeployTx.Store(nil)
	mustSaveSettings(t, f, map[string]any{"ingress.node": snap.Ingress.Node}, false)
	if err == nil {
		t.Fatal("the domain change went through")
	}
	if served.Closed || served.Allow == nil || len(served.Allow.Entries) != 2 || macs != 0 {
		t.Errorf("in the window the new host served %+v with %d token entries, want the same list and none", served, macs)
	}
	if r := ingressRoutes(t, f)[domain]; r.Allow == nil || len(r.Allow.Entries) != 2 {
		t.Errorf("afterwards the old host is %+v", r)
	}
}

// A change sent with the digest of the plan it was shown (from) is refused,
// plan_changed with the list as it is now, when who may reach the service
// changed since: by another person's change between the dry run and the
// change, for a set and a clear, or by a file deploy during the redeploy.
// Nothing is stored or audited then; with the current digest it goes
// through.
func TestAccessFromRefusesAChangeMadeMeanwhile(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	const domain, office, other = "gate.example.test", "203.0.113.0/24", "198.51.100.0/24"
	deployAs(t, f, org, "gate", exposedSpec("gate", domain), nil)
	digest := func() string {
		t.Helper()
		got, err := svc.AppAccess(ctx, owner, "gate")
		if err != nil || len(got) != 1 || got[0].Digest == "" {
			t.Fatalf("access = %+v, %v", got, err)
		}
		return got[0].Digest
	}
	planned := func(req *ServiceAccessRequest) string {
		t.Helper()
		p, err := svc.PlanAccessChange(ctx, owner, "gate", "web", req, "")
		if err != nil {
			t.Fatal(err)
		}
		if p.From.Digest == "" || p.To.Digest != "" {
			t.Fatalf("the plan's digests: from %q, to %q", p.From.Digest, p.To.Digest)
		}
		return p.From.Digest
	}
	refused := func(what string, err error, now string) {
		t.Helper()
		var se *ServiceError
		if !errors.As(err, &se) || se.Kind != KindConflict || se.Code != CodePlanChanged || !strings.Contains(se.Message, now) ||
			!strings.Contains(se.Message, "nothing was changed") {
			t.Errorf("%s: %v, want plan_changed naming %s", what, err, now)
		}
	}
	file := digest()
	if planned(&ServiceAccessRequest{Allow: []AccessEntry{{IPs: []string{other}}}}) != file {
		t.Error("the plan's from is not the shown digest")
	}

	// Set: another person narrows between the dry run and the change.
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", listOf(AccessEntry{IPs: []string{office}})); err != nil {
		t.Fatal(err)
	}
	narrowed := digest()
	if narrowed == file {
		t.Fatal("the digest did not change with the override")
	}
	sets := len(auditActions(t, f, "access.set"))
	_, err := svc.SetAccess(ctx, owner, "gate", "web", ServiceAccessRequest{Everybody: true, From: file})
	refused("a set planned on the file's list", err, office)
	code, body := gateCall(t, f, "PUT", "/v1/apps/gate/access/web", f.owner.Token, `{"everybody": true, "from": "`+file+`"}`)
	if code != http.StatusConflict || !strings.Contains(body, CodePlanChanged) {
		t.Errorf("PUT with a stale from = %d %s", code, body)
	}
	if n := len(auditActions(t, f, "access.set")); n != sets || digest() != narrowed {
		t.Errorf("a refused set stored something: %d access.set, was %d", n, sets)
	}

	// Clear: the same, with ?from=.
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", ServiceAccessRequest{Allow: []AccessEntry{{IPs: []string{office}}, {IPs: []string{other}}}, From: narrowed}); err != nil {
		t.Fatalf("a set from the current digest: %v", err)
	}
	widened := digest()
	_, err = svc.ClearAccess(ctx, owner, "gate", "web", narrowed)
	refused("a clear planned on a replaced list", err, other)
	code, body = gateCall(t, f, "DELETE", "/v1/apps/gate/access/web?from="+narrowed, f.owner.Token, "")
	if code != http.StatusConflict || !strings.Contains(body, CodePlanChanged) {
		t.Errorf("DELETE with a stale from = %d %s", code, body)
	}
	if digest() != widened || len(auditActions(t, f, "access.clear")) != 0 {
		t.Error("a refused clear changed the override")
	}
	code, body = gateCall(t, f, "DELETE", "/v1/apps/gate/access/web?from="+widened, f.owner.Token, "")
	if code != http.StatusOK {
		t.Fatalf("DELETE with the current from = %d %s", code, body)
	}
	if digest() != file {
		t.Error("back to the file's list, the digest is not the file's")
	}

	// Under the save lock: a file deploy during the redeploy changes the
	// file's list, which the change was planned on.
	hook := func() {
		svc.beforeDeployTx.Store(nil)
		deployAs(t, f, org, "gate", ipsSpec("gate", domain), nil)
	}
	svc.beforeDeployTx.Store(&hook)
	_, err = svc.SetAccess(ctx, owner, "gate", "web", ServiceAccessRequest{Allow: []AccessEntry{{IPs: []string{other}}}, From: file})
	svc.beforeDeployTx.Store(nil)
	refused("a set whose file changed during its redeploy", err, "the spec file's")
	if got, _ := svc.AppAccess(ctx, owner, "gate"); len(got) != 1 || got[0].Overridden {
		t.Errorf("the refused set stored %+v", got)
	}

	// A clear is bound to the file's list its plan showed, also under an
	// override: a file deploy between the plan and the clear changes what
	// the clear opens to.
	if _, err := svc.SetAccess(ctx, owner, "gate", "web", ServiceAccessRequest{Allow: []AccessEntry{{IPs: []string{other}}}, From: digest()}); err != nil {
		t.Fatal(err)
	}
	shown := planned(nil)
	deployAs(t, f, org, "gate", exposedSpec("gate", domain), nil) // the file's list goes: clearing would open it to everybody
	_, err = svc.ClearAccess(ctx, owner, "gate", "web", shown)
	refused("a clear whose file changed after its plan", err, "the spec file's: everybody")
	if got, _ := svc.AppAccess(ctx, owner, "gate"); len(got) != 1 || !got[0].Overridden {
		t.Errorf("the refused clear removed the override: %+v", got)
	}

	// A from that is no string is refused as the body it is.
	if code, body := gateCall(t, f, "PUT", "/v1/apps/gate/access/web?dry_run=true", f.owner.Token, `{"everybody": true, "from": 3}`); code != http.StatusBadRequest {
		t.Errorf("a from that is a number = %d %s", code, body)
	}
}

// A service the app does not have, or does not expose, is not found to
// every access change, as to the access list (the CLI exits 3 alike).
func TestAccessUnknownServiceIsNotFound(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	deployAs(t, f, org, "gate", `name: gate
services:
  web:
    image: nginx:1.27
    expose:
      port: 8080
      domain: gate.example.test
  worker:
    image: nginx:1.27
`, nil)
	for _, service := range []string{"nope", "worker"} {
		_, err := svc.PlanAccessChange(ctx, owner, "gate", service, &ServiceAccessRequest{Everybody: true}, "")
		_, errSet := svc.SetAccess(ctx, owner, "gate", service, ServiceAccessRequest{Everybody: true})
		_, errClear := svc.ClearAccess(ctx, owner, "gate", service, "")
		for what, e := range map[string]error{"plan": err, "set": errSet, "clear": errClear} {
			if kindOf(e) != KindNotFound {
				t.Errorf("%s %s: %v, want not found", what, service, e)
			}
		}
	}
}
