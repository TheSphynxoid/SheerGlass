package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"io"
	"log"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// testTailnetKey is the box's tailnet auth key in these tests.
const testTailnetKey = "tskey-auth-k3yForTheTailnetPair0123456789"

// tailnetReady makes f's ingress node one that can run the tailnet pair:
// keyed (unless it is), announcing the verifier (with sg-edge's gateway)
// and the tailnet, with the box's tailnet.auth_key saved by an operator.
func tailnetReady(t *testing.T, f *fixture) {
	t.Helper()
	ctx := context.Background()
	if enc, _, err := f.st.NodeKey(ctx, f.nodeID); err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	} else if enc == "" {
		f.keyNode(t)
	}
	announceVerifier(t, f)
	// An agent that says tailnet=1 polls as v0.21.0 does: able to roll,
	// rename and run the verifier too.
	if _, err := f.node.Poll(ctx, f.nodeID, 0, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.noteTailnet(ctx, f.nodeID, "node", true); err != nil {
		t.Fatal(err)
	}
	if err := saveAs(t, f, operatorOf(org), map[string]any{"tailnet.auth_key": testTailnetKey}, false); err != nil {
		t.Fatal(err)
	}
}

// tailnetBox is gateBox with its node able to run the tailnet pair and the
// box's tailnet key saved, and its Cloudflare fake.
func tailnetBox(t *testing.T) (*fixture, *seal.KeyPair, *fakeCloudflare) {
	t.Helper()
	cf := newFakeCloudflare()
	f, k := gateBox(t, func(o *fixtureConf) { o.Cloudflare = cf })
	tailnetReady(t, f)
	return f, k, cf
}

// tailnetOnly is app name at domain behind a list of the tailnet alone,
// with extra under expose (tailnet_dns, say).
func tailnetOnly(name, domain, extra string) string {
	return tailnetListSpec(name, domain, "        - tailnet: true\n") + extra
}

// tailnetMixed is app name at domain behind the tailnet and a range.
func tailnetMixed(name, domain string) string {
	return tailnetListSpec(name, domain, "        - tailnet: true\n        - ips: [203.0.113.0/24]\n")
}

// hashOf is the config hash of a's container name, "" when it has none.
func hashOf(a *model.Assignment, name string) string {
	c, _ := container(a, name)
	return c.ConfigHash
}

// appHashes is the config hash of every container of a that is no
// platform container of the tailnet pair.
func otherHashes(a *model.Assignment) map[string]string {
	out := map[string]string{}
	for _, c := range a.Containers {
		if c.Name != ingress.TailnetName && c.Name != ingress.CaddyTailnetName {
			out[c.Name] = c.ConfigHash
		}
	}
	return out
}

func saysPart(ws []string, part string) bool {
	return slices.ContainsFunc(ws, func(w string) bool { return strings.Contains(w, part) })
}

// The pair is composed on the ingress node once some route of the default
// organisation's apps has a tailnet entry, and only then: adding it
// recreates no other container (sg-caddy, the apps), its sg-tailnet's key
// reaches the node sealed, sg-caddytailnet serves the route, and the
// verifier's table names the route's organisation.
func TestTailnetPairComposedOnlyWhenNeeded(t *testing.T) {
	f, _, _ := tailnetBox(t)
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	deployAs(t, f, org, "office", ipsSpec("office", "office.example.test"), nil)
	before, _ := nodeAssignment(t, f, f.nodeID)
	if _, ok := container(before, ingress.TailnetName); ok {
		t.Fatalf("no tailnet route, and the node has sg-tailnet: %v", containerNames(before))
	}
	// The public edge serves the list as it did: the tailnet entry is the
	// tailnet edge's alone.
	res := deployAs(t, f, org, "office", tailnetListSpec("office", "office.example.test", "        - tailnet: true\n        - ips: [203.0.113.0/24]\n"), nil)
	after, _ := nodeAssignment(t, f, f.nodeID)
	tn, ok := container(after, ingress.TailnetName)
	ct, ok2 := container(after, ingress.CaddyTailnetName)
	if !ok || !ok2 {
		t.Fatalf("a tailnet route, and the node has %v", containerNames(after))
	}
	if ct.NetworkOf != ingress.TailnetName || tn.GatewayNetwork == "" {
		t.Errorf("the pair: sg-caddytailnet in %q, sg-tailnet's gateway network %q", ct.NetworkOf, tn.GatewayNetwork)
	}
	for name, h := range otherHashes(before) {
		if hashOf(after, name) != h {
			t.Errorf("the pair's arrival changed %s", name)
		}
	}
	raw, _, err := f.st.Assignment(context.Background(), f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), testTailnetKey) {
		t.Error("the tailnet's key is in the node's assignment in the clear")
	}
	if !slices.ContainsFunc(ct.Files, func(fl model.File) bool { return strings.Contains(string(fl.Content), "office.example.test") }) {
		t.Error("sg-caddytailnet does not serve office.example.test")
	}
	if after.Verify == nil || after.Verify.Orgs[nodeRoute(after.Verify, "office.example.test")] != org {
		t.Errorf("the verifier's table does not name the route's organisation: %+v", after.Verify)
	}
	// Its arrival stops nothing; it says the one stop of the setup to come.
	if saysPart(res.Warnings, tailnetStopNote) || !saysPart(res.Warnings, tailnetJoinNote) {
		t.Errorf("the pair's arrival says %q", res.Warnings)
	}
}

// Only the default organisation's routes are served on the tailnet: the
// pair of a node shared with another organisation carries none of its
// routes, and its deploy of a tailnet list is refused.
func TestTailnetOnlyDefaultOrg(t *testing.T) {
	f, acme := twoOrgs(t, true)
	tailnetReady(t, f)
	ctx := context.Background()
	if _, err := f.srv.Service().Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: tailnetOnly("shop", "shop.acme.test", "")}); err == nil {
		t.Fatal("another organisation deployed a tailnet list")
	}
	deployAs(t, f, acme.ID, "shop", exposedSpec("shop", "shop.acme.test"), nil)
	deployAs(t, f, org, "office", tailnetMixed("office", "office.example.test"), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	ct, ok := container(a, ingress.CaddyTailnetName)
	if !ok {
		t.Fatalf("no pair: %v", containerNames(a))
	}
	for _, fl := range ct.Files {
		if strings.Contains(string(fl.Content), "acme.test") {
			t.Errorf("the tailnet edge serves acme's route: %s", fl.Path)
		}
	}
}

// A tailnet list needs an ingress node that can run the pair: an agent
// that announced neither the verifier nor the tailnet, or only the
// verifier, is refused with its reason; an agent rolled back afterwards
// loses the pair, and status says why.
func TestTailnetNeedsCapabilities(t *testing.T) {
	ctx := context.Background()
	for _, verify := range []bool{false, true} {
		f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
		f.keyNode(t)
		if err := saveAs(t, f, operatorOf(org), map[string]any{"tailnet.auth_key": testTailnetKey}, false); err != nil {
			t.Fatal(err)
		}
		if verify {
			announceVerifier(t, f)
		}
		_, err := f.srv.Service().Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: tailnetOnly("office", "office.example.test", "")})
		wantRouteRefused(t, fmt.Sprintf("verify %v", verify), err, KindInvalid, "runs an agent older than v0.21.0, which can't serve the tailnet")
	}
	f, _, _ := tailnetBox(t)
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	if err := f.srv.noteTailnet(ctx, f.nodeID, "node", false); err != nil {
		t.Fatal(err)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	if _, ok := container(a, ingress.TailnetName); ok {
		t.Error("an agent without the capability keeps the pair")
	}
	st, err := f.srv.Service().Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(st.Nodes, func(n NodeStatus) bool { return n.Tailnet == TailnetAgentTooOld }) ||
		!slices.ContainsFunc(st.Warnings, func(w Warning) bool { return w.Kind == WarnTailnetOff }) {
		t.Errorf("status: nodes %+v, warnings %+v", st.Nodes, st.Warnings)
	}
}

// A tailnet list needs the box's tailnet key and a node key to seal it to.
// A key that can't be read stops the pair alone: its routes are served on
// no edge (never open), the node says why, and every other route is served
// as it was.
func TestTailnetNeedsAKey(t *testing.T) {
	ctx := context.Background()
	f, _ := gateBox(t, nil)
	if err := f.srv.noteTailnet(ctx, f.nodeID, "node", true); err != nil {
		t.Fatal(err)
	}
	_, err := f.srv.Service().Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: tailnetOnly("office", "office.example.test", "")})
	wantRouteRefused(t, "no tailnet key", err, KindInvalid, "the box has no tailnet key: an operator sets tailnet.auth_key")

	g := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
	announceVerifier(t, g)
	if err := g.srv.noteTailnet(ctx, g.nodeID, "node", true); err != nil {
		t.Fatal(err)
	}
	if err := saveAs(t, g, operatorOf(org), map[string]any{"tailnet.auth_key": testTailnetKey}, false); err != nil {
		t.Fatal(err)
	}
	_, err = g.srv.Service().Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: tailnetOnly("office", "office.example.test", "")})
	wantRouteRefused(t, "no node key", err, KindInvalid, "has no node key, so the tailnet's auth key can't be sealed to it")

	h, _, _ := tailnetBox(t)
	deployAs(t, h, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	deployAs(t, h, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	damageCell(t, h, "secrets", "value_enc", "org_id=? AND app=? AND name=?", org, settings.PlatformApp, settings.TailnetAuthKeyVault)
	before, _ := nodeAssignment(t, h, h.nodeID)
	deployAs(t, h, org, "blog", exposedSpec("blog", "blog.example.test"), nil)
	a, _ := nodeAssignment(t, h, h.nodeID)
	if _, ok := container(a, ingress.TailnetName); ok {
		t.Error("a key that can't be read, and the pair is composed")
	}
	if hashOf(a, ingress.CaddyName) == "" || ingressRoutes(t, h)["shop.example.test"].Closed {
		t.Errorf("the other routes: %+v", ingressRoutes(t, h)["shop.example.test"])
	}
	if r := ingressRoutes(t, h)["office.example.test"]; !r.Closed {
		t.Errorf("the tailnet's route on the public edge is %+v, want closed", r)
	}
	if hashOf(before, ingress.CaddyName) == "" {
		t.Fatal("no sg-caddy before")
	}
	st, err := h.srv.Service().Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(st.Nodes, func(n NodeStatus) bool { return n.Tailnet == TailnetAuthKeyUnreadable }) {
		t.Errorf("status nodes %+v", st.Nodes)
	}
}

// A deploy that leaves no route on the tailnet takes the pair away, and
// says its device stays in the tailnet. Its state volume stays on the node
// (the driver removes no volume: TestTailnetKeyGoneOnceJoined in ingress
// brings the pair back as the same device), and the server keeps the join:
// the pair that comes back is given no key.
func TestTailnetPairRemovedKeepsState(t *testing.T) {
	f, _, _ := tailnetBox(t)
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	tailnetReport(t, f, "running")
	res := deployAs(t, f, org, "office", exposedSpec("office", "office.example.test"), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	if _, ok := container(a, ingress.TailnetName); ok {
		t.Errorf("the pair stays: %v", containerNames(a))
	}
	if _, ok := container(a, ingress.CaddyTailnetName); ok {
		t.Errorf("sg-caddytailnet stays: %v", containerNames(a))
	}
	if !saysPart(res.Warnings, "the tailnet device sheerglass-box stays in your tailnet; delete it there if you won't use it again") {
		t.Errorf("warnings %q", res.Warnings)
	}
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	if has, _ := pairHasKey(t, f); has {
		t.Error("the pair brought back after its join is given the key again")
	}
}

// A change of what the pair is made from, while it runs, says its one
// stop: the tailnet's routes, for a short while; nothing else is made anew.
// While it does not run, the same save says nothing of it.
func TestTailnetImageChangeSaysItStops(t *testing.T) {
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	svc := f.srv.Service()
	res, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"tailnet.image": "tailscale/tailscale:v1.90.1"}), false)
	if err != nil || saysPart(res.Warnings, "short stop") {
		t.Fatalf("no pair: %+v, %v", res.Warnings, err)
	}
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	for _, v := range []map[string]any{
		{"tailnet.image": "tailscale/tailscale:v1.90.2"},
		{"tailnet.hostname": "office-box"},
		{"tailnet.auth_key": "tskey-auth-an0therKeyOfTheTailnet0123456789"},
	} {
		before, _ := nodeAssignment(t, f, f.nodeID)
		dry, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, v), true)
		if err != nil || !saysPart(dry.Warnings, tailnetStopNote) {
			t.Errorf("%v, dry run: %q, %v", v, dry.Warnings, err)
		}
		res, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, v), false)
		if err != nil || !saysPart(res.Warnings, tailnetStopNote) {
			t.Errorf("%v: %q, %v", v, res.Warnings, err)
		}
		after, _ := nodeAssignment(t, f, f.nodeID)
		if hashOf(after, ingress.TailnetName) == hashOf(before, ingress.TailnetName) {
			t.Errorf("%v: sg-tailnet is as it was", v)
		}
		for name, h := range otherHashes(before) {
			if hashOf(after, name) != h {
				t.Errorf("%v changed %s", v, name)
			}
		}
	}
}

// A service served on the tailnet alone has no tunnel route, no CNAME and
// no direct route; a mixed list keeps its public ones.
func TestAllTailnetServiceGetsNoTunnelRoute(t *testing.T) {
	f, _, cf := tailnetBox(t)
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	deployAs(t, f, org, "wiki", tailnetMixed("wiki", "wiki.example.test"), nil)
	cf.mu.Lock()
	defer cf.mu.Unlock()
	for _, hosts := range cf.ingress {
		if slices.Contains(hosts, "office.example.test") {
			t.Errorf("the tunnel routes office.example.test: %v", hosts)
		}
	}
	if _, ok := cf.cnames["office.example.test"]; ok || slices.Contains(cf.ensured, "office.example.test") {
		t.Error("office.example.test has a CNAME")
	}
	if cf.cnames["wiki.example.test"] == "" {
		t.Errorf("the mixed list's host has no CNAME: %v", cf.cnames)
	}
	if names := directNames(&settings.Snapshot{}, []hostedRoute{{route: ingress.Route{Domain: "office.example.test"}, allTailnet: true}}); len(names) != 0 {
		t.Errorf("direct names %v", names)
	}
}

// tailnet_dns: public writes, once the node reported its address, tagged
// DNS-only A and AAAA records of the service's domain in its managed zone,
// audited; the deploy says the name and the address become visible; a
// mixed override under it is refused; a deploy that drops it deletes them.
func TestTailnetDNSPublicWritesTaggedAddressRecord(t *testing.T) {
	ctx := context.Background()
	f, _, cf := tailnetBox(t)
	svc := f.srv.Service()
	if err := f.node.Report(ctx, f.nodeID, Report{Tailnet: &TailnetFacts{IPv4: "100.64.0.7", IPv6: "fd7a:115c:a1e0::7", State: "running"}}); err != nil {
		t.Fatal(err)
	}
	res := deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", "      tailnet_dns: public\n"), nil)
	if !saysPart(res.Warnings, "the name office.example.test and the tailnet address 100.64.0.7 and fd7a:115c:a1e0::7 become visible in public DNS") {
		t.Errorf("warnings %q", res.Warnings)
	}
	cf.mu.Lock()
	got, zone := cf.addrs["office.example.test"], cf.addrZone["office.example.test"]
	cf.mu.Unlock()
	if fmt.Sprint(got) != "[100.64.0.7 fd7a:115c:a1e0::7]" || zone != zoneIDTest {
		t.Errorf("records %v in %q", got, zone)
	}
	if !slices.ContainsFunc(auditEntries(t, f, org, "dns.change"), func(e audit.Entry) bool { return e.Target == "office.example.test" }) {
		t.Error("no dns.change entry")
	}
	_, err := svc.SetAccess(ctx, operatorOf(org), "office", "web", ServiceAccessRequest{Allow: []AccessEntry{{Tailnet: true}, {IPs: []string{"203.0.113.0/24"}}}})
	wantRouteRefused(t, "a mixed override under tailnet_dns", err, KindInvalid, "tailnet_dns: public needs every entry of allow to hold tailnet")
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if _, ok := cf.addrs["office.example.test"]; ok || !slices.Contains(cf.addrsGone, "office.example.test") {
		t.Errorf("after tailnet_dns went: %v, gone %v", cf.addrs, cf.addrsGone)
	}
}

// The record waits for the address: a deploy before any report writes
// none, a report without an address none, the first with one writes it,
// and the same again writes nothing more.
func TestTailnetRecordWaitsForTheAddress(t *testing.T) {
	ctx := context.Background()
	f, _, cf := tailnetBox(t)
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", "      tailnet_dns: public\n"), nil)
	writes := func() int {
		cf.mu.Lock()
		defer cf.mu.Unlock()
		return cf.addrWrites
	}
	if writes() != 0 {
		t.Fatal("written before any address")
	}
	report := func(facts TailnetFacts) {
		t.Helper()
		if err := f.node.Report(ctx, f.nodeID, Report{Tailnet: &facts}); err != nil {
			t.Fatal(err)
		}
	}
	report(TailnetFacts{State: "starting"})
	if writes() != 0 {
		t.Fatal("written without an address")
	}
	report(TailnetFacts{IPv4: "100.64.0.9", State: "running"})
	if writes() != 1 {
		t.Fatalf("%d writes after the address", writes())
	}
	report(TailnetFacts{IPv4: "100.64.0.9", State: "running"})
	if writes() != 1 {
		t.Errorf("%d writes after the same address", writes())
	}
	report(TailnetFacts{IPv4: "100.64.0.10", State: "running"})
	cf.mu.Lock()
	defer cf.mu.Unlock()
	if fmt.Sprint(cf.addrs["office.example.test"]) != "[100.64.0.10]" {
		t.Errorf("after a new address: %v", cf.addrs)
	}
}

// A list that mixes the tailnet with others, and asks for no public
// record, warns that the tailnet's devices need split DNS, naming the
// address once it is known.
func TestMixedListWarnsSplitDNS(t *testing.T) {
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	res := deployAs(t, f, org, "wiki", tailnetMixed("wiki", "wiki.example.test"), nil)
	// Before the node has said its address, the warning says where it shows
	// (the tailnet's admin, by the device's name), never a command that does
	// not show it.
	if !saysPart(res.Warnings, "devices on the tailnet reach wiki.example.test on the tailnet only with split DNS: add it in your tailnet's DNS settings pointing at the box's tailnet address") ||
		!saysPart(res.Warnings, "your tailnet's admin lists the device sheerglass-") || saysPart(res.Warnings, "sheerglass status") {
		t.Errorf("warnings %q", res.Warnings)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Tailnet: &TailnetFacts{IPv4: "100.64.0.7", State: "running"}}); err != nil {
		t.Fatal(err)
	}
	res = deployAs(t, f, org, "wiki", tailnetMixed("wiki", "wiki.example.test"), nil)
	if !saysPart(res.Warnings, "devices on the tailnet reach wiki.example.test on the tailnet only with split DNS: add it in your tailnet's DNS settings pointing at 100.64.0.7") {
		t.Errorf("warnings %q", res.Warnings)
	}
	res = deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	if saysPart(res.Warnings, "split DNS") {
		t.Errorf("an all-tailnet list warns of split DNS: %q", res.Warnings)
	}
}

// A device that says it needs a login for five minutes, on the server's
// clock, is a warning that names tailnet.auth_key; one that logs in ends
// it.
func TestTailnetNeedsLoginWarns(t *testing.T) {
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	svc := f.srv.Service()
	now := time.Now()
	var mu sync.Mutex
	svc.clock = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	warned := func() bool {
		t.Helper()
		st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(st.Warnings, func(w Warning) bool {
			return w.Kind == WarnTailnetNeedsLogin && strings.Contains(w.Message, "tailnet.auth_key")
		})
	}
	for _, state := range []string{"needs-login", "needs-machine-auth"} {
		if err := f.node.Report(ctx, f.nodeID, Report{Tailnet: &TailnetFacts{State: state}}); err != nil {
			t.Fatal(err)
		}
		if warned() {
			t.Errorf("%s: warned at once", state)
		}
		mu.Lock()
		now = now.Add(tailnetLoginGrace)
		mu.Unlock()
		if !warned() {
			t.Errorf("%s: no warning after five minutes", state)
		}
		if err := f.node.Report(ctx, f.nodeID, Report{Tailnet: &TailnetFacts{IPv4: "100.64.0.7", State: "running"}}); err != nil {
			t.Fatal(err)
		}
		if warned() {
			t.Errorf("%s: logged in, and still warned", state)
		}
	}
}

// An agent's deploy that gives a service tailnet_dns: public is held, and
// its approval says the name and the address become visible.
func TestAgentsTailnetDNSPublicIsHeld(t *testing.T) {
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	markDone(t, f, "office")
	p := putMember(t, f.st, org, "dana", RoleAdmin, false)
	agent := agentActor()
	agent.Org, agent.Account, agent.Access = org, p.ID, testAccess(org, p.ID, RoleAdmin, "read", "deploy", "write", "secrets")
	r, err := f.srv.Service().assessRisk(ctx, agent, "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", pathOf("app", "office"), nil,
		DeployRequest{Spec: tailnetOnly("office", "office.example.test", "      tailnet_dns: public\n")}))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Risky || !slices.Contains(r.Lines, "the name `office.example.test` and the box's tailnet address become visible in public DNS") {
		t.Errorf("risk %+v", r)
	}
}

// An access override that can't be read may hold a tailnet entry: a move
// out of the default organisation is refused (fail closed), as any move of
// an app whose override can't be read.
func TestMoveRefusesAnUnreadOverrideOutOfTheDefaultOrg(t *testing.T) {
	ctx := context.Background()
	r := newMoveRig(t, nil)
	tailnetReady(t, r.fixture)
	if _, err := r.svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: ipsSpec("office", "office.example.net")}); err != nil {
		t.Fatal(err)
	}
	markDone(t, r.fixture, "office")
	if _, err := r.svc.SetAccess(ctx, OwnerActor(org, SourceCLI), "office", "web", ServiceAccessRequest{Allow: []AccessEntry{{Tailnet: true}}}); err != nil {
		t.Fatal(err)
	}
	markDone(t, r.fixture, "office")
	damageOverride(t, r.fixture, accessPath("web"))
	const want = "the stored access override of service \"web\" of app \"office\" can't be read, so the app can't be moved"
	if se := r.planErr(t, r.op, "office", "acme"); se.Kind != KindConflict || !strings.Contains(se.Message, want) {
		t.Errorf("plan = %+v", se)
	}
	_, err := r.svc.MoveApp(ctx, r.op, "office", MoveRequest{To: "acme", Plan: "x"})
	wantRouteRefused(t, "the move", err, KindConflict, want)
}

// dnsEntries are the default organisation's dns.change entries of host.
func dnsEntries(t *testing.T, f *fixture, host string) []audit.Entry {
	t.Helper()
	var out []audit.Entry
	for _, e := range auditEntries(t, f, org, "dns.change") {
		if e.Target == host {
			out = append(out, e)
		}
	}
	return out
}

// A tailnet_dns: public record that could not be written is tried again
// at each report of the node until it goes through, the address unchanged:
// what the deploy said holds.
func TestTailnetDNSRetriedAtEachReport(t *testing.T) {
	ctx := context.Background()
	f, _, cf := tailnetBox(t)
	report := func() {
		t.Helper()
		if err := f.node.Report(ctx, f.nodeID, Report{Tailnet: &TailnetFacts{IPv4: "100.64.0.7", State: "running"}}); err != nil {
			t.Fatal(err)
		}
	}
	report()
	const host = "ops.example.test"
	setErr := func(err error) {
		cf.mu.Lock()
		defer cf.mu.Unlock()
		cf.dns[host] = err
	}
	written := func() bool {
		cf.mu.Lock()
		defer cf.mu.Unlock()
		return fmt.Sprint(cf.addrs[host]) == "[100.64.0.7]"
	}
	setErr(errors.New("cloudflare: POST /zones/x/dns_records: HTTP 502"))
	res := deployAs(t, f, org, "ops", tailnetOnly("ops", host, "      tailnet_dns: public\n"), nil)
	if !saysPart(res.Warnings, "the node's next report tries again") {
		t.Errorf("warnings %q", res.Warnings)
	}
	report()
	if written() {
		t.Fatal("written while Cloudflare fails")
	}
	setErr(nil)
	report()
	if !written() {
		t.Error("the next report, with the same address, did not write it")
	}
}

// What is audited of the tailnet's records is what changed: a report after
// a restart that finds them as they are writes no entry, and a record
// SheerGlass does not manage is one refused entry, not one at each report.
func TestTailnetDNSAuditsOnlyChanges(t *testing.T) {
	ctx := context.Background()
	f, _, cf := tailnetBox(t)
	svc := f.srv.Service()
	report := func() {
		t.Helper()
		if err := f.node.Report(ctx, f.nodeID, Report{Tailnet: &TailnetFacts{IPv4: "100.64.0.7", State: "running"}}); err != nil {
			t.Fatal(err)
		}
	}
	deployAs(t, f, org, "ops", tailnetOnly("ops", "ops.example.test", "      tailnet_dns: public\n"), nil)
	report()
	n := len(dnsEntries(t, f, "ops.example.test"))
	if n == 0 {
		t.Fatal("no entry for the record written")
	}
	// A restart forgets what was written.
	svc.tailnet.mu.Lock()
	svc.tailnet.addrs = nil
	svc.tailnet.mu.Unlock()
	report()
	if m := len(dnsEntries(t, f, "ops.example.test")); m != n {
		t.Errorf("%d entries after a report that changed nothing, want %d", m, n)
	}
	cf.mu.Lock()
	cf.dns["own.example.test"] = fmt.Errorf("own.example.test (TXT record): %w", ingress.ErrNotOurs)
	cf.mu.Unlock()
	deployAs(t, f, org, "own", tailnetOnly("own", "own.example.test", "      tailnet_dns: public\n"), nil)
	for range 3 {
		report()
	}
	if m := len(dnsEntries(t, f, "own.example.test")); m != 1 {
		t.Errorf("%d entries of a record that is not ours, want one", m)
	}
}

// pairHasKey reports whether sg-tailnet of f's stored assignment carries
// the auth key (as a secret env, sealed or not), and its config hash.
func pairHasKey(t *testing.T, f *fixture) (bool, string) {
	t.Helper()
	a, _ := nodeAssignment(t, f, f.nodeID)
	c, ok := container(a, ingress.TailnetName)
	if !ok {
		t.Fatalf("no pair: %v", containerNames(a))
	}
	_, inEnv := c.Env["TS_AUTHKEY"]
	return inEnv || slices.Contains(c.Sealed, "TS_AUTHKEY") || slices.Contains(c.SecretEnv, "TS_AUTHKEY"), c.ConfigHash
}

// The auth key is in sg-tailnet's config only until the first join: the
// node's report of a running device makes sg-tailnet again without it
// (the one stop of the setup, which the first deploy says), and nothing
// else. It is never put back by itself: a new key saved while the device
// is joined is not sent, nor after the device lost its state, until a
// person saves a new key then.
func TestTailnetKeyOnlyUntilTheFirstJoin(t *testing.T) {
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	svc := f.srv.Service()
	report := func(state string) {
		t.Helper()
		tailnetReport(t, f, state)
	}
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	res := deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	if !saysPart(res.Warnings, "once the box's device has joined the tailnet, sg-tailnet is made again without its auth key") {
		t.Errorf("the first deploy does not say the setup's stop: %q", res.Warnings)
	}
	if has, _ := pairHasKey(t, f); !has {
		t.Fatal("before the join, sg-tailnet has no key: it can't join")
	}
	report("starting")
	if has, _ := pairHasKey(t, f); !has {
		t.Fatal("a device not yet joined lost its key")
	}
	before, _ := nodeAssignment(t, f, f.nodeID)
	report("running")
	has, joinedHash := pairHasKey(t, f)
	if has {
		t.Fatal("joined, sg-tailnet still has its key")
	}
	after, _ := nodeAssignment(t, f, f.nodeID)
	for name, h := range otherHashes(before) {
		if hashOf(after, name) != h {
			t.Errorf("the key's going changed %s", name)
		}
	}
	_, g := nodeAssignment(t, f, f.nodeID)
	report("running")
	if _, g2 := nodeAssignment(t, f, f.nodeID); g2 != g {
		t.Error("a second report of the same join composed the node again")
	}
	// A new key while the device is joined is kept, not sent.
	next := "tskey-auth-n3wKeyOfTheTailnet0123456789abcdef"
	r2, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"tailnet.auth_key": next}), false)
	if err != nil {
		t.Fatal(err)
	}
	if has, h := pairHasKey(t, f); has || h != joinedHash {
		t.Error("a new key, the device joined, made sg-tailnet again")
	}
	if saysPart(r2.Warnings, "short stop") || !saysPart(r2.Warnings, "a key is used only once the device must log in again") {
		t.Errorf("the save says %q", r2.Warnings)
	}
	// The device lost its state: still no key, until a person saves one.
	report("needs-login")
	if has, _ := pairHasKey(t, f); has {
		t.Error("a device that needs a login got the key back by itself")
	}
	r3, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"tailnet.auth_key": "tskey-auth-th1rdKeyOfTheTailnet0123456789abc"}), false)
	if err != nil {
		t.Fatal(err)
	}
	if has, _ := pairHasKey(t, f); !has {
		t.Error("a key saved after the state was lost is not sent")
	}
	if !saysPart(r3.Warnings, tailnetStopNote) || !saysPart(r3.Warnings, tailnetJoinNote) {
		t.Errorf("the save that sends the key says %q, want its stop now and at the join", r3.Warnings)
	}
	report("running")
	if has, _ := pairHasKey(t, f); has {
		t.Error("joined again, sg-tailnet still has its key")
	}
}

// A save says the pair's stop by what its recompose makes anew, either
// container of the pair, and nothing when nothing of it changes: a second
// app on the tailnet (on a network of its own), ingress.caddy_image (only
// sg-caddytailnet), a DNS challenge token that covers no name of the
// tailnet, public.dns01 that comes to cover them, and a new control server
// with its key.
func TestTailnetSaveSaysWhatItDoes(t *testing.T) {
	ctx := context.Background()
	f, _, _ := publicEntryFixture(t)
	tailnetReady(t, f)
	svc := f.srv.Service()
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.net", ""), nil)
	tailnetReport(t, f, "running")
	if has, _ := pairHasKey(t, f); has {
		t.Fatal("joined, the key stays")
	}
	res := deployAs(t, f, org, "wiki", tailnetOnly("wiki", "wiki.example.net", ""), nil)
	if saysPart(res.Warnings, "short stop") {
		t.Errorf("a second app on the tailnet says the pair stops: %q", res.Warnings)
	}
	type step struct {
		values map[string]any
		stops  bool
	}
	for _, c := range []step{
		{map[string]any{"ingress.caddy_image": dnsCaddyImage}, true},
		{map[string]any{"public.dns01_token": dnsToken}, false},
		{map[string]any{"public.mode": "direct", "public.hostname": publicHost, "public.dns01": true}, true},
		{map[string]any{"tailnet.control_url": "https://headscale.example.net", "tailnet.auth_key": "tskey-auth-h3adscaleKeyOfTheTailnet0123456789"}, true},
	} {
		before, _ := nodeAssignment(t, f, f.nodeID)
		dry, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, c.values), true)
		if err != nil {
			t.Fatalf("%v, preview: %v", c.values, err)
		}
		res, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, c.values), false)
		if err != nil {
			t.Fatalf("%v: %v", c.values, err)
		}
		after, _ := nodeAssignment(t, f, f.nodeID)
		made := hashOf(after, ingress.TailnetName) != hashOf(before, ingress.TailnetName) ||
			hashOf(after, ingress.CaddyTailnetName) != hashOf(before, ingress.CaddyTailnetName)
		if made != c.stops {
			t.Errorf("%v: the pair made anew %v, want %v", c.values, made, c.stops)
		}
		if saysPart(res.Warnings, tailnetStopNote) != c.stops || saysPart(dry.Warnings, tailnetStopNote) != c.stops {
			t.Errorf("%v: the save says %q, its preview %q; want the stop %v", c.values, res.Warnings, dry.Warnings, c.stops)
		}
	}
}

// The tailnet's auth key reaches no log line and no audit entry, on the
// paths that read it: its save, the compose of the pair, a deploy, the
// node's reports and its join, status.
func TestTailnetKeyNeverInLogsOrAudit(t *testing.T) {
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prev)
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	svc := f.srv.Service()
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", "      tailnet_dns: public\n"), nil)
	for _, state := range []string{"starting", "running", "needs-login"} {
		tailnetReport(t, f, state)
	}
	const next = "tskey-auth-l0ggedNeverKeyOfTheTailnet0123456789"
	if _, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"tailnet.auth_key": next}), false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Status(ctx, OwnerActor(org, SourceCLI)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.node.Poll(ctx, f.nodeID, 0, ""); err != nil {
		t.Fatal(err)
	}
	all := logs.String() + auditText(t, f.st)
	for _, k := range []string{testTailnetKey, next} {
		if strings.Contains(all, k) {
			t.Errorf("the key %q... is in the log or the audit", k[:12])
		}
	}
}

// A tailnet list without a token is a gated list like any: the verifier
// decides it. A verifier port that clashes refuses its deploy, and one
// that comes to clash later closes it on the tailnet with the gate's word,
// in the gate's warning and the tailnet's. A verifier key that can't be
// read refuses it too.
func TestTokenlessTailnetListIsGated(t *testing.T) {
	ctx := context.Background()
	const domain = "office.example.test"
	t.Run("refused", func(t *testing.T) {
		f, _ := gateBox(t, func(o *fixtureConf) { o.Listen = "127.0.0.1:702" })
		tailnetReady(t, f)
		wantGateRefused(t, f, "office", tailnetOnly("office", domain, ""), "set ingress.verify_port to a free port")
	})
	t.Run("key unreadable", func(t *testing.T) {
		f, _, _ := tailnetBox(t)
		deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
		damageCell(t, f, "secrets", "value_enc", "app=? AND name=?", backup.PlatformApp, verifierKeyName(f.nodeID))
		wantGateRefused(t, f, "office", tailnetOnly("office", domain, ""), "verifier key")
	})
	t.Run("closed later", func(t *testing.T) {
		f, _, _ := tailnetBox(t)
		deployAs(t, f, org, "office", tailnetOnly("office", domain, ""), nil)
		f.srv.Service().listen = "127.0.0.1:702"
		if _, err := f.srv.Service().recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
			t.Fatal(err)
		}
		wantGateWord(t, f, "office", GatePortClash)
		st, err := f.srv.Service().Status(ctx, OwnerActor(org, SourceCLI))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(st.Nodes, func(n NodeStatus) bool { return n.Tailnet == GatePortClash }) ||
			!slices.ContainsFunc(st.Warnings, func(w Warning) bool {
				return w.Kind == WarnTailnetOff && strings.Contains(w.Message, "("+GatePortClash+")")
			}) {
			t.Errorf("status: nodes %+v, warnings %+v", st.Nodes, st.Warnings)
		}
	})
}

// Status stands when the tailnet's state can't be read: that part is a
// tailnet-unknown warning of its own, and the others (a device that needs
// a login) are said as ever.
func TestTailnetStatusSurvivesAnUnreadablePart(t *testing.T) {
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	svc := f.srv.Service()
	now := time.Now()
	var mu sync.Mutex
	svc.clock = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	if err := f.node.Report(ctx, f.nodeID, Report{Tailnet: &TailnetFacts{State: "needs-login"}}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	now = now.Add(tailnetLoginGrace)
	mu.Unlock()
	tailnetWordHook = func() error { return errors.New("the vault can't be read") }
	t.Cleanup(func() { tailnetWordHook = nil })
	st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatalf("status failed with the tailnet's state: %v", err)
	}
	kinds := map[string]bool{}
	for _, w := range st.Warnings {
		kinds[w.Kind] = true
	}
	if !kinds[WarnTailnetUnknown] || !kinds[WarnTailnetNeedsLogin] {
		t.Errorf("warnings %+v", st.Warnings)
	}
}

// An agent that doesn't say tailnet=1 is never sent the pair, and its poll
// never fails for it: it gets its assignment without the pair, with the
// usual headers (the follow target among them), so its apps go on, even
// when the recompose its rollback asks for fails and while a stored
// assignment still holds the pair. Status says the agent is too old.
func TestOlderAgentNeverGetsThePair(t *testing.T) {
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	svc := f.srv.Service()
	svc.version = "v0.21.0"
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	withPair, _ := nodeAssignment(t, f, f.nodeID)
	if _, ok := container(withPair, ingress.TailnetName); !ok {
		t.Fatal("no pair to begin with")
	}
	poll := func(after int64) (*http.Response, *model.Assignment) {
		t.Helper()
		path := f.http.URL + "/v1/nodes/" + f.nodeID + "/assignment?after=" + strconv.FormatInt(after, 10) + "&" + sealCapability + "=1&" +
			rollingCapability + "=1&" + renameCapability + "=1&" + verifyCapability + "=1&version=v0.20.5"
		req, _ := http.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+f.nodeTok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("an older agent's poll: %d %s", resp.StatusCode, b)
		}
		var a model.Assignment
		if err := json.Unmarshal(b, &a); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), ingress.TailnetName) || strings.Contains(string(b), ingress.CaddyTailnetName) {
			t.Errorf("an older agent was sent the pair: %s", b)
		}
		return resp, &a
	}
	hasApp := func(a *model.Assignment, app string) bool {
		return slices.ContainsFunc(a.Containers, func(c model.Container) bool { return c.Labels["sheerglass.app"] == app })
	}
	tailnetRecomposeHook = func() error { return errors.New("the recompose failed") }
	t.Cleanup(func() { tailnetRecomposeHook = nil })
	resp, a := poll(0)
	if !hasApp(a, "office") || resp.Header.Get(TargetVersionHeader) != "v0.21.0" {
		t.Errorf("the older agent's answer: apps %v, target %q", containerNames(a), resp.Header.Get(TargetVersionHeader))
	}
	st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(st.Nodes, func(n NodeStatus) bool { return n.ID == f.nodeID && n.Tailnet == TailnetAgentTooOld }) {
		t.Errorf("status nodes %+v, want %s", st.Nodes, TailnetAgentTooOld)
	}
	// A stored assignment that still holds the pair (composed before the
	// flag changed) is served without it.
	b, _ := json.Marshal(withPair)
	if _, err := f.st.PutAssignment(ctx, f.nodeID, b); err != nil {
		t.Fatal(err)
	}
	if _, a = poll(0); !hasApp(a, "office") {
		t.Errorf("apps %v", containerNames(a))
	}
	// A new app reaches it.
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	_, g := nodeAssignment(t, f, f.nodeID)
	if _, a = poll(g - 1); a.Generation != g || !hasApp(a, "shop") {
		t.Errorf("the new generation: %d (want %d), apps %v", a.Generation, g, containerNames(a))
	}
}

// A route on the tailnet whose app's spec, or whose service's access
// override, can't be read is kept on the tailnet edge as the node serves
// it, as the public edge keeps its own: the route sg-caddytailnet has, and
// the verifier's entries of the tailnet (tags included) that its table has,
// through a compose for another app. Never more.
func TestUnreadableTailnetRouteIsCarried(t *testing.T) {
	ctx := context.Background()
	const tagged = "        - tailnet: true\n          tailnet_tags: [tag:ci]\n"
	for name, damage := range map[string]func(t *testing.T, f *fixture, app string){
		"spec": func(t *testing.T, f *fixture, app string) { damageSpecOf(t, f, org, app) },
		"access": func(t *testing.T, f *fixture, app string) {
			l := []AccessEntry{{Tailnet: true, TailnetTags: []string{"tag:ci"}}}
			if app == "mixed" {
				l = append(l, AccessEntry{IPs: []string{"203.0.113.0/24"}})
			}
			if _, err := f.srv.Service().SetAccess(ctx, OwnerActor(org, SourceCLI), app, "web", listOf(l...)); err != nil {
				t.Fatal(err)
			}
			damageCell(t, f, "overrides", "value_enc", "org_id=? AND app=? AND path=?", org, app, "web.expose.allow")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, _, _ := tailnetBox(t)
			deployAs(t, f, org, "only", tailnetListSpec("only", "only.example.test", tagged), nil)
			deployAs(t, f, org, "mixed", tailnetListSpec("mixed", "mixed.example.test", tagged+"        - ips: [203.0.113.0/24]\n"), nil)
			damage(t, f, "only")
			damage(t, f, "mixed")
			before, genBefore := nodeAssignment(t, f, f.nodeID)
			res := deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
			after, genAfter := nodeAssignment(t, f, f.nodeID)
			if genAfter == genBefore {
				t.Fatalf("no new composition: %q", res.Warnings)
			}
			for _, d := range []string{"only.example.test", "mixed.example.test"} {
				was, now := tailnetRouteOf(t, before, d), tailnetRouteOf(t, after, d)
				if now == nil || now.Closed || now.Upstream != was.Upstream || !reflect.DeepEqual(now.Allow, was.Allow) {
					t.Errorf("%s on the tailnet: %+v, was %+v", d, now, was)
				}
				if got, want := tailnetEntriesOf(after, d), tailnetEntriesOf(before, d); len(want) == 0 || !reflect.DeepEqual(got, want) {
					t.Errorf("%s: the verifier's tailnet entries %+v, want %+v", d, got, want)
				}
			}
			if r := ingressRoutes(t, f)["only.example.test"]; r.Upstream != "" && !r.Closed && (r.Allow == nil || len(r.Allow.Entries) > 0) {
				t.Errorf("the tailnet's route is served on the public edge: %+v", r)
			}
		})
	}
}

// tailnetRouteOf is domain's route in a's sg-caddytailnet, nil for none.
func tailnetRouteOf(t *testing.T, a *model.Assignment, domain string) *ingress.Route {
	t.Helper()
	c, ok := container(a, ingress.CaddyTailnetName)
	if !ok {
		return nil
	}
	rs, err := ingress.StoredTailnetRoutes(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Domain == domain {
			return &r
		}
	}
	return nil
}

// tailnetEntriesOf are the entries of a's verifier table for domain that
// hold on the tailnet edge.
func tailnetEntriesOf(a *model.Assignment, domain string) []model.VerifyEntry {
	if a.Verify == nil {
		return nil
	}
	var out []model.VerifyEntry
	for _, e := range onNode(a.Verify, domain) {
		if e.Tailnet {
			out = append(out, e)
		}
	}
	return out
}

// tailnetReport has the ingress node's agent take its assignment (a poll:
// what the server sent it) and report its device in state, on the control
// server the settings name, at the generation it took.
func tailnetReport(t *testing.T, f *fixture, state string) int64 {
	t.Helper()
	ctx := context.Background()
	ans, err := f.node.Poll(ctx, f.nodeID, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	var g int64
	if ans.Assignment != nil {
		g = ans.Assignment.Generation
	}
	snap, err := f.srv.Service().snapshot(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	reportTailnetAt(t, f, g, TailnetFacts{IPv4: "100.64.0.7", State: state, Server: ingress.TailnetServer(snap.Tailnet.ControlURL)})
	return g
}

// reportTailnetAt reports facts of the ingress node's device at generation g.
func reportTailnetAt(t *testing.T, f *fixture, g int64, facts TailnetFacts) {
	t.Helper()
	if err := f.node.Report(context.Background(), f.nodeID, Report{Generation: g, Tailnet: &facts}); err != nil {
		t.Fatal(err)
	}
}

// A change of tailnet.control_url resets the pair: refused without a new
// key once the device has joined; with one, sg-tailnet starts on a state
// volume of the new server's (never the old state), and the tailnet's
// routes are closed, with a status word, until the device joined the new
// server. A report from before the change, or one that names the old
// server, counts as no join. The join takes the key away and drops the old
// server's state; the key's removal is audited once the node applied it.
func TestTailnetServerChangeResetsThePair(t *testing.T) {
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	svc := f.srv.Service()
	const domain = "office.example.test"
	deployAs(t, f, org, "office", tailnetOnly("office", domain, ""), nil)
	// A running report before the node took the key counts as no join.
	reportTailnetAt(t, f, 0, TailnetFacts{State: "running", Server: ingress.TailnetServer("")})
	if has, _ := pairHasKey(t, f); !has {
		t.Fatal("a report before the key was sent counted as the join")
	}
	tailnetReport(t, f, "running")
	a, oldGen := nodeAssignment(t, f, f.nodeID)
	oldState := pairStateOf(a)
	if has, _ := pairHasKey(t, f); has || oldState != ingress.TailnetStateVolume("") {
		t.Fatalf("joined: key %v, state %q", has, oldState)
	}
	const hs = "https://hs.example.net"
	if _, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"tailnet.control_url": hs}), false); kindOf(err) != KindInvalid ||
		!strings.Contains(err.Error(), "tailnet.auth_key") || !strings.Contains(err.Error(), "anew") {
		t.Fatalf("a new server without a key: %v", err)
	}
	const key2 = "tskey-auth-h3adscaleKeyOfTheTailnet0123456789"
	res, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"tailnet.control_url": hs, "tailnet.auth_key": key2}), false)
	if err != nil {
		t.Fatal(err)
	}
	if !saysPart(res.Warnings, tailnetServerNote) || !saysPart(res.Warnings, tailnetJoinNote) {
		t.Errorf("the save says %q", res.Warnings)
	}
	a, _ = nodeAssignment(t, f, f.nodeID)
	if s := pairStateOf(a); s != ingress.TailnetStateVolume(hs) || s == oldState {
		t.Errorf("the new server's device runs on %q", s)
	}
	if has, _ := pairHasKey(t, f); !has {
		t.Fatal("the new key is not sent")
	}
	closedNow := func() bool {
		a, _ := nodeAssignment(t, f, f.nodeID)
		r := tailnetRouteOf(t, a, domain)
		return r != nil && r.Closed
	}
	if !closedNow() {
		t.Error("the old tailnet's devices keep the route until the new join")
	}
	st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(st.Nodes, func(n NodeStatus) bool { return n.Tailnet == TailnetServerChanged }) {
		t.Errorf("status nodes %+v", st.Nodes)
	}
	res2 := deployAs(t, f, org, "office", tailnetOnly("office", domain, ""), nil)
	if !saysPart(res2.Warnings, "("+TailnetServerChanged+")") {
		t.Errorf("a deploy meanwhile says %q", res2.Warnings)
	}
	// Reports that are no join on the new server: one from before the
	// change, one naming the old server.
	reportTailnetAt(t, f, oldGen, TailnetFacts{State: "running", Server: ingress.TailnetServer(hs)})
	g := tailnetReportAt(t, f)
	reportTailnetAt(t, f, g, TailnetFacts{State: "running", Server: ingress.TailnetServer("")})
	if has, _ := pairHasKey(t, f); !has || !closedNow() {
		t.Fatalf("an early or old server's report counted as the join (key %v)", has)
	}
	if strings.Contains(auditText(t, f.st), "node.tailnet_key_removed") {
		t.Error("the key's removal audited before it was")
	}
	// The join on the new server.
	reportTailnetAt(t, f, g, TailnetFacts{State: "running", Server: ingress.TailnetServer(hs)})
	if has, _ := pairHasKey(t, f); has || closedNow() {
		t.Fatalf("joined the new server: key %v, closed %v", has, closedNow())
	}
	a, _ = nodeAssignment(t, f, f.nodeID)
	if len(a.DropVolumes) != 1 || a.DropVolumes[0] != ingress.TailnetStateSpec(org, oldState) {
		t.Errorf("drops %+v, want the old server's state alone", a.DropVolumes)
	}
	if strings.Contains(auditText(t, f.st), "node.tailnet_key_removed") {
		t.Error("the key's removal audited before the node applied it")
	}
	tailnetReport(t, f, "running")
	if n := strings.Count(auditText(t, f.st), "node.tailnet_key_removed"); n != 1 {
		t.Errorf("the key's removal audited %d times", n)
	}
}

// tailnetReportAt has the ingress node take its assignment and returns its
// generation, without a report.
func tailnetReportAt(t *testing.T, f *fixture) int64 {
	t.Helper()
	ans, err := f.node.Poll(context.Background(), f.nodeID, 0, "")
	if err != nil || ans.Assignment == nil {
		t.Fatalf("poll: %v", err)
	}
	return ans.Assignment.Generation
}

// A record of the pair's state volumes that can't be read holds the pair
// alone, with its word: the other routes, Caddy and the apps compose as
// ever. Saving tailnet.auth_key again resets the record, and the pair
// comes back.
func TestUnreadableTailnetStatesHoldThePairAlone(t *testing.T) {
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	svc := f.srv.Service()
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	tailnetReport(t, f, "running")
	if err := storetest.Exec(ctx, f.st, `UPDATE nodes SET tailnet_states='{not json' WHERE id=?`, f.nodeID); err != nil {
		t.Fatal(err)
	}
	res, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "shop", DeployRequest{Spec: exposedSpec("shop", "shop.example.test")})
	if err != nil {
		t.Fatalf("a deploy beside an unreadable tailnet record: %v", err)
	}
	_ = res
	a, _ := nodeAssignment(t, f, f.nodeID)
	if _, ok := container(a, ingress.CaddyName); !ok || !slices.ContainsFunc(a.Containers, func(c model.Container) bool { return c.Labels["sheerglass.app"] == "shop" }) {
		t.Errorf("the box did not compose: %v", containerNames(a))
	}
	if hasTailnetPair(a) {
		t.Errorf("the pair runs on an unreadable record: %v", containerNames(a))
	}
	st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(st.Nodes, func(n NodeStatus) bool { return n.Tailnet == TailnetStateUnreadable }) {
		t.Errorf("status nodes %+v", st.Nodes)
	}
	if _, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"tailnet.auth_key": "tskey-auth-r3setKeyOfTheTailnet0123456789abcd"}), false); err != nil {
		t.Fatal(err)
	}
	if a, _ = nodeAssignment(t, f, f.nodeID); !hasTailnetPair(a) {
		t.Errorf("the pair stays held after the key's save: %v", containerNames(a))
	}
}

// A device that runs on another control server than the settings name,
// or whose prefs can't be read, never counts as joined, and status says so
// once it has lasted the grace: a word and the node's warning. The server
// change's note claims 403 only when the routes are closed.
func TestTailnetOtherServerIsSaid(t *testing.T) {
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	svc := f.srv.Service()
	now := time.Now()
	var mu sync.Mutex
	svc.clock = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	// Nothing joined yet: a change of server closes nothing, and says no 403.
	res, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"tailnet.control_url": "https://hs.example.net",
		"tailnet.auth_key": "tskey-auth-h3adscaleKeyOfTheTailnet0123456789"}), false)
	if err != nil {
		t.Fatal(err)
	}
	if !saysPart(res.Warnings, "starts anew on the new control server") {
		t.Errorf("the change before any join says %q", res.Warnings)
	}
	for _, w := range res.Warnings {
		// The pair's own stops say 403; nothing else may claim it.
		if w != tailnetStopNote && w != tailnetJoinNote && strings.Contains(w, "403") {
			t.Errorf("the change before any join claims 403: %q", w)
		}
	}
	for _, server := range []string{ingress.TailnetServer(""), ""} {
		g := tailnetReportAt(t, f)
		reportTailnetAt(t, f, g, TailnetFacts{State: "running", Server: server})
		if has, _ := pairHasKey(t, f); !has {
			t.Fatalf("server %q: counted as the join", server)
		}
		word := func() string {
			st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(st.Nodes, func(n NodeStatus) bool { return n.ID == f.nodeID })
			if slices.ContainsFunc(st.Warnings, func(w Warning) bool { return strings.Contains(w.Message, "("+TailnetOtherServer+")") }) != (st.Nodes[i].Tailnet == TailnetOtherServer) {
				t.Errorf("the word and the warning disagree: %+v", st)
			}
			return st.Nodes[i].Tailnet
		}
		if w := word(); w == TailnetOtherServer {
			t.Errorf("server %q: said before the grace", server)
		}
		mu.Lock()
		now = now.Add(tailnetLoginGrace)
		mu.Unlock()
		if w := word(); w != TailnetOtherServer {
			t.Errorf("server %q: status says %q", server, w)
		}
		// The right server: the word goes with the join.
		reportTailnetAt(t, f, g, TailnetFacts{State: "running", Server: ingress.TailnetServer("https://hs.example.net")})
		if w := word(); w == TailnetOtherServer {
			t.Errorf("server %q: still said after the join", server)
		}
		if has, _ := pairHasKey(t, f); has {
			t.Fatalf("server %q: the join did not count", server)
		}
		// Again from the start for the next case: a new key after a loss.
		reportTailnetAt(t, f, g, TailnetFacts{State: "needs-login", Server: ingress.TailnetServer("https://hs.example.net")})
		if _, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"tailnet.auth_key": "tskey-auth-an0therKeyOfTheTailnet0123456789"}), false); err != nil {
			t.Fatal(err)
		}
	}
}

// A save that changes the control server while a report's join is under
// way never stalls the new server's join: the join that was read before
// the save does not count, and the new server's key is sent. A recompose
// served with the new key before the save's reset still counts its join.
func TestTailnetJoinRacesAServerChange(t *testing.T) {
	ctx := context.Background()
	const hs = "https://hs.example.net"
	const key2 = "tskey-auth-h3adscaleKeyOfTheTailnet0123456789"
	t.Run("join read before the save", func(t *testing.T) {
		f, _, _ := tailnetBox(t)
		svc := f.srv.Service()
		deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
		g := tailnetReportAt(t, f)
		tailnetJoinHook = func() {
			tailnetJoinHook = nil
			if _, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"tailnet.control_url": hs, "tailnet.auth_key": key2}), false); err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(func() { tailnetJoinHook = nil })
		reportTailnetAt(t, f, g, TailnetFacts{State: "running", Server: ingress.TailnetServer("")})
		if has, _ := pairHasKey(t, f); !has {
			t.Fatal("the new server's key is not sent: the join of the old one was recorded over the change")
		}
		g = tailnetReportAt(t, f)
		reportTailnetAt(t, f, g, TailnetFacts{State: "running", Server: ingress.TailnetServer(hs)})
		if has, _ := pairHasKey(t, f); has {
			t.Error("the new server's join did not count")
		}
	})
	t.Run("served before the reset", func(t *testing.T) {
		f, _, _ := tailnetBox(t)
		svc := f.srv.Service()
		// The device has not joined yet: the change's compositions carry
		// the new key at once.
		deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
		tailnetReportAt(t, f)
		var g int64
		tailnetResetHook = func() {
			tailnetResetHook = nil
			if _, err := svc.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
				t.Error(err)
			}
			g = tailnetReportAt(t, f)
		}
		t.Cleanup(func() { tailnetResetHook = nil })
		if _, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"tailnet.control_url": hs, "tailnet.auth_key": key2}), false); err != nil {
			t.Fatal(err)
		}
		if g == 0 {
			t.Fatal("the hook did not run")
		}
		reportTailnetAt(t, f, g, TailnetFacts{State: "running", Server: ingress.TailnetServer(hs)})
		if has, _ := pairHasKey(t, f); has {
			t.Error("the join of a generation served with the new key before the reset did not count")
		}
	})
}

// A node whose tailscaled did not answer its report's read (not-answering)
// is a warning at once, which names sg-tailnet; a report that reads it ends
// the warning.
func TestTailnetNotAnsweringWarns(t *testing.T) {
	ctx := context.Background()
	f, _, _ := tailnetBox(t)
	svc := f.srv.Service()
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	warned := func() bool {
		t.Helper()
		st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(st.Warnings, func(w Warning) bool {
			return w.Kind == WarnTailnetNotAnswering && strings.Contains(w.Message, "sg-tailnet") && strings.Contains(w.Message, "("+WarnTailnetNotAnswering+")")
		})
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Tailnet: &TailnetFacts{State: "not-answering"}}); err != nil {
		t.Fatal(err)
	}
	if !warned() {
		t.Error("not said")
	}
	tailnetReport(t, f, "running")
	if warned() {
		t.Error("still said once it answers")
	}
}

// While the ingress node runs the pair with its auth key, every poll asks
// it to report, so the join is told, and the spent key taken out, at the
// first report after the device runs, not when the node next has something
// else to say; once the node applied the pair without the key, polls ask
// no more.
func TestPollAsksForTheJoinUntilTheKeyIsGone(t *testing.T) {
	f, _, _ := tailnetBox(t)
	ctx := context.Background()
	asked := func(what string) bool {
		t.Helper()
		ans, err := f.node.Poll(ctx, f.nodeID, 0, "")
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return ans.ReportRequested
	}
	// Heard from, and no pair: no ask.
	if err := f.node.Report(ctx, f.nodeID, Report{}); err != nil {
		t.Fatal(err)
	}
	if asked("no pair") {
		t.Error("a node with no pair is asked to report")
	}
	deployAs(t, f, org, "office", tailnetOnly("office", "office.example.test", ""), nil)
	markDone(t, f, "office") // no deploy settling, which asks too
	if has, _ := pairHasKey(t, f); !has {
		t.Fatal("the pair has no key")
	}
	if !asked("the pair with its key") || !asked("again") {
		t.Error("a pair with its key: the polls don't ask for the join")
	}
	tailnetReport(t, f, "running") // the join: the key is taken out
	if has, _ := pairHasKey(t, f); has {
		t.Fatal("joined, and the pair keeps its key")
	}
	if !asked("the removal composed, not yet applied") {
		t.Error("the key's removal not yet applied: the poll doesn't ask")
	}
	tailnetReport(t, f, "running") // applied without the key
	if asked("the key gone") {
		t.Error("the key gone: the poll still asks")
	}
}
