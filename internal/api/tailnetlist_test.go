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

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// tailnetListSpec is app name exposed at domain behind the list allow
// (YAML, indented under allow:).
func tailnetListSpec(name, domain, allow string) string {
	return `version: 2
name: ` + name + `
services:
  web:
    image: nginx:1.27
    expose:
      port: 8080
      domain: ` + domain + `
      allow:
` + allow
}

// Only the default organisation names the box's tailnet: another's deploy,
// its override and its agent's request with a tailnet entry are refused, in
// one text whoever asks (its owner, an operator who is a member, an agent),
// and nothing is stored or held.
func TestTailnetOnlyInTheDefaultOrg(t *testing.T) {
	f, _, acme := assignedBox(t)
	ctx := context.Background()
	svc := f.srv.Service()
	y := tailnetListSpec("perline", perlineHost, "        - tailnet: true\n")
	op := putMember(t, f.st, acme.ID, "otto", RoleOwner, true)
	opActor := Actor{Org: acme.ID, Name: "otto", Account: op.ID, Source: SourceCLI, Access: testAccess(acme.ID, op.ID, RoleOwner), Operator: true}
	for what, a := range map[string]Actor{"its owner": OwnerActor(acme.ID, SourceCLI), "an operator of it": opActor} {
		_, err := svc.Deploy(ctx, a, "perline", DeployRequest{Spec: y})
		wantRouteRefused(t, what+"'s deploy", err, KindForbidden, tailnetRefusedOutsideBoxOrg)
	}
	if deps, _ := allApps(f.st, acme.ID).Deployments(ctx, "perline"); len(deps) != 0 {
		t.Fatalf("a refused deploy stored %d deployments", len(deps))
	}
	agent := agentActor()
	agent.Org, agent.Account, agent.Access = acme.ID, op.ID, testAccess(acme.ID, op.ID, RoleOwner, "read", "deploy", "write", "secrets")
	_, err := svc.assessRisk(ctx, agent, "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", pathOf("app", "perline"), nil, DeployRequest{Spec: y}))
	wantRouteRefused(t, "an agent's deploy", err, KindForbidden, tailnetRefusedOutsideBoxOrg)

	// The override: the app deploys without the entry, and the list that
	// would add it is refused, planned or made.
	deployAs(t, f, acme.ID, "perline", tailnetListSpec("perline", perlineHost, "        - ips: [203.0.113.0/24]\n"), nil)
	req := ServiceAccessRequest{Allow: []AccessEntry{{Tailnet: true}, {IPs: []string{"203.0.113.0/24"}}}}
	_, err = svc.PlanAccessChange(ctx, OwnerActor(acme.ID, SourceCLI), "perline", "web", &req, "")
	wantRouteRefused(t, "the plan of an override", err, KindForbidden, tailnetRefusedOutsideBoxOrg)
	_, err = svc.SetAccess(ctx, opActor, "perline", "web", req)
	wantRouteRefused(t, "an operator's override", err, KindForbidden, tailnetRefusedOutsideBoxOrg)
	_, err = svc.assessRisk(ctx, agent, "SetAccess", held(t, "PUT", "PUT /v1/apps/{app}/access/{service}", pathOf("app", "perline", "service", "web"), nil, req))
	wantRouteRefused(t, "an agent's override", err, KindForbidden, tailnetRefusedOutsideBoxOrg)
	if o, _ := allApps(f.st, acme.ID).Overrides(ctx, "perline"); len(o) != 0 {
		t.Errorf("a refused override stored %+v", o)
	}

	// The default organisation's own deploy of one is no refusal.
	tailnetReady(t, f)
	if _, err := svc.Deploy(ctx, operatorOf(org), "office", DeployRequest{Spec: tailnetListSpec("office", "office.example.net", "        - tailnet: true\n")}); err != nil {
		t.Errorf("the default organisation's tailnet list: %v", err)
	}
}

// A tailnet entry is never served by the public edge: sg-caddy drops it, an
// all-tailnet list answers the fixed 403, and the public edge's verifier
// gets no hash of a tailnet entry's token (the app's fragment keeps it for
// the tailnet edge alone, marked so), so that a token meant for the
// tailnet alone never admits from the internet. The other entries of the
// list are served as they are.
func TestTailnetEntryNeverServedByThePublicEdge(t *testing.T) {
	f, _ := gateBox(t, nil)
	tailnetReady(t, f)
	// An entry of the tailnet and a range: the range alone would be served
	// to the internet if the entry were not dropped whole.
	deployAs(t, f, org, "gate", tailnetListSpec("gate", "gate.example.test", "        - {tailnet: true, ips: [203.0.113.0/24]}\n"), nil)
	if r := ingressRoutes(t, f)["gate.example.test"]; !r.Closed {
		t.Errorf("an all-tailnet list on sg-caddy: %+v", r)
	}
	deployAs(t, f, org, "gate", tailnetListSpec("gate", "gate.example.test",
		"        - {tailnet: true, ips: [203.0.113.0/24]}\n        - {tailnet: true, token: GATE}\n        - ips: [198.51.100.0/24]\n"), nil)
	if r := ingressRoutes(t, f)["gate.example.test"]; !servesOnly(r, "198.51.100.0/24") {
		t.Errorf("a mixed list on sg-caddy: %+v", r.Allow)
	}
	// The node's table has them for the tailnet edge alone: marked tailnet,
	// which the verifier never admits from sg-caddy.
	if a, _ := nodeAssignment(t, f, f.nodeID); a.Verify != nil && slices.ContainsFunc(onNode(a.Verify, "gate.example.test"), func(e model.VerifyEntry) bool { return !e.Tailnet || e.Public }) {
		t.Errorf("the verifier holds a tailnet entry's token for the public edge: %+v", onNode(a.Verify, "gate.example.test"))
	}
	if fr := storedFragment(t, f, "gate"); fr.Verify == nil || len(fr.Verify.Routes["gate.example.test"]) != 1 ||
		slices.ContainsFunc(fr.Verify.Routes["gate.example.test"], func(e model.VerifyEntry) bool { return e.Public || !e.Tailnet }) {
		t.Errorf("the app's fragment keeps a tailnet entry's hash for the public edge: %+v", fr.Verify)
	}
}

// A list with a tailnet entry is held and approved like any other: the
// approval says what the tailnet, its ranges and its tags open and close,
// and a ticket for one list is none for another.
func TestTailnetListIsHeldLikeAnyOther(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	h.keyNode(t)
	announceVerifier(t, h.fixture)
	tailnetReady(t, h.fixture)
	if _, err := h.owner.Deploy(ctx, "office", exposedSpec("office", "office.example.test"), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "office")
	const path = "/v1/apps/office/access/web"
	const first = `{"allow":[{"tailnet":true}]}`
	id, sum := heldAccess(t, h, "PUT", path, first)
	if want := "change who may reach `office/web`\neverybody not in this list is cut off, live users included: it admits only requests from the tailnet"; sum != want {
		t.Errorf("summary = %q, want %q", sum, want)
	}
	h.approve(t, id)
	const tagged = `{"allow":[{"tailnet":true,"tailnet_tags":["tag:ci"]}]}`
	if code, _, out := h.call(t, h.agent.Token, "PUT", path, tagged, map[string]string{"Approval": id}); code == http.StatusOK {
		t.Fatalf("the ticket of one list let another through: %s", out)
	}
	if code, _, out := h.call(t, h.agent.Token, "PUT", path, first, map[string]string{"Approval": id}); code != http.StatusOK {
		t.Fatalf("the approved change = %d %s", code, out)
	}
	_, sum = heldAccess(t, h, "PUT", path, tagged)
	if want := "change who may reach `office/web`\nno longer admits requests from the tailnet\nadmits requests from the tailnet, and its devices tagged `tag:ci`"; sum != want {
		t.Errorf("summary = %q, want %q", sum, want)
	}
	got, err := h.srv.Service().AppAccess(ctx, OwnerActor(org, SourceCLI), "office")
	if err != nil || len(got) != 1 || len(got[0].Allow) != 1 || !got[0].Allow[0].Tailnet {
		t.Errorf("access = %+v, %v", got, err)
	}
	// tailnet_dns: public writes a record SheerGlass manages: a box that
	// manages no zone of it refuses it (TestTailnetDNSPublicWritesTaggedAddressRecord
	// has one that does).
	pub := tailnetListSpec("office", "office.example.test", "        - tailnet: true\n") + "      tailnet_dns: public\n"
	_, err = h.srv.Service().Deploy(ctx, operatorOf(org), "office", DeployRequest{Spec: pub})
	wantRouteRefused(t, "tailnet_dns with no managed zone", err, KindInvalid, "office.example.test has tailnet_dns: public, and is in no managed Cloudflare zone")
}

// No hash of a tailnet entry's token reaches the public edge's verifier, on
// any path: not the deploy's, not a secret set's regate, and not a route
// carried while its spec or its access override can't be read, whose list
// read back from sg-caddy names no token. A hash of it that some path wrote
// all the same (the fragment is changed by hand here, as such a path would)
// is not one the public edge keeps: only an entry marked public is.
func TestTailnetTokenNeverReachesThePublicGate(t *testing.T) {
	const domain = "gate.example.test"
	const next = "tailnet-0nly-t0ken-0123456789abcdef0123"
	list := "        - {tailnet: true, token: GATE}\n        - token: OPS\n"
	for _, unread := range []string{"spec", "override"} {
		t.Run(unread, func(t *testing.T) {
			f, k := gateBox(t, nil)
			tailnetReady(t, f)
			ctx := context.Background()
			svc := f.srv.Service()
			if unread == "spec" {
				deployAs(t, f, org, "gate", tailnetListSpec("gate", domain, list), nil)
			} else {
				deployAs(t, f, org, "gate", ipsSpec("gate", domain), nil)
				if _, err := svc.SetAccess(ctx, operatorOf(org), "gate", "web", ServiceAccessRequest{
					Allow: []AccessEntry{{Tailnet: true, Token: "GATE"}, {Token: "OPS"}}}); err != nil {
					t.Fatal(err)
				}
			}
			a, _ := nodeAssignment(t, f, f.nodeID)
			key := openVerifyKey(t, k, a.Verify)
			admits := func(what, value string) {
				t.Helper()
				a, _ := nodeAssignment(t, f, f.nodeID)
				if a.Verify == nil {
					t.Fatalf("%s: no verifier table", what)
				}
				if !slices.ContainsFunc(onNode(a.Verify, domain), func(e model.VerifyEntry) bool {
					return e.MAC == macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", opsValue)
				}) {
					t.Errorf("%s: OPS no longer admits: %+v", what, onNode(a.Verify, domain))
				}
				// Marked tailnet, it is the tailnet edge's alone: the
				// verifier never admits it from sg-caddy.
				if slices.ContainsFunc(onNode(a.Verify, domain), func(e model.VerifyEntry) bool {
					return e.MAC == macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", value) && (!e.Tailnet || e.Public)
				}) {
					t.Errorf("%s: the tailnet entry's token admits on the public edge", what)
				}
			}
			admits("deployed", gateValue)
			if _, err := svc.SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", next); err != nil {
				t.Fatal(err)
			}
			// Kept for the tailnet edge alone: marked tailnet, never public.
			if fr := storedFragment(t, f, "gate"); fr.Verify == nil || slices.ContainsFunc(fr.Verify.Routes[domain], func(e model.VerifyEntry) bool {
				return e.Secret == "GATE" && (e.Public || !e.Tailnet)
			}) {
				t.Errorf("after secret set GATE, the fragment's entries are %+v", fr.Verify)
			}
			admits("after secret set", next)
			// A hash of it written all the same.
			if err := f.st.Tx(ctx, func(tx *store.Store) error {
				return rewriteFragmentsOn(ctx, allApps(tx, org), "gate", func(n string, fr *model.Assignment) (bool, error) {
					if n != f.nodeID || fr.Verify == nil {
						return false, nil
					}
					fr.Verify.Routes[domain] = append(fr.Verify.Routes[domain], model.VerifyEntry{
						Header: "Authorization", Bearer: true, MAC: macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", next), Secret: "GATE"})
					return true, nil
				})
			}); err != nil {
				t.Fatal(err)
			}
			if unread == "spec" {
				damageSpecOf(t, f, org, "gate")
			} else {
				damageOverride(t, f, accessPath("web"))
			}
			deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
			if r := ingressRoutes(t, f)[domain]; r.Closed || r.Allow == nil {
				t.Fatalf("the carried route is %+v", r)
			}
			admits("carried", next)
		})
	}
}

// A tailnet entry's token is a gate token like any: one shorter than 32
// bytes, or no whole header value, is refused at the deploy, though the
// public edge never checks it.
func TestTailnetTokenValueChecked(t *testing.T) {
	f, _ := gateBox(t, nil)
	tailnetReady(t, f)
	y := tailnetListSpec("gate", "gate.example.test", "        - {tailnet: true, token: GATE}\n")
	if err := f.vault.Set(context.Background(), allApps(f.st, org), "gate", "GATE", "sh0rt-gate-value", "owner"); err != nil {
		t.Fatal(err)
	}
	wantGateRefused(t, f, "gate", y,
		"service \"web\": expose.allow names the secret GATE, which is 16 bytes; a gate token needs 32 or more (`openssl rand -base64 32`)")
	if err := f.vault.Set(context.Background(), allApps(f.st, org), "gate", "GATE", " 0123456789abcdef0123456789abcdef", "owner"); err != nil {
		t.Fatal(err)
	}
	wantGateRefused(t, f, "gate", y, "expose.allow names the secret GATE, whose value has a comma")
}

// An app whose lists hold a tailnet entry stays in the box's organisation,
// as one with routes does: its move is refused, planned or made, with the
// way out, whether the entry is in its file or in an access override.
func TestMoveRefusesTailnetOutOfTheDefaultOrg(t *testing.T) {
	ctx := context.Background()
	const want = "app \"office\" has an allow entry with tailnet, which lets in devices of the box's own tailnet, so it stays in the box's organisation: " +
		"remove tailnet from its lists (in its spec, and with `sheerglass access set` or `access clear` for an override) and deploy it before the move"
	for _, where := range []string{"file", "override"} {
		t.Run(where, func(t *testing.T) {
			r := newMoveRig(t, nil)
			tailnetReady(t, r.fixture)
			y := tailnetListSpec("office", "office.example.net", "        - {tailnet: true}\n")
			if where == "override" {
				y = tailnetListSpec("office", "office.example.net", "        - ips: [203.0.113.0/24]\n")
			}
			if _, err := r.svc.Deploy(ctx, OwnerActor(org, SourceCLI), "office", DeployRequest{Spec: y}); err != nil {
				t.Fatal(err)
			}
			markDone(t, r.fixture, "office")
			if where == "override" {
				if _, err := r.svc.SetAccess(ctx, OwnerActor(org, SourceCLI), "office", "web", ServiceAccessRequest{Allow: []AccessEntry{{Tailnet: true}}}); err != nil {
					t.Fatal(err)
				}
				markDone(t, r.fixture, "office")
			}
			if se := r.planErr(t, r.op, "office", "acme"); se.Kind != KindConflict || se.Message != want {
				t.Errorf("plan = %+v", se)
			}
			_, err := r.svc.MoveApp(ctx, r.op, "office", MoveRequest{To: "acme", Plan: "x"})
			wantRouteRefused(t, "the move", err, KindConflict, want)
			if ids := orgAppNames(t, r.st, r.acme.ID); slices.Contains(ids, "office") {
				t.Errorf("acme has office: %v", ids)
			}
		})
	}
}

// A tailnet entry's token is kept in the app's fragment for the tailnet
// edge: an entry marked Tailnet, with its tags and ranges, never Public, at
// the deploy, at a secret set and at a verifier key's replacement. The
// public edge's table never has it.
func TestTailnetTokenKeptForTheTailnetEdge(t *testing.T) {
	const domain = "gate.example.test"
	const next = "tailnet-0nly-t0ken-0123456789abcdef0123"
	f, k := gateBox(t, nil)
	tailnetReady(t, f)
	ctx := context.Background()
	svc := f.srv.Service()
	deployAs(t, f, org, "gate", tailnetListSpec("gate", domain,
		"        - {tailnet: true, token: GATE, header: X-Tail, ips: [100.64.0.0/10], tailnet_tags: [tag:ci]}\n        - token: OPS\n"), nil)
	kept := func(what, value string) {
		t.Helper()
		a, _ := nodeAssignment(t, f, f.nodeID)
		key := openVerifyKey(t, k, a.Verify)
		fr := storedFragment(t, f, "gate")
		if fr.Verify == nil {
			t.Fatalf("%s: the fragment has no table", what)
		}
		var tail []model.VerifyEntry
		for _, e := range fr.Verify.Routes[domain] {
			if e.Secret == "GATE" {
				tail = append(tail, e)
			}
		}
		want := model.VerifyEntry{Prefixes: []string{"100.64.0.0/10"}, Header: "X-Tail", MAC: macOf(key, routeKey(t, f, org, "gate", domain), "X-Tail", value), Secret: "GATE",
			Tailnet: true, TailnetTags: []string{"tag:ci"}}
		if len(tail) != 1 || !reflect.DeepEqual(tail[0], want) {
			t.Errorf("%s: the fragment's entries of GATE are %+v, want %+v", what, tail, want)
		}
		// The node's table has it for the tailnet edge, marked so (the
		// verifier never admits it from sg-caddy), without its secret's name.
		edge := want
		edge.Secret = ""
		for _, e := range onNode(a.Verify, domain) {
			if (e.MAC == want.MAC || e.Header == "X-Tail") && !reflect.DeepEqual(e, edge) {
				t.Errorf("%s: the node's table has the tailnet entry as %+v, want %+v", what, e, edge)
			}
		}
		if !slices.ContainsFunc(onNode(a.Verify, domain), func(e model.VerifyEntry) bool { return reflect.DeepEqual(e, edge) }) {
			t.Errorf("%s: the tailnet edge's table lacks the entry: %+v", what, onNode(a.Verify, domain))
		}
	}
	kept("deployed", gateValue)
	notice, err := svc.SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", next)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(notice, "next deploy") {
		t.Errorf("secret set of a tailnet token says %q", notice)
	}
	kept("after secret set", next)
	if _, err := svc.ReplaceVerifierKey(ctx, operatorOf(org), "box"); err == nil {
		t.Fatal("a key that can be read was replaced")
	}
	damageCell(t, f, "secrets", "value_enc", "app=? AND name=?", backup.PlatformApp, verifierKeyName(f.nodeID))
	if _, err := svc.ReplaceVerifierKey(ctx, operatorOf(org), "box"); err != nil {
		t.Fatal(err)
	}
	kept("after the key's replacement", next)
}

// A route carried from the node's stored assignment (its app's spec and
// fragment can't be read) never gives the public edge an entry the stored table holds for
// the tailnet: it is not marked public, and the public edge takes none.
func TestCarriedTailnetEntryNeverPublic(t *testing.T) {
	const domain = "gate.example.test"
	f, k := gateBox(t, nil)
	tailnetReady(t, f)
	ctx := context.Background()
	deployAs(t, f, org, "gate", tailnetListSpec("gate", domain, "        - {tailnet: true, token: GATE}\n        - token: OPS\n"), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	key := openVerifyKey(t, k, a.Verify)
	tailMAC := macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", gateValue)
	// The node's stored table with the tailnet entry the tailnet edge has.
	body, _, err := f.st.Assignment(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	var stored model.Assignment
	if err := json.Unmarshal(body, &stored); err != nil {
		t.Fatal(err)
	}
	stored.Verify.Routes[domain] = append(stored.Verify.Routes[domain], model.VerifyEntry{Header: "Authorization", Bearer: true, MAC: tailMAC, Tailnet: true})
	b, _ := json.Marshal(&stored)
	if _, err := f.st.PutAssignment(ctx, f.nodeID, b); err != nil {
		t.Fatal(err)
	}
	// Its part as carried keeps the entry, never marked public.
	part, err := carriedPart(ctx, f.st, allApps(f.st, org), fragmentRow{app: "gate", node: f.nodeID})
	if err != nil {
		t.Fatal(err)
	}
	if part.Verify == nil || !slices.ContainsFunc(part.Verify.Routes[domain], func(e model.VerifyEntry) bool { return e.MAC == tailMAC && e.Tailnet && !e.Public }) ||
		slices.ContainsFunc(part.Verify.Routes[domain], func(e model.VerifyEntry) bool { return e.Tailnet && e.Public }) {
		t.Errorf("the carried part's entries: %+v", part.Verify)
	}
	// Its spec and its fragment can't be read: its part is the stored one.
	damageSpecOf(t, f, org, "gate")
	damageFragmentOf(t, f, org, "gate")
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	if r := ingressRoutes(t, f)[domain]; r.Closed || r.Allow == nil {
		t.Fatalf("the carried route is %+v", r)
	}
	a, _ = nodeAssignment(t, f, f.nodeID)
	es := onNode(a.Verify, domain)
	if !slices.ContainsFunc(es, func(e model.VerifyEntry) bool {
		return e.MAC == macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", opsValue)
	}) {
		t.Errorf("OPS no longer admits: %+v", es)
	}
	// The tailnet edge keeps the route as it served it (carriedTailnet):
	// its entry holds there alone, never on the public edge.
	if slices.ContainsFunc(es, func(e model.VerifyEntry) bool { return e.MAC == tailMAC && (!e.Tailnet || e.Public) }) {
		t.Errorf("the tailnet entry holds on the public edge: %+v", es)
	}
	if !slices.ContainsFunc(es, func(e model.VerifyEntry) bool { return e.MAC == tailMAC && e.Tailnet }) {
		t.Errorf("the tailnet edge lost the carried route's entry: %+v", es)
	}
}

// The public edge takes no tailnet entry, whatever it is marked.
func TestMatchEntriesTakesNoTailnetEntry(t *testing.T) {
	l, err := ingress.NewAllow("gate.example.test", []spec.AllowEntry{{Token: "OPS"}})
	if err != nil {
		t.Fatal(err)
	}
	es := []model.VerifyEntry{
		{Header: "Authorization", Bearer: true, MAC: "aa", Secret: "OPS", Public: true},
		{Header: "Authorization", Bearer: true, MAC: "bb", Secret: "OPS", Public: true, Tailnet: true},
	}
	got := matchEntries(l, es)
	if len(got) != 1 || got[0].MAC != "aa" {
		t.Errorf("matchEntries = %+v", got)
	}
}

// The verifier answers sg-caddytailnet's checks from sg-tailnet's address:
// sg-tailnet is a peer once the node has it, sg-caddytailnet (no address of
// its own) never.
func TestVerifyPeersNameSgTailnet(t *testing.T) {
	a := &model.Assignment{Containers: []model.Container{{Name: ingress.CaddyName}, {Name: "sg-x-web"}}}
	if got := verifyPeers(a); !slices.Equal(got, []string{ingress.CaddyName}) {
		t.Errorf("without the pair: %v", got)
	}
	a.Containers = append(a.Containers, model.Container{Name: ingress.TailnetName}, model.Container{Name: ingress.CaddyTailnetName}, model.Container{Name: ingress.CaddyPublicName})
	if got := verifyPeers(a); !slices.Equal(got, []string{ingress.CaddyName, ingress.TailnetName, ingress.CaddyPublicName}) {
		t.Errorf("with the pair: %v", got)
	}
}

// A list whose only entry the verifier decides is a tailnet one, with no
// token, needs the verifier too: until the ingress node reports sg-edge's
// gateway the deploy says so.
func TestTailnetListWaitsForTheGateway(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
	f.keyNode(t)
	if err := f.srv.noteVerify(context.Background(), f.nodeID, "node", true); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.noteTailnet(context.Background(), f.nodeID, "node", true); err != nil {
		t.Fatal(err)
	}
	if err := saveAs(t, f, operatorOf(org), map[string]any{"tailnet.auth_key": testTailnetKey}, false); err != nil {
		t.Fatal(err)
	}
	res := deployAs(t, f, org, "gate", tailnetListSpec("gate", "gate.example.test", "        - tailnet: true\n"), nil)
	if !slices.ContainsFunc(res.Warnings, func(w string) bool {
		return strings.Contains(w, "has not reported sg-edge's gateway yet") && strings.Contains(w, "a token or tailnet")
	}) {
		t.Errorf("the deploy's warnings %q do not say the tailnet's services answer 403", res.Warnings)
	}
}

// A tailnet token with no entry in the fragment is a token not admitted,
// as any.
func TestTailnetTokenMissingIsNotAdmitted(t *testing.T) {
	const domain = "gate.example.test"
	f, _ := gateBox(t, nil)
	tailnetReady(t, f)
	ctx := context.Background()
	deployAs(t, f, org, "gate", tailnetListSpec("gate", domain, "        - {tailnet: true, token: GATE}\n        - token: OPS\n"), nil)
	sc := allApps(f.st, org)
	fr := storedFragment(t, f, "gate")
	if tokenNotAdmitted(ctx, sc, "gate", fr) {
		t.Fatal("deployed, a token is not admitted")
	}
	fr.Verify.Routes[domain] = slices.DeleteFunc(fr.Verify.Routes[domain], func(e model.VerifyEntry) bool { return e.Secret == "GATE" })
	if !tokenNotAdmitted(ctx, sc, "gate", fr) {
		t.Error("without the tailnet token's entry, every token is said to be admitted")
	}
}
