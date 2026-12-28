package api

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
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
	if _, err := svc.Deploy(ctx, operatorOf(org), "office", DeployRequest{Spec: tailnetListSpec("office", "office.example.net", "        - tailnet: true\n")}); err != nil {
		t.Errorf("the default organisation's tailnet list: %v", err)
	}
}

// Until the tailnet edge serves them, a tailnet entry is never served by the
// public edge: sg-caddy drops it, an all-tailnet list answers the fixed 403,
// and the verifier gets no hash of a tailnet entry's token, so that a token
// meant for the tailnet alone never admits from the internet. The other
// entries of the list are served as they are.
func TestTailnetEntryNeverServedByThePublicEdge(t *testing.T) {
	f, _ := gateBox(t, nil)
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
	if a, _ := nodeAssignment(t, f, f.nodeID); a.Verify != nil && len(a.Verify.Routes["gate.example.test"]) != 0 {
		t.Errorf("the verifier holds a tailnet entry's token: %+v", a.Verify.Routes["gate.example.test"])
	}
	if fr := storedFragment(t, f, "gate"); fr.Verify != nil && len(fr.Verify.Routes["gate.example.test"]) != 0 {
		t.Errorf("the app's fragment keeps a tailnet entry's hash: %+v", fr.Verify.Routes["gate.example.test"])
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
	// tailnet_dns: public needs every entry of the list served to hold
	// tailnet, whichever of the file and the override sets the list.
	pub := tailnetListSpec("office", "office.example.test", "        - tailnet: true\n") + "      tailnet_dns: public\n"
	if _, err := h.srv.Service().Deploy(ctx, operatorOf(org), "office", DeployRequest{Spec: pub}); err != nil {
		t.Fatalf("an all-tailnet file with tailnet_dns: %v", err)
	}
	_, err = h.srv.Service().SetAccess(ctx, operatorOf(org), "office", "web", ServiceAccessRequest{Allow: []AccessEntry{{Tailnet: true}, {IPs: []string{"203.0.113.0/24"}}}})
	wantRouteRefused(t, "a mixed override under tailnet_dns", err, KindInvalid, "tailnet_dns: public needs every entry of allow to hold tailnet")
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
				if !slices.ContainsFunc(a.Verify.Routes[domain], func(e model.VerifyEntry) bool { return e.MAC == macOf(key, domain, "Authorization", opsValue) }) {
					t.Errorf("%s: OPS no longer admits: %+v", what, a.Verify.Routes[domain])
				}
				if slices.ContainsFunc(a.Verify.Routes[domain], func(e model.VerifyEntry) bool { return e.MAC == macOf(key, domain, "Authorization", value) }) {
					t.Errorf("%s: the tailnet entry's token admits on the public edge", what)
				}
			}
			admits("deployed", gateValue)
			if _, err := svc.SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", next); err != nil {
				t.Fatal(err)
			}
			if fr := storedFragment(t, f, "gate"); fr.Verify == nil || slices.ContainsFunc(fr.Verify.Routes[domain], func(e model.VerifyEntry) bool { return e.Secret == "GATE" }) {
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
						Header: "Authorization", Bearer: true, MAC: macOf(key, domain, "Authorization", next), Secret: "GATE"})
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
