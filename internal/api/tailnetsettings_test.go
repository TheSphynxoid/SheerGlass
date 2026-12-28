package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// The tailnet's key goes to the control server it was made for: a save that
// changes tailnet.control_url without a new tailnet.auth_key is refused,
// naming the server the stored key was made for, in a dry run too and
// whatever else the save holds; the same server written otherwise is no
// change, and a save with the key passes. A key saved between the check and
// the save is not carried off either.
func TestTailnetKeyStaysWithItsServer(t *testing.T) {
	f := newFixture(t, time.Second)
	a := operatorOf(org)
	const again = "the stored key was made for "
	// No key stored: the server may change freely.
	if err := saveAs(t, f, a, map[string]any{"tailnet.control_url": "https://headscale.example.net"}, false); err != nil {
		t.Fatalf("a server without a key: %v", err)
	}
	if err := saveAs(t, f, a, map[string]any{"tailnet.auth_key": "tskey-auth-0ld", "tailnet.control_url": "https://headscale.example.net"}, false); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		values map[string]any
		host   string
	}{
		"another server":       {map[string]any{"tailnet.control_url": "https://other.example.net"}, "headscale.example.net"},
		"another port":         {map[string]any{"tailnet.control_url": "https://headscale.example.net:8443"}, "headscale.example.net"},
		"another path":         {map[string]any{"tailnet.control_url": "https://headscale.example.net/x"}, "headscale.example.net"},
		"Tailscale's":          {map[string]any{"tailnet.control_url": ""}, "headscale.example.net"},
		"reset":                {map[string]any{"tailnet.control_url": nil}, "headscale.example.net"},
		"with another setting": {map[string]any{"tailnet.control_url": "https://other.example.net", "tailnet.hostname": "edge"}, "headscale.example.net"},
	} {
		for _, dry := range []bool{true, false} {
			err := saveAs(t, f, a, c.values, dry)
			wantInvalid(t, name, err, "tailnet.control_url: "+again+c.host+"; give a new tailnet.auth_key with it")
			if err != nil && strings.Contains(err.Error(), "tskey-auth-0ld") {
				t.Errorf("%s: the refusal carries the key", name)
			}
		}
		snap, err := f.holder.For(context.Background(), org)
		if err != nil || snap.Tailnet.ControlURL != "https://headscale.example.net" {
			t.Fatalf("%s: a refused save changed the server: %+v, %v", name, snap.Tailnet, err)
		}
	}
	// The same server, written otherwise, or anything but the server.
	for name, values := range map[string]map[string]any{
		"the host's case":  {"tailnet.control_url": "https://HEADSCALE.example.net"},
		"a trailing slash": {"tailnet.control_url": "https://headscale.example.net/"},
		"the image":        {"tailnet.image": "tailscale/tailscale:v1.104.7"},
		"the host name":    {"tailnet.hostname": "edge"},
	} {
		if err := saveAs(t, f, a, values, false); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// With a new key, the server may change.
	if err := saveAs(t, f, a, map[string]any{"tailnet.control_url": "", "tailnet.auth_key": "tskey-auth-n3w"}, false); err != nil {
		t.Fatalf("with a new key: %v", err)
	}
	wantInvalid(t, "away from Tailscale's", saveAs(t, f, a, map[string]any{"tailnet.control_url": "https://headscale.example.net"}, false),
		again+"controlplane.tailscale.com")

	// A key saved between the check and the save is not carried off.
	g := newFixture(t, time.Second)
	gsvc := g.srv.Service()
	hook := func() {
		gsvc.beforeSettingsSave.Store(nil)
		if err := saveAs(t, g, a, map[string]any{"tailnet.auth_key": "tskey-auth-l4te"}, false); err != nil {
			t.Error(err)
		}
	}
	gsvc.beforeSettingsSave.Store(&hook)
	wantInvalid(t, "a key saved meanwhile", saveAs(t, g, a, map[string]any{"tailnet.control_url": "https://headscale.example.net"}, false), again)
}

// The tailnet's key never reaches output: not a save's answer or refusal,
// not an agent's request (refused, as every server setting is to an agent;
// what its approval would say names the server the key goes to, never the
// key), not the settings answer, the audit log or the server log.
func TestTailnetKeyNeverInOutput(t *testing.T) {
	logs := captureLog(t)
	h := newHoldFixture(t)
	ctx := context.Background()
	svc := h.srv.Service()
	const key = "tskey-auth-kN3v3rSh0wnZ9"
	var seen strings.Builder
	note := func(s string) { seen.WriteString(s + "\n") }
	res, err := svc.SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{
		"tailnet.auth_key": key, "tailnet.control_url": "https://headscale.example.net"}), false)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	note(string(b))
	if got, err := h.vault.Resolve(ctx, allApps(h.st, org), backup.PlatformApp, settings.TailnetAuthKeyVault); err != nil || got != key {
		t.Fatalf("the vault holds %q, %v", got, err)
	}
	if err := saveAs(t, h.fixture, operatorOf(org), map[string]any{"tailnet.auth_key": 42}, false); err != nil {
		note(err.Error())
	} else {
		t.Error("a key that is no string was saved")
	}
	if err := saveAs(t, h.fixture, operatorOf(org), map[string]any{"tailnet.control_url": "https://other.example.net"}, false); err != nil {
		note(err.Error())
	}
	// An agent's save is held: its summary says where the key goes.
	body := `{"values":{"tailnet.auth_key":"` + key + `","tailnet.control_url":"https://headscale.example.net:8443/hs"}}`
	r, err := svc.assessRisk(ctx, agentOf(h.person.ID), "SaveSettings", HeldRequest{Method: "PUT", Body: json.RawMessage(body)})
	if err != nil || !r.Risky {
		t.Fatalf("risk = %+v, %v", r, err)
	}
	if !strings.Contains(holdSummary(r), "`headscale.example.net:8443`") || strings.Contains(holdSummary(r), "/hs") {
		t.Errorf("the hold does not say where the key goes, or says more: %q", holdSummary(r))
	}
	note(holdSummary(r))
	r, err = svc.assessRisk(ctx, agentOf(h.person.ID), "SaveSettings", HeldRequest{Method: "PUT", Body: json.RawMessage(`{"values":{"tailnet.auth_key":"` + key + `"}}`)})
	if err != nil || !strings.Contains(holdSummary(r), "`headscale.example.net`") {
		t.Errorf("a key alone goes to the stored server: %q, %v", holdSummary(r), err)
	}
	code, hdr, out := h.call(t, h.agent.Token, "PUT", "/v1/settings", body, nil)
	note(out + hdr.Get("Sheerglass-Notice"))
	// An agent never holds the operator flag: its save of a server setting
	// is refused at once, as a system setting, and holds nothing.
	if code != http.StatusForbidden || !strings.Contains(out, "tailnet.auth_key is a system setting: saving it needs an operator") {
		t.Errorf("the agent's save = %d %s", code, out)
	}
	if hs, err := allApps(h.st, org).Holds(ctx, h.person.ID, "pending"); err != nil || len(hs) != 0 {
		t.Errorf("held: %+v, %v", hs, err)
	}
	all, err := svc.Settings(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(all)
	note(string(b))
	one, err := svc.Setting(ctx, OwnerActor(org, SourceCLI), "tailnet.auth_key")
	if err != nil || !one.Set {
		t.Errorf("the key's setting = %+v, %v", one, err)
	}
	b, _ = json.Marshal(one)
	note(string(b))
	for _, e := range h.auditActions(t) {
		b, _ := json.Marshal(e)
		note(string(b))
	}
	note(logs.String())
	noneIn(t, "output", seen.String(), []string{key, key[len("tskey-auth-"):]})
}

// The tailnet pair's network (tailnet.subnet) is claimed only once the
// tailnet is configured (its key set): until then a pin over it, the
// default's included, deploys as before, so an upgrade refuses nothing.
// Configuring it, saving tailnet.subnet or ingress.node then, is checked
// against the networks every organisation's apps have on every node, and
// refused with one text that names neither the organisation nor its app;
// once configured, no app pins a network over it, as none may over
// sg-edge's: the pair may run on whichever node becomes the ingress node.
func TestPinOverTheTailnetSubnetRefused(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	op := operatorOf(org)
	const overlaps = "overlaps a network an app has on node box; save another tailnet.subnet, a private /29 apart from every app's network"
	// Before: pins over the default tailnet subnet deploy, and deploy again.
	deployAs(t, f, acme.ID, "shop", netSpec("shop", "", "10.254.253.0/24"), nil)
	deployAs(t, f, acme.ID, "shop", netSpec("shop", "", "10.254.253.0/24"), nil)
	deployAs(t, f, org, "blog", netSpec("blog", "", "10.50.0.0/24"), nil)
	if err := saveAs(t, f, op, map[string]any{"tailnet.control_url": "https://headscale.example.net", "tailnet.hostname": "edge"}, false); err != nil {
		t.Fatalf("a save that configures nothing: %v", err)
	}
	// Configuring the tailnet over them is refused.
	for _, dry := range []bool{true, false} {
		err := saveAs(t, f, op, map[string]any{"tailnet.auth_key": "tskey-auth-k3y"}, dry)
		wantBoundary(t, "the key over a pin", err, "tailnet.subnet 10.254.253.0/29 "+overlaps, "acme", "shop", "blog", "10.254.253.0/24", "10.50.0.0/24")
	}
	if snap, _ := f.holder.For(ctx, org); snap.Tailnet.AuthKeySet {
		t.Fatal("a refused key was saved")
	}
	err := saveAs(t, f, op, map[string]any{"tailnet.auth_key": "tskey-auth-k3y", "tailnet.subnet": "10.50.0.8/29"}, false)
	wantBoundary(t, "the key with a subnet over the default organisation's pin", err, "tailnet.subnet 10.50.0.8/29 "+overlaps, "blog")
	// A subnet apart from every pin, with the key.
	if err := saveAs(t, f, op, map[string]any{"tailnet.auth_key": "tskey-auth-k3y", "tailnet.subnet": "10.40.0.8/29"}, false); err != nil {
		t.Fatal(err)
	}
	// Saving the subnet onto a pin is refused now.
	err = saveAs(t, f, op, map[string]any{"tailnet.subnet": "10.254.253.8/29"}, false)
	wantBoundary(t, "a subnet over acme's pin", err, "tailnet.subnet 10.254.253.8/29 "+overlaps, "acme", "shop")
	// Configured: no pin over the subnet, in any organisation.
	for _, a := range []Actor{OwnerActor(acme.ID, SourceCLI), OwnerActor(org, SourceCLI)} {
		_, err := svc.Deploy(ctx, a, "web", DeployRequest{Spec: netSpec("web", "", "10.40.0.0/16")})
		wantBoundary(t, a.Org+": a pin over the tailnet subnet", err,
			"network default pins 10.40.0.0/16, which overlaps the box's tailnet network (tailnet.subnet)")
		wantNothingStored(t, f, a.Org, "web")
	}
	// The pins that were there before still deploy where they don't overlap.
	deployAs(t, f, acme.ID, "shop", netSpec("shop", "", "10.254.253.0/24"), nil)

	// An overlap that came about otherwise (the settings written without
	// the service's checks) is found when ingress.node is saved.
	snap, _, err := f.settings.Commit(ctx, "owner", allApps(f.st, org), settingsRequest(t, map[string]any{"tailnet.subnet": "10.254.253.0/29"}).Values)
	if err != nil {
		t.Fatal(err)
	}
	f.holder.Set(org, snap)
	err = saveAs(t, f, op, map[string]any{"ingress.node": "box"}, false)
	wantBoundary(t, "ingress.node over an overlap", err, "tailnet.subnet 10.254.253.0/29 "+overlaps, "acme", "shop")
	// A record that can't be read is read from what its node was given.
	damageFragmentOf(t, f, acme.ID, "shop")
	err = saveAs(t, f, op, map[string]any{"tailnet.subnet": "10.254.253.16/29"}, false)
	wantBoundary(t, "a record that can't be read", err, "tailnet.subnet 10.254.253.16/29 "+overlaps, "acme", "shop")
	// And one that the node's assignment can't stand in for can't be told.
	damageCell(t, f, "assignments", "body_enc", "node_id=?", f.nodeID)
	err = saveAs(t, f, op, map[string]any{"tailnet.subnet": "10.60.0.8/29"}, false)
	wantBoundary(t, "a record that can't be told", err, "tailnet.subnet 10.60.0.8/29 can't be checked: the record of an app on node box can't be read, "+
		"so its networks can't be told; the app's next deploy writes it again", "acme", "shop")
}

// Where the box's tailnet is (its control server, which may be a private
// Headscale, and the box's name on it) is an operator's to see: any other
// member, of the default organisation or another, sees only that it is set.
func TestTailnetPlaceOnlyForOperators(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	if err := saveAs(t, f, operatorOf(org), map[string]any{"tailnet.control_url": "https://hs.private.example.net", "tailnet.hostname": "edge-box"}, false); err != nil {
		t.Fatal(err)
	}
	member := OwnerActor(org, SourceCLI)
	member.Operator = false
	opMember := OwnerActor(org, SourceCLI)
	opMember.Operator = true
	for who, a := range map[string]Actor{"the default organisation's owner": member, "acme's owner": OwnerActor(acme.ID, SourceCLI),
		"an operator who is a member": opMember} {
		vs, err := svc.Settings(ctx, a)
		if err != nil {
			t.Fatalf("%s: %v", who, err)
		}
		n := 0
		for _, v := range vs.Settings {
			if v.Key != "tailnet.control_url" && v.Key != "tailnet.hostname" {
				continue
			}
			b, _ := json.Marshal(v)
			shown := strings.Contains(string(b), "hs.private") || strings.Contains(string(b), "edge-box")
			if a.Operator != shown || !v.Set || v.Masked == a.Operator {
				t.Errorf("%s sees %s", who, b)
			}
			n++
		}
		if n != 2 {
			t.Errorf("%s: %d tailnet place settings", who, n)
		}
	}
}

// A box whose ingress.edge_subnet covers the default tailnet.subnet (stored
// by v0.20.5, which had no tailnet) loads its settings after the upgrade:
// every organisation reads them and deploys. Setting the tailnet's key is
// refused until tailnet.subnet moves off sg-edge's range.
func TestWideEdgeSubnetStillLoads(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	if _, _, err := f.settings.Commit(ctx, "owner", allApps(f.st, org), settingsRequest(t, map[string]any{"ingress.edge_subnet": "10.254.0.0/16"}).Values); err != nil {
		t.Fatal(err)
	}
	// The holder loads it again from the store, as a restarted server does.
	h := settings.NewHolder(org, func(ctx context.Context, o string) (*settings.Snapshot, error) {
		snap, _, err := f.settings.Load(ctx, allApps(f.st, o))
		return snap, err
	})
	for _, o := range []string{acme.ID, org} {
		if _, err := h.For(ctx, o); err != nil {
			t.Fatalf("the settings of %s: %v", o, err)
		}
	}
	deployAs(t, f, acme.ID, "shop", netSpec("shop", "", ""), nil)
	deployAs(t, f, org, "blog", netSpec("blog", "", ""), nil)
	err := saveAs(t, f, operatorOf(org), map[string]any{"tailnet.auth_key": "tskey-auth-k3y"}, false)
	wantInvalid(t, "the key over sg-edge", err, "tailnet.subnet: 10.254.253.0/29 overlaps ingress.edge_subnet 10.254.0.0/16; the tailnet pair's network needs a range of its own")
	if err := saveAs(t, f, operatorOf(org), map[string]any{"tailnet.auth_key": "tskey-auth-k3y", "tailnet.subnet": "10.40.0.8/29"}, false); err != nil {
		t.Errorf("the key with a subnet of its own: %v", err)
	}
}

// Nor does the audit log tell it: a save of an operator's value (the
// tailnet's control server and name, notify.allowed_private_hosts) names
// the key in the organisation's settings.change entry, the default
// organisation's too, never its value. The value goes to the platform log,
// which only operators read.
func TestOperatorValuesOnlyInThePlatformLog(t *testing.T) {
	f, _ := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	if err := saveAs(t, f, operatorOf(org), map[string]any{"tailnet.control_url": "https://hs.private.example.net", "tailnet.hostname": "edge-box"}, false); err != nil {
		t.Fatal(err)
	}
	if err := saveAs(t, f, operatorOf(org), map[string]any{"tailnet.hostname": "edge-two"}, false); err != nil {
		t.Fatal(err)
	}
	secret := []string{"hs.private", "edge-box", "edge-two"}
	es, err := f.log.List(ctx, allApps(f.st, org), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	named := 0
	for _, e := range es {
		b, _ := json.Marshal(e)
		noneIn(t, "the default organisation's audit log", string(b), secret)
		if e.Action == settings.ActionChange && strings.Contains(string(b), "tailnet.hostname") {
			named++
		}
	}
	if named != 2 {
		t.Errorf("%d settings.change entries name tailnet.hostname, want 2", named)
	}
	opMember := OwnerActor(org, SourceCLI)
	opMember.Operator = true
	pl, err := svc.PlatformAudit(ctx, opMember, AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, e := range pl {
		b, _ := json.Marshal(e)
		all.Write(b)
	}
	for _, s := range secret {
		if !strings.Contains(all.String(), s) {
			t.Errorf("the platform log does not have %q: %s", s, all.String())
		}
	}
}
