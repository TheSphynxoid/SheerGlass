package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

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

// No app pins a network over the tailnet pair's (tailnet.subnet), in any
// organisation and on any node, as none may over sg-edge's: the pair may run
// on whichever node becomes the ingress node.
func TestPinOverTheTailnetSubnetRefused(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	for _, a := range []Actor{OwnerActor(acme.ID, SourceCLI), OwnerActor(org, SourceCLI)} {
		_, err := svc.Deploy(ctx, a, "shop", DeployRequest{Spec: netSpec("shop", "", "10.254.253.0/24")})
		wantBoundary(t, a.Org+": a pin over the default tailnet subnet", err,
			"network default pins 10.254.253.0/24, which overlaps the box's tailnet network (tailnet.subnet)")
		wantNothingStored(t, f, a.Org, "shop")
	}
	if err := saveAs(t, f, operatorOf(org), map[string]any{"tailnet.subnet": "10.40.0.8/29"}, false); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: netSpec("shop", "", "10.40.0.0/16")})
	wantBoundary(t, "a pin over the saved tailnet subnet", err, "network default pins 10.40.0.0/16, which overlaps the box's tailnet network (tailnet.subnet)")
	deployAs(t, f, acme.ID, "shop", netSpec("shop", "", "10.254.253.0/24"), nil)
}
