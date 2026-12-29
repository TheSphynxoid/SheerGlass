package settings

import (
	"context"
	"strings"
	"testing"
)

// The tailnet settings: the box's own (server scope, an operator's), applied
// by recomposing the ingress node, with defaults that need no choice but the
// key: Tailscale's control server, the image Task 0 tried pinned by digest,
// a host name made from the ingress node's, and a /29 of its own.
func TestTailnetSettings(t *testing.T) {
	want := map[string]string{
		"tailnet.auth_key": "secret", "tailnet.control_url": "string", "tailnet.image": "string",
		"tailnet.hostname": "string",
	}
	if got := GroupKeys(GroupTailnet); len(got) != len(want) {
		t.Errorf("GroupKeys(tailnet) = %v", got)
	}
	for k, typ := range want {
		e, ok := Lookup(k)
		if !ok || e.Group != GroupTailnet || e.Scope != ScopeServer || e.Apply != ApplyRecompose || e.Type != typ {
			t.Errorf("%s = %+v (found %v)", k, e, ok)
		}
		if !e.IsSystem("acme", "default") {
			t.Errorf("%s is not an operator's", k)
		}
	}
	if e, _ := Lookup("tailnet.auth_key"); !e.Secret || e.VaultName != TailnetAuthKeyVault || TailnetAuthKeyVault != "TAILNET_AUTH_KEY" {
		t.Errorf("tailnet.auth_key: %+v", e)
	}
	if GroupTailnet.Title() != "Tailnet" {
		t.Errorf("title %q", GroupTailnet.Title())
	}

	s := mustBuild(t, nil, nil)
	if s.Tailnet != (Tailnet{Image: DefaultTailnetImage}) || s.Tailnet.AuthKeySet {
		t.Errorf("defaults = %+v", s.Tailnet)
	}
	if !strings.HasPrefix(DefaultTailnetImage, "tailscale/tailscale:v1.104.7@sha256:72c1e19e") || strings.Contains(DefaultTailnetImage, "latest") {
		t.Errorf("the default image %q is not Task 0's, pinned", DefaultTailnetImage)
	}
	ok := mustBuild(t, vals(t, "tailnet.control_url", "https://headscale.example.net", "tailnet.hostname", "edge-1",
		"tailnet.image", "tailscale/tailscale:v1.104.7", "tailnet.auth_key", "tskey-auth-k3y"), nil)
	if ok.Tailnet != (Tailnet{AuthKeySet: true, ControlURL: "https://headscale.example.net", Image: "tailscale/tailscale:v1.104.7",
		Hostname: "edge-1"}) {
		t.Errorf("tailnet = %+v", ok.Tailnet)
	}
	for _, u := range []string{"https://headscale.example.net:8443", "https://example.net/headscale"} {
		mustBuild(t, vals(t, "tailnet.control_url", u), nil)
	}

	for k, bad := range map[string][]string{
		"tailnet.control_url": {"http://headscale.example.net", "headscale.example.net", "https://us3r:p4ss@headscale.example.net",
			"https://headscale.example.net/?k=v", "https://headscale.example.net/#f", "https://", "ftp://headscale.example.net",
			"https://" + strings.Repeat("a", 300) + ".example.net",
			// containerboot splits TS_EXTRA_ARGS on every Unicode space:
			// printable ASCII alone, or a path would pass flags of its own.
			"https://headscale.example.net/\u00a0--ssh", "https://headscale.example.net/\u2028--advertise-routes=10.0.0.0/8",
			"https://headscale.example.net/\u3000--ssh", "https://headscale.example.net/caf\u00e9", "https://headscale.example.net/\x85--ssh"},
		"tailnet.hostname": {"Edge", "edge_1", "-edge", "edge-", "edge.box", strings.Repeat("a", 64), "edge\u00a0--ssh", "edg\u00e9"},
		"tailnet.image":    {"", "tailscale tailscale", "-x"},
	} {
		for _, v := range bad {
			err := buildErr(t, vals(t, k, v), nil)
			if !strings.Contains(err.Error(), k) {
				t.Errorf("%s %q: %v", k, v, err)
			}
			if k == "tailnet.control_url" && strings.Contains(err.Error(), "p4ss") {
				t.Errorf("%s: the refusal repeats a password: %v", k, err)
			}
		}
	}
	// The key's value is never repeated.
	if err := buildErr(t, vals(t, "tailnet.auth_key", 42), nil); strings.Contains(err.Error(), "42") || !strings.Contains(err.Error(), "tailnet.auth_key") {
		t.Errorf("auth key: %v", err)
	}
	// It reaches sg-tailnet's env: printable ASCII alone, and refused
	// without its value.
	for _, v := range []string{"tskey-auth-k3y --ssh", "tskey-auth-k3y\u00a0--ssh", "tskey-auth-k3y\n", "tskey-\u00e9"} {
		if err := buildErr(t, vals(t, "tailnet.auth_key", v), nil); strings.Contains(err.Error(), "k3y") || strings.Contains(err.Error(), "tskey") ||
			!strings.Contains(err.Error(), "tailnet.auth_key") {
			t.Errorf("auth key %q: %v", v, err)
		}
	}
	if h := TailnetControlHost(""); h != "controlplane.tailscale.com" {
		t.Errorf("Tailscale's host = %q", h)
	}
	if h := TailnetControlHost("https://Headscale.example.net:8443/x"); h != "headscale.example.net:8443" {
		t.Errorf("host = %q", h)
	}
}

// The pair has no network of its own (it shares sg-edge and the routes'
// app networks): no tailnet setting is a range, and the key saves beside
// any edge subnet, the one v0.20.5 stored included.
func TestTailnetKeySavesBesideAnyEdgeSubnet(t *testing.T) {
	if _, ok := Lookup("tailnet.subnet"); ok {
		t.Error("tailnet.subnet is a setting")
	}
	f := newStoreFixture(t)
	ctx := context.Background()
	sc := allApps(f.st, "default")
	if _, _, err := f.s.Commit(ctx, "owner", sc, vals(t, "ingress.edge_subnet", "10.254.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Commit(ctx, "owner", sc, vals(t, "tailnet.auth_key", "tskey-auth-k3y")); err != nil {
		t.Errorf("the key beside a wide edge subnet: %v", err)
	}
	if _, _, err := f.s.Load(ctx, sc); err != nil {
		t.Errorf("the load: %v", err)
	}
}
