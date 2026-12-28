package settings

import (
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
		"tailnet.hostname": "string", "tailnet.subnet": "string",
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
	if s.Tailnet != (Tailnet{Image: DefaultTailnetImage, Subnet: DefaultTailnetSubnet}) || s.Tailnet.AuthKeySet {
		t.Errorf("defaults = %+v", s.Tailnet)
	}
	if !strings.HasPrefix(DefaultTailnetImage, "tailscale/tailscale:v1.104.7@sha256:72c1e19e") || strings.Contains(DefaultTailnetImage, "latest") {
		t.Errorf("the default image %q is not Task 0's, pinned", DefaultTailnetImage)
	}
	if DefaultTailnetSubnet != "10.254.253.0/29" {
		t.Errorf("default subnet %q", DefaultTailnetSubnet)
	}
	ok := mustBuild(t, vals(t, "tailnet.control_url", "https://headscale.example.net", "tailnet.hostname", "edge-1",
		"tailnet.subnet", "192.168.77.8/29", "tailnet.image", "tailscale/tailscale:v1.104.7", "tailnet.auth_key", "tskey-auth-k3y"), nil)
	if ok.Tailnet != (Tailnet{AuthKeySet: true, ControlURL: "https://headscale.example.net", Image: "tailscale/tailscale:v1.104.7",
		Hostname: "edge-1", Subnet: "192.168.77.8/29"}) {
		t.Errorf("tailnet = %+v", ok.Tailnet)
	}
	for _, u := range []string{"https://headscale.example.net:8443", "https://example.net/headscale"} {
		mustBuild(t, vals(t, "tailnet.control_url", u), nil)
	}

	for k, bad := range map[string][]string{
		"tailnet.control_url": {"http://headscale.example.net", "headscale.example.net", "https://us3r:p4ss@headscale.example.net",
			"https://headscale.example.net/?k=v", "https://headscale.example.net/#f", "https://", "ftp://headscale.example.net",
			"https://" + strings.Repeat("a", 300) + ".example.net"},
		"tailnet.hostname": {"Edge", "edge_1", "-edge", "edge-", "edge.box", strings.Repeat("a", 64)},
		"tailnet.subnet": {"10.254.253.0/28", "10.254.253.0/30", "10.254.253.1/29", "100.64.0.0/29", "8.8.8.0/29",
			"fd00::/125", "10.254.253.0", "x"},
		"tailnet.image": {"", "tailscale tailscale", "-x"},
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
	// The pair's network is its own: never over sg-edge's.
	err := buildErr(t, vals(t, "tailnet.subnet", "10.254.254.8/29"), nil)
	if !strings.Contains(err.Error(), "tailnet.subnet") || !strings.Contains(err.Error(), "ingress.edge_subnet") {
		t.Errorf("over the edge subnet: %v", err)
	}
	// The key's value is never repeated.
	if err := buildErr(t, vals(t, "tailnet.auth_key", 42), nil); strings.Contains(err.Error(), "42") || !strings.Contains(err.Error(), "tailnet.auth_key") {
		t.Errorf("auth key: %v", err)
	}
	if h := TailnetControlHost(""); h != "controlplane.tailscale.com" {
		t.Errorf("Tailscale's host = %q", h)
	}
	if h := TailnetControlHost("https://Headscale.example.net:8443/x"); h != "headscale.example.net:8443" {
		t.Errorf("host = %q", h)
	}
}
