package settings

import (
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
)

func TestPublicSettingsDefaults(t *testing.T) {
	s := mustBuild(t, nil, nil)
	if s.Public.Mode != "off" || s.Public.Hostname != "" || s.Public.Nodes {
		t.Errorf("Public = %+v, want off, empty, false", s.Public)
	}
	for _, k := range []string{"public.mode", "public.hostname", "public.nodes"} {
		e, ok := Lookup(k)
		if !ok || e.Group != GroupPublic || e.Scope != ScopeServer || e.Apply != ApplyRecompose {
			t.Errorf("%s = %+v (found %v)", k, e, ok)
		}
	}
}

func TestPublicModeRejectsUnknownValues(t *testing.T) {
	for _, v := range []string{"on", "Tunnel", "", "direct "} {
		err := buildErr(t, vals(t, "public.mode", v), nil)
		if !strings.Contains(err.Error(), "public.mode") {
			t.Errorf("%q: error %q does not name the key", v, err)
		}
	}
	buildOK := vals(t, "public.mode", "direct", "public.hostname", "sheerglass.example.net", "ingress.node", "box")
	if s := mustBuild(t, buildOK, nil); s.Public.Mode != "direct" || s.Public.Hostname != "sheerglass.example.net" {
		t.Errorf("Public = %+v", s.Public)
	}
	for _, h := range []string{"UPPER.example.net", "https://x.example.net", "x.example.net/", "single", "x.example.net:443"} {
		if err := buildErr(t, vals(t, "public.hostname", h), nil); !strings.Contains(err.Error(), "public.hostname") {
			t.Errorf("hostname %q: %v", h, err)
		}
	}
}

func TestPublicTunnelNeedsCloudflareAndAZone(t *testing.T) {
	zone := []config.ZoneConf{{ID: "fedcba9876543210fedcba9876543210", Name: "example.net"}}
	cf := []any{"cloudflare.enabled", true, "cloudflare.account_id", "0123456789abcdef0123456789abcdef", "cloudflare.zones", zone}
	secrets := map[string]bool{"cloudflare.api_token": true}
	base := func(kv ...any) error {
		_, err := Build(vals(t, kv...), secrets)
		return err
	}
	// Needs a hostname and an ingress node in any mode but off.
	if err := base("public.mode", "tunnel"); err == nil || !strings.Contains(err.Error(), "public.hostname") {
		t.Errorf("no hostname: %v", err)
	}
	if err := base("public.mode", "tunnel", "public.hostname", "sg.example.net"); err == nil || !strings.Contains(err.Error(), "ingress.node") {
		t.Errorf("no ingress node: %v", err)
	}
	// Tunnel needs Cloudflare on.
	if err := base("public.mode", "tunnel", "public.hostname", "sg.example.net", "ingress.node", "box"); err == nil || !strings.Contains(err.Error(), "cloudflare.enabled") {
		t.Errorf("Cloudflare off: %v", err)
	}
	// ... and the hostname in a managed zone.
	ok := append([]any{"public.mode", "tunnel", "ingress.node", "box"}, cf...)
	if err := base(append(ok, "public.hostname", "sg.other.org")...); err == nil || !strings.Contains(err.Error(), "cloudflare.zones") {
		t.Errorf("outside the zones: %v", err)
	}
	if err := base(append(ok, "public.hostname", "sg.example.net")...); err != nil {
		t.Errorf("inside a zone: %v", err)
	}
	// Direct mode needs no Cloudflare.
	if err := base("public.mode", "direct", "public.hostname", "sg.other.org", "ingress.node", "box"); err != nil {
		t.Errorf("direct: %v", err)
	}
	// Off allows the rest incomplete.
	if err := base("public.hostname", "sg.other.org"); err != nil {
		t.Errorf("off with a hostname: %v", err)
	}
}

func TestPublicHostHeldByTheDefaultOrgOnly(t *testing.T) {
	def := mustBuild(t, vals(t, "public.mode", "direct", "public.hostname", "sg.example.net", "ingress.node", "box", "public.nodes", true), nil)
	other := withServerScope(mustBuild(t, nil, nil), def)
	if other.Public != def.Public {
		t.Errorf("other org sees %+v, want the default org's %+v", other.Public, def.Public)
	}
}
