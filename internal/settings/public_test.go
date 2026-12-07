package settings

import (
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/config"
)

func TestPublicSettingsDefaults(t *testing.T) {
	s := mustBuild(t, nil, nil)
	if s.Public.Mode != "off" || s.Public.Hostname != "" || s.Public.Nodes {
		t.Errorf("Public = %+v, want off, empty, false", s.Public)
	}
	for _, k := range []string{"public.mode", "public.hostname", "public.nodes", "public.dns01", "public.dns01_token"} {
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

func TestPublicDNS01(t *testing.T) {
	if s := mustBuild(t, nil, nil); s.Public.DNS01 {
		t.Error("dns01 defaults to on")
	}
	if e, ok := Lookup("public.dns01"); !ok || e.Group != GroupPublic || e.Scope != ScopeServer || e.Apply != ApplyRecompose || e.Type != "bool" {
		t.Errorf("public.dns01 = %+v (found %v)", e, ok)
	}
	zone := []config.ZoneConf{{ID: "fedcba9876543210fedcba9876543210", Name: "example.net"}}
	cf := []any{"cloudflare.enabled", true, "cloudflare.account_id", "0123456789abcdef0123456789abcdef", "cloudflare.zones", zone}
	secrets := map[string]bool{"cloudflare.api_token": true, "public.dns01_token": true}
	base := func(kv ...any) error {
		_, err := Build(vals(t, kv...), secrets)
		return err
	}
	custom := "registry.example/caddy-cloudflare:2"
	direct := []any{"public.mode", "direct", "public.hostname", "sg.example.net", "ingress.node", "box", "public.dns01", true}
	okAll := append(append(slices.Clone(direct), cf...), "ingress.caddy_image", custom)
	if err := base(okAll...); err != nil {
		t.Errorf("complete: %v", err)
	}
	// Only direct mode has certificates of its own.
	tun := append(slices.Clone(okAll), "public.mode", "tunnel")
	if err := base(tun...); err == nil || !strings.Contains(err.Error(), "public.dns01") || !strings.Contains(err.Error(), "direct") {
		t.Errorf("tunnel: %v", err)
	}
	// Cloudflare on and the host in a managed zone.
	if err := base(append(slices.Clone(direct), "ingress.caddy_image", custom)...); err == nil || !strings.Contains(err.Error(), "cloudflare.enabled") {
		t.Errorf("Cloudflare off: %v", err)
	}
	if err := base(append(slices.Clone(okAll), "public.hostname", "sg.other.org")...); err == nil || !strings.Contains(err.Error(), "cloudflare.zones") {
		t.Errorf("outside the zones: %v", err)
	}
	// The stock Caddy image has no Cloudflare DNS module.
	for _, img := range []string{"caddy:2", "caddy", "caddy:2.8-alpine", "docker.io/library/caddy:2", "library/caddy:2@sha256:abc"} {
		err := base(append(append(slices.Clone(direct), cf...), "ingress.caddy_image", img)...)
		if err == nil || !strings.Contains(err.Error(), "ingress.caddy_image") || !strings.Contains(err.Error(), "Cloudflare DNS module") {
			t.Errorf("image %q: %v", img, err)
		}
	}
	// The challenge has its own token: cloudflare.api_token never stands in.
	noToken := func(kv ...any) error {
		_, err := Build(vals(t, kv...), map[string]bool{"cloudflare.api_token": true})
		return err
	}
	if err := noToken(okAll...); err == nil || !strings.Contains(err.Error(), "public.dns01_token") {
		t.Errorf("no dns01 token: %v", err)
	}
	// Off with the flag left set is allowed (nothing runs).
	if err := base("public.dns01", true); err != nil {
		t.Errorf("off with dns01: %v", err)
	}
}
