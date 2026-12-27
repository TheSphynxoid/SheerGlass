package ui

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// Turning direct mode off in the web UI is a chosen stop, as through the
// API and the CLI: the preview names each app domain the box serves
// itself and asks for the stop to be confirmed; a save without the
// confirmation is refused and changes nothing. The confirmation is bound
// to the domains the preview showed: one the box began serving since is
// refused, named, and a new preview's confirmation saves.
func TestSettingsDirectOffNeedsTheStopConfirmed(t *testing.T) {
	ctx := context.Background()
	box := netip.MustParseAddr("203.0.113.10")
	var blogAtBox atomic.Bool
	f := newUIFixtureUI(t, func(o *api.Options) {
		ss := settings.NewStore(o.Vault, o.Audit)
		o.Settings = settings.NewHolder(fixtureOrg, settingsLoad(ss, o.Store))
		o.SettingsStore = ss
		o.PublicListen = "10.254.254.1:7701"
		o.DirectLookup = func(_ context.Context, network, host string) ([]netip.Addr, error) {
			if network == "ip4" && (host == "panel.example.com" || host == "shop.example.com" || host == "blog.example.com" && blogAtBox.Load()) {
				return []netip.Addr{box}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		o.DirectCert = func(context.Context, string) error { return nil }
	}, nil)
	f.client = f.signIn(t)
	op := api.OwnerActor(fixtureOrg, api.SourceUI)
	op.Operator = true
	save := func(values map[string]any) {
		t.Helper()
		raw := map[string]json.RawMessage{}
		for k, v := range values {
			b, _ := json.Marshal(v)
			raw[k] = b
		}
		if _, err := f.svc.SaveSettings(ctx, op, api.SettingsRequest{Values: raw}, false); err != nil {
			t.Fatalf("save %v: %v", values, err)
		}
	}
	join, err := api.CreateJoinToken(ctx, f.st, f.log, fixtureOrg, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := api.NewClient(f.hs.URL, "").Register(ctx, join, api.NodeInfo{
		Name: "box", Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 4, MemoryMB: 8192,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	save(map[string]any{"domain": "example.com"})
	save(map[string]any{"registry": "ghcr.io/example"})
	save(map[string]any{"ingress.node": "box"})
	if err := api.NewClient(f.hs.URL, reg.NodeToken).Report(ctx, reg.NodeID, api.Report{EdgeGateway: "10.254.254.1"}); err != nil {
		t.Fatal(err)
	}
	save(map[string]any{"public.mode": "direct", "public.hostname": "panel.example.com"})
	spec := "name: shop\nservices:\n  web:\n    image: nginx:1.27\n    expose:\n      port: 8080\n      domain: shop.example.com\n"
	if _, err := f.svc.Deploy(ctx, op, "shop", api.DeployRequest{Spec: spec}); err != nil {
		t.Fatalf("deploy shop: %v", err)
	}
	mode := func() string {
		t.Helper()
		v, err := f.svc.Setting(ctx, op, "public.mode")
		if err != nil {
			t.Fatal(err)
		}
		return string(v.Value)
	}
	htmx := map[string]string{"HX-Request": "true", "X-CSRF-Token": f.csrf()}
	stopField := regexp.MustCompile(`name="stop" value="([^"]+)"`)
	// form is the save the preview's confirmation posts: its stop fields,
	// and accept_stop when the box is ticked.
	form := func(preview string, accept bool) url.Values {
		v := url.Values{"csrf": {f.csrf()}, "v.public.mode": {"off"}}
		for _, m := range stopField.FindAllStringSubmatch(preview, -1) {
			v.Add("stop", m[1])
		}
		if accept {
			v.Set("accept_stop", "1")
		}
		return v
	}
	preview := func() string {
		t.Helper()
		res := f.postForm(t, f.client, "/settings/public/preview", f.origin(), url.Values{"csrf": {f.csrf()}, "v.public.mode": {"off"}}, htmx)
		b := body(t, res)
		if res.StatusCode != http.StatusOK || !strings.Contains(b, "shop.example.com") || !strings.Contains(b, `name="accept_stop"`) {
			t.Fatalf("preview: status %d, body %.600s; want shop named and the stop to confirm", res.StatusCode, b)
		}
		return b
	}
	shown := preview()
	if got := stopField.FindAllStringSubmatch(shown, -1); len(got) != 1 || got[0][1] != "shop.example.com" {
		t.Errorf("the preview carries the stops %q, want shop alone", got)
	}
	res := f.postForm(t, f.client, "/settings/public", f.origin(), form(shown, false), htmx)
	if b := body(t, res); !strings.Contains(b, "accept_stop") && !strings.Contains(b, "confirm the stop") {
		t.Errorf("a save without the confirmation: status %d, body %.600s; want it refused", res.StatusCode, b)
	}
	if m := mode(); m != `"direct"` {
		t.Fatalf("the refused save changed public.mode to %s", m)
	}
	// blog begins to be served after the preview.
	blogAtBox.Store(true)
	blog := "name: blog\nservices:\n  web:\n    image: nginx:1.27\n    expose:\n      port: 8080\n      domain: blog.example.com\n"
	if _, err := f.svc.Deploy(ctx, op, "blog", api.DeployRequest{Spec: blog}); err != nil {
		t.Fatalf("deploy blog: %v", err)
	}
	res = f.postForm(t, f.client, "/settings/public", f.origin(), form(shown, true), htmx)
	if b := body(t, res); !strings.Contains(b, "blog.example.com") {
		t.Errorf("a save confirming the old preview after blog began: status %d, body %.600s; want refused naming blog", res.StatusCode, b)
	}
	if m := mode(); m != `"direct"` {
		t.Fatalf("a save confirming the old preview changed public.mode to %s", m)
	}
	res = f.postForm(t, f.client, "/settings/public", f.origin(), form(preview(), true), htmx)
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "blog.example.com") || !strings.Contains(b, "shop.example.com") {
		t.Errorf("a confirmed save: status %d, body %.600s; want saved, naming what stopped", res.StatusCode, b)
	}
	if m := mode(); m != `"off"` {
		t.Errorf("public.mode = %s after the confirmed save", m)
	}
}
