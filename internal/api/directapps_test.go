package api

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// directBox is a fixture in direct mode whose default organisation's
// Cloudflare is on or off (cloudflare), its client built from the saved
// settings, so that turning it off takes effect.
func directBox(t *testing.T, cloudflare bool) (*fixture, *fakeCloudflare) {
	t.Helper()
	cf := newFakeCloudflare()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.PublicListen = publicListen
		o.NewCloudflare = func(settings.Cloudflare, string) ingress.Cloudflare { return cf }
		o.Settings["cloudflare.zones"] = []config.ZoneConf{
			{ID: zoneIDExample, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}, {ID: zoneIDGalerie, Name: "example.net"}}
	})
	mustSaveSettings(t, f, map[string]any{"cloudflare.api_token": "cf-t0ken-value"}, false)
	if cloudflare {
		mustSaveSettings(t, f, map[string]any{"cloudflare.enabled": true, "cloudflare.account_id": "0123456789abcdef0123456789abcdef"}, false)
	}
	if _, err := enablePublic(t, f, "direct"); err != nil {
		t.Fatal(err)
	}
	return f, cf
}

const blogSiteSpec = `name: blog
services:
  web:
    image: nginx:1.27
    expose:
      port: 8080
      domain: blog.example.test
`

// directProxyRange is sg-caddypublic's pinned address on the fixture's
// sg-edge, as sg-caddy's trusted proxies name it.
func directProxyRange(t *testing.T) string {
	t.Helper()
	_, pub, err := ingress.ProxyAddresses("10.254.254.0/24")
	if err != nil {
		t.Fatal(err)
	}
	return `"` + pub.String() + `/32"`
}

// publicOf is the stored sg-caddypublic of a and its config.
func publicOf(t *testing.T, a *model.Assignment) (model.Container, string) {
	t.Helper()
	c, ok := container(a, ingress.CaddyPublicName)
	if !ok || len(c.Files) != 1 {
		t.Fatalf("no sg-caddypublic in %v", containerNames(a))
	}
	return c, string(c.Files[0].Content)
}

// Direct mode serves app domains on sg-caddypublic, through sg-caddy, only
// when the tunnel does not carry them: with the default organisation's
// Cloudflare off, every hosted domain; with it on, none (the tunnel
// carries them, as before); in tunnel mode there is no sg-caddypublic and
// sg-caddy trusts no second entry.
func TestDirectAppsOnlyWithoutTheTunnel(t *testing.T) {
	ctx := context.Background()
	t.Run("cloudflare off", func(t *testing.T) {
		f, cf := directBox(t, false)
		for app, sp := range map[string]string{"shop": shopSpec, "blog": blogSiteSpec} {
			if _, err := f.owner.Deploy(ctx, app, sp, nil); err != nil {
				t.Fatal(err)
			}
		}
		a, _ := storedAssignment(t, f)
		_, conf := publicOf(t, a)
		for _, h := range []string{"blog.example.test", "shop.example.test"} {
			if !strings.Contains(conf, `"https://`+h+`{http.request.uri}"`) || strings.Count(conf, `"`+h+`"`) != 3 {
				t.Errorf("sg-caddypublic does not serve %s (a redirect, a route, its SNI, nothing else):\n%s", h, conf)
			}
		}
		if !strings.Contains(conf, `"dial": "sg-caddy:80"`) || !strings.Contains(conf, `"dial": "`+publicListen+`"`) {
			t.Errorf("sg-caddypublic's upstreams:\n%s", conf)
		}
		if i, j := strings.Index(conf, publicHost), strings.Index(conf, "blog.example.test"); i < 0 || j < i {
			t.Errorf("the public hostname's route is not first:\n%s", conf)
		}
		if _, caddy := caddyJSON(t, a); !strings.Contains(caddy, directProxyRange(t)) {
			t.Errorf("sg-caddy does not trust sg-caddypublic:\n%s", caddy)
		}
		if len(cf.cnames) != 0 || len(cf.ingress) != 0 {
			t.Errorf("Cloudflare was written to: %v %v", cf.cnames, cf.ingress)
		}
	})
	t.Run("cloudflare on", func(t *testing.T) {
		f, cf := directBox(t, true)
		if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
			t.Fatal(err)
		}
		a, _ := storedAssignment(t, f)
		if _, conf := publicOf(t, a); strings.Contains(conf, "shop.example.test") || strings.Contains(conf, "sg-caddy:80") {
			t.Errorf("sg-caddypublic serves an app the tunnel carries:\n%s", conf)
		}
		if _, caddy := caddyJSON(t, a); strings.Contains(caddy, directProxyRange(t)) {
			t.Errorf("sg-caddy trusts sg-caddypublic, which hands it nothing:\n%s", caddy)
		}
		if got := cf.ingress["tun-sheerglass-box"]; !slices.Equal(got, []string{"shop.example.test"}) {
			t.Errorf("tunnel hosts = %v", got)
		}
	})
	t.Run("tunnel mode", func(t *testing.T) {
		f, _, _ := publicEntryFixture(t)
		if _, err := enablePublic(t, f, "tunnel"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
			t.Fatal(err)
		}
		a, _ := storedAssignment(t, f)
		if _, ok := container(a, ingress.CaddyPublicName); ok {
			t.Error("sg-caddypublic in tunnel mode")
		}
		if _, caddy := caddyJSON(t, a); strings.Contains(caddy, directProxyRange(t)) {
			t.Errorf("sg-caddy trusts sg-caddypublic in tunnel mode:\n%s", caddy)
		}
	})
}

// Turning the default organisation's Cloudflare off in direct mode moves
// the app domains onto sg-caddypublic at once, and on again takes them
// off; neither recreates sg-caddypublic or sg-caddy: only their Reload
// files change.
func TestDirectAppRoutesRecreateNothing(t *testing.T) {
	ctx := context.Background()
	f, _ := directBox(t, true)
	if _, err := f.owner.Deploy(ctx, "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, _ := storedAssignment(t, f)
	pub0, conf0 := publicOf(t, a)
	caddy0, _ := caddyJSON(t, a)
	for _, on := range []bool{false, true} {
		res := mustSaveSettings(t, f, map[string]any{"cloudflare.enabled": on}, false)
		a, _ := storedAssignment(t, f)
		pub, conf := publicOf(t, a)
		caddy, caddyConf := caddyJSON(t, a)
		if pub.ConfigHash != pub0.ConfigHash || caddy.ConfigHash != caddy0.ConfigHash {
			t.Errorf("cloudflare.enabled=%v: hashes %s %s, want %s %s: a container that serves is recreated",
				on, pub.ConfigHash, caddy.ConfigHash, pub0.ConfigHash, caddy0.ConfigHash)
		}
		if !slices.Equal(pub.Ports, pub0.Ports) || !slices.Equal(pub.Mounts, pub0.Mounts) || !slices.Equal(pub.Networks, pub0.Networks) || pub.MemoryMB != pub0.MemoryMB {
			t.Errorf("cloudflare.enabled=%v: sg-caddypublic changed besides its config: %+v", on, pub)
		}
		served := strings.Contains(conf, `"shop.example.test"`)
		if served == on || strings.Contains(caddyConf, directProxyRange(t)) == on {
			t.Errorf("cloudflare.enabled=%v: sg-caddypublic serves shop: %v, sg-caddy trusts it: %v", on, served, !on)
		}
		if on && conf != conf0 {
			t.Errorf("Cloudflare on again: sg-caddypublic's config is not what it was:\n%s", conf)
		}
		said := effectDirectApps
		if on {
			said = effectDirectNoApps
		}
		if !slices.Contains(res.Effects, said) || !slices.Contains(res.Effects, "No containers change on box.") {
			t.Errorf("cloudflare.enabled=%v: effects = %q, want %q and no container changed", on, res.Effects, said)
		}
	}
}

// A deploy in direct mode whose domain sg-caddypublic serves says to point
// the name at the box, and nothing of Cloudflare; with Cloudflare on it
// says nothing of the kind.
func TestDirectWarnsToPointTheRecord(t *testing.T) {
	ctx := context.Background()
	f, _ := directBox(t, false)
	res, err := f.owner.DeployResult(ctx, "shop", shopSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "point an A (or AAAA) record for shop.example.test at the box; SheerGlass writes none in direct mode"
	if !slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, want) }) {
		t.Errorf("warnings = %q, want %q", res.Warnings, want)
	}
	if slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "Cloudflare is off") }) {
		t.Errorf("warnings = %q: Cloudflare is not what serves the app", res.Warnings)
	}
	g, _ := directBox(t, true)
	res, err = g.owner.DeployResult(ctx, "shop", shopSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "A (or AAAA) record") }) {
		t.Errorf("warnings = %q with Cloudflare on", res.Warnings)
	}
}

// The verifier counts sg-caddypublic as an entry proxy when it hands app
// domains to sg-caddy: its pinned address is never a client's.
func TestDirectHopIsAVerifierProxy(t *testing.T) {
	f, _ := gateBox(t, func(o *fixtureConf) {
		o.Cloudflare = nil
		o.PublicListen = publicListen
		o.Settings["public.mode"] = "direct"
		o.Settings["public.hostname"] = publicHost
	})
	deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	vt := a.Verify
	if vt == nil {
		t.Fatal("no verifier table")
	}
	_, pub, _ := ingress.ProxyAddresses("10.254.254.0/24")
	if !slices.Contains(vt.Proxies, pub.String()) {
		t.Errorf("proxies %v do not hold sg-caddypublic's address %s", vt.Proxies, pub)
	}
	if !slices.Equal(vt.Peers, []string{ingress.CaddyName, ingress.CaddyPublicName}) {
		t.Errorf("peers %v", vt.Peers)
	}
	if _, conf := publicOf(t, a); !strings.Contains(conf, `"gate.example.test"`) {
		t.Errorf("sg-caddypublic does not serve the gated app:\n%s", conf)
	}
}
