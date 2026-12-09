package api

import (
	"context"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// exposedSpec is app name: one web service exposed at domain.
func exposedSpec(name, domain string) string {
	return `name: ` + name + `
services:
  web:
    image: nginx:1.27
    expose:
      port: 8080
      domain: ` + domain + `
`
}

// rollingBox is the fixture's node, with ingress (Cloudflare) and telemetry
// on, running two exposed apps, its agent able to roll; it returns the
// stored generation.
func rollingBox(t *testing.T) (*fixture, int64) {
	t.Helper()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Cloudflare = newFakeCloudflare()
		withTelemetry(telemetryConf)(o)
	})
	f.keyNode(t)
	ctx := context.Background()
	for _, app := range []string{"shop", "blog"} {
		if _, err := f.owner.Deploy(ctx, app, exposedSpec(app, app+".example.test"), nil); err != nil {
			t.Fatal(err)
		}
		markDone(t, f, app)
	}
	_, g := f.storedBody(t)
	a := rollOn(t, f, g)
	for _, n := range []string{ingress.CaddyName, ingress.CloudflaredName, "sg-shop-web", "sg-blog-web"} {
		if _, ok := container(a, n); !ok {
			t.Fatalf("no %s in %v", n, containerNames(a))
		}
	}
	return f, a.Generation
}

// The design's rule, server side: an upgrade that changes how containers
// are built (a new build version) changes no container and moves no config
// hash; the change waits for each app's next deploy.
func TestUpgradeKeepsEveryHash(t *testing.T) {
	f, _ := rollingBox(t)
	before := configHashes(storedPlain(t, f))
	old := resolve.BuildVersion
	resolve.BuildVersion = 2
	t.Cleanup(func() { resolve.BuildVersion = old })

	es, err := f.srv.service.RecomposeStale(context.Background(), org)
	if err != nil {
		t.Fatal(err)
	}
	// The new build version is stamped, so the node's assignment is raised
	// once (docs/follow-ups.md); nothing in it changes a container.
	if len(es) != 1 {
		t.Errorf("%d effects, want the rolling node's one: %+v", len(es), es)
	}
	for _, c := range storedPlain(t, f).Containers {
		if c.BuildVersion != 2 || c.Labels[resolve.LabelBuildVersion] != "2" {
			t.Errorf("%s: build version %d, label %q after the recompose", c.Name, c.BuildVersion, c.Labels[resolve.LabelBuildVersion])
		}
	}
	for _, e := range es {
		if len(e.Recreated)+len(e.Started)+len(e.Removed)+len(e.Updated) != 0 {
			t.Errorf("an upgrade changes containers: %+v", e)
		}
	}
	if got := configHashes(storedPlain(t, f)); !maps.Equal(got, before) {
		t.Errorf("config hashes moved on an upgrade: %v -> %v", before, got)
	}
}

// A new exposed app on its own network adds that network to the box's
// Caddy without moving its config hash: Caddy joins it live.
func TestNewExposedAppKeepsCaddyHash(t *testing.T) {
	f, g := rollingBox(t)
	caddy0, _ := container(storedPlain(t, f), ingress.CaddyName)
	if _, err := f.owner.Deploy(context.Background(), "news", exposedSpec("news", "news.example.test"), nil); err != nil {
		t.Fatal(err)
	}
	a := rollOn(t, f, g)
	caddy, ok := container(a, ingress.CaddyName)
	if !ok {
		t.Fatalf("no %s in %v", ingress.CaddyName, containerNames(a))
	}
	if caddy.ConfigHash != caddy0.ConfigHash {
		t.Errorf("caddy's config hash moved: %q -> %q", caddy0.ConfigHash, caddy.ConfigHash)
	}
	if !slices.Contains(caddy.Networks, "sg-news-default") || slices.Contains(caddy0.Networks, "sg-news-default") {
		t.Errorf("caddy's networks %v, were %v", caddy.Networks, caddy0.Networks)
	}
}
