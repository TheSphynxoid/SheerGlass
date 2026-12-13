package api

import (
	"context"
	"maps"
	"slices"
	"strconv"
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
	for _, n := range []string{ingress.CaddyName, ingress.CloudflaredName, objName(t, f.st, org, "shop", "web"), objName(t, f.st, org, "blog", "web")} {
		if _, ok := container(a, n); !ok {
			t.Fatalf("no %s in %v", n, containerNames(a))
		}
	}
	return f, a.Generation
}

// The design's rule, server side: an upgrade that changes how containers
// are built (a new build version) changes no container, moves no config
// hash and restamps nothing, even for containers kept across earlier
// deploys; the change waits for each app's next deploy, and reaches only
// that app's containers.
func TestUpgradeKeepsEveryHash(t *testing.T) {
	f, _ := rollingBox(t)
	ctx := context.Background()
	// Deploy A, then B, with the node rolling: B's deploy is no deploy of
	// A's containers.
	for _, app := range []string{"shop", "blog"} {
		if _, err := f.owner.Deploy(ctx, app, exposedSpec(app, app+".example.test"), nil); err != nil {
			t.Fatal(err)
		}
		markDone(t, f, app)
	}
	stored := storedPlain(t, f)
	before := configHashes(stored)
	for _, c := range stored.Containers {
		if c.BuildVersion != 1 || c.Labels[resolve.LabelBuildVersion] != "1" {
			t.Errorf("%s: build version %d, label %q before the upgrade", c.Name, c.BuildVersion, c.Labels[resolve.LabelBuildVersion])
		}
	}
	old := resolve.BuildVersion
	resolve.BuildVersion = 2
	t.Cleanup(func() { resolve.BuildVersion = old })

	es, err := f.srv.service.RecomposeStale(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 0 {
		t.Errorf("an upgrade raised %d nodes, want none: %+v", len(es), es)
	}
	for _, c := range storedPlain(t, f).Containers {
		if c.BuildVersion != 1 || c.Labels[resolve.LabelBuildVersion] != "1" {
			t.Errorf("%s: build version %d, label %q after the recompose, want 1 kept", c.Name, c.BuildVersion, c.Labels[resolve.LabelBuildVersion])
		}
	}
	if got := configHashes(storedPlain(t, f)); !maps.Equal(got, before) {
		t.Errorf("config hashes moved on an upgrade: %v -> %v", before, got)
	}

	// The next deploy of A stamps the new build on A's containers alone.
	if _, err := f.owner.Deploy(ctx, "shop", exposedSpec("shop", "shop.example.test"), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "shop")
	for _, c := range storedPlain(t, f).Containers {
		want := 1
		if c.Labels[resolve.LabelApp] == "shop" {
			want = 2
		}
		if c.BuildVersion != want || c.Labels[resolve.LabelBuildVersion] != strconv.Itoa(want) {
			t.Errorf("%s: build version %d, label %q after shop's deploy, want %d", c.Name, c.BuildVersion, c.Labels[resolve.LabelBuildVersion], want)
		}
	}
	if _, ok := container(storedPlain(t, f), objName(t, f.st, org, "shop", "web")); !ok {
		t.Fatalf("no sg-shop-web in %v", containerNames(storedPlain(t, f)))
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
	if !slices.Contains(caddy.Networks, objName(t, f.st, org, "news", "default")) || slices.Contains(caddy0.Networks, objName(t, f.st, org, "news", "default")) {
		t.Errorf("caddy's networks %v, were %v", caddy.Networks, caddy0.Networks)
	}
}
