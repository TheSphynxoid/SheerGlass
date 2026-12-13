package api

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// netSpec is app name: one service web (placed on node, when set) on the
// app's default network, which pins subnet.
func netSpec(name, node, subnet string) string {
	s := "name: " + name + "\nservices:\n  web:\n    image: nginx:1.27\n"
	if node != "" {
		s += "    placement:\n      node: " + node + "\n"
	}
	return s + "networks:\n  default:\n    ipv4_subnet: " + subnet + "\n"
}

// registerFar registers node far with org's join token: granted to org
// alone. It returns far's id.
func registerFar(t *testing.T, f *fixture, orgID string) string {
	t.Helper()
	ctx := context.Background()
	join, err := CreateJoinToken(ctx, f.st, f.log, orgID, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, join, NodeInfo{Name: "far", Arch: "amd64", Location: "home",
		Availability: "always-on", CPUs: 2, MemoryMB: 4096}, "")
	if err != nil {
		t.Fatal(err)
	}
	return reg.NodeID
}

// wantNothingStored fails unless orgID's app has no spec, fragment or
// deployment.
func wantNothingStored(t *testing.T, f *fixture, orgID, app string) {
	t.Helper()
	ctx := context.Background()
	all := allApps(f.st, orgID)
	if _, _, err := all.LatestSpec(ctx, app); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("%s's spec stored on a refused deploy: %v", app, err)
	}
	if fs, err := appFragments(ctx, all, app); err != nil || len(fs) != 0 {
		t.Errorf("%s's fragments %+v, %v; want none", app, fs, err)
	}
	if ds, err := all.Deployments(ctx, app); err != nil || len(ds) != 0 {
		t.Errorf("%s's deployments %+v, %v; want none", app, ds, err)
	}
}

// wantBoundary fails unless err is a KindConflict with exactly want, naming
// none of forbidden.
func wantBoundary(t *testing.T, what string, err error, want string, forbidden ...string) {
	t.Helper()
	wantKind(t, what, err, KindConflict)
	if err.Error() != want {
		t.Errorf("%s: refusal %q, want %q", what, err, want)
	}
	for _, s := range forbidden {
		if strings.Contains(err.Error(), s) {
			t.Errorf("%s: refusal %q names %q", what, err, s)
		}
	}
}

// Review Focus 2: a subnet pinned over another organisation's network on
// a shared node, or over the box's edge network, is refused before
// anything is stored, naming neither the organisation nor its network.
func TestOverlappingSubnetAcrossOrgsRefused(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	deployAs(t, f, org, "galerie", netSpec("galerie", "", "10.20.0.0/24"), nil)
	dNet := objName(t, f.st, org, "galerie", "default")
	d, err := f.st.Org(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	acmeOwner := OwnerActor(acme.ID, SourceCLI)
	_, g0 := nodeAssignment(t, f, f.nodeID)

	_, err = svc.Deploy(ctx, acmeOwner, "shop", DeployRequest{Spec: netSpec("shop", "", "10.20.0.128/25")})
	wantBoundary(t, "a subnet inside d's network on box", err,
		"network default pins 10.20.0.128/25, which overlaps a network of another organisation on node box",
		"galerie", dNet, "organisation "+d.Slug, "10.20.0.0/24")
	wantNothingStored(t, f, acme.ID, "shop")
	if _, g := nodeAssignment(t, f, f.nodeID); g != g0 {
		t.Errorf("box's generation moved %d -> %d on a refused deploy", g0, g)
	}

	_, err = svc.Deploy(ctx, acmeOwner, "shop", DeployRequest{Spec: netSpec("shop", "", "10.254.254.0/25")})
	wantBoundary(t, "a subnet inside ingress.edge_subnet", err,
		"network default pins 10.254.254.0/25, which overlaps the box's edge network (ingress.edge_subnet)", "organisation "+d.Slug)
	wantNothingStored(t, f, acme.ID, "shop")

	// Apart: another subnet on box, and d's subnet on far, where d has none.
	deployAs(t, f, acme.ID, "shop", netSpec("shop", "", "10.30.0.0/24"), nil)
	registerFar(t, f, acme.ID)
	deployAs(t, f, acme.ID, "worker", netSpec("worker", "far", "10.20.0.0/24"), nil)

	// The other way round: d pinning over acme's network on box.
	_, err = svc.Deploy(ctx, OwnerActor(org, SourceCLI), "blog", DeployRequest{Spec: netSpec("blog", "", "10.30.0.0/16")})
	wantBoundary(t, "d over acme's network on box", err,
		"network default pins 10.30.0.0/16, which overlaps a network of another organisation on node box", "acme", "shop")
	wantNothingStored(t, f, org, "blog")
}

// A deploy of another organisation committed between a deploy's checks and
// its transaction is seen in the transaction: the overlap is refused there.
func TestOverlappingSubnetRecheckedInTx(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	hook := func() {
		svc.beforeDeployTx.Store(nil)
		if _, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "galerie", DeployRequest{Spec: netSpec("galerie", "", "10.20.0.0/24")}); err != nil {
			t.Error(err)
		}
	}
	svc.beforeDeployTx.Store(&hook)
	_, err := svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: netSpec("shop", "", "10.20.0.0/24")})
	svc.beforeDeployTx.Store(nil)
	wantBoundary(t, "the overlap committed meanwhile", err,
		"network default pins 10.20.0.0/24, which overlaps a network of another organisation on node box", "galerie")
	wantNothingStored(t, f, acme.ID, "shop")
}

// P4: outside the default organisation, a host no operator assigned to it
// is refused alike whoever holds it: one d serves, one in d's zone that
// nothing uses, one in no zone at all. A deploy and a domain change alike.
func TestUnassignedHostRefusedAlike(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	// acme's shop, on its assigned shop.acme.test, to change domains of.
	deployAs(t, f, acme.ID, "shop", acmeShopSpec, nil)
	acmeOwner := OwnerActor(acme.ID, SourceCLI)
	d, err := f.st.Org(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	const text = "domain <host> is not assigned to this organisation; an operator assigns it with sheerglass platform hosts assign <host> --to acme"
	for _, host := range []string{"galerie.example.net", "x.example.net", "y.other.test"} {
		want := strings.ReplaceAll(text, "<host>", host)
		_, err := svc.Deploy(ctx, acmeOwner, "site", DeployRequest{Spec: exposedSpec("site", host)})
		wantBoundary(t, "deploy "+host, err, want, d.Slug, "galerie ", "galerie,", "app galerie")
		wantNothingStored(t, f, acme.ID, "site")

		_, err = svc.SetDomain(ctx, acmeOwner, "shop", "web", host, false)
		wantBoundary(t, "domain set "+host, err, want, d.Slug, "app galerie")
		_, err = svc.PlanDomainChange(ctx, acme.ID, "shop", "web", host)
		wantBoundary(t, "domain set --dry-run "+host, err, want, d.Slug, "app galerie")
	}
	// shop kept its domain.
	ovr, err := allApps(f.st, acme.ID).Overrides(ctx, "shop")
	if err != nil || len(ovr) != 0 {
		t.Errorf("acme's shop overrides %+v, %v; want none", ovr, err)
	}
	// Even with Cloudflare off in acme.
	if err := saveAs(t, f, operatorOf(acme.ID), map[string]any{"cloudflare.enabled": false}, false); err != nil {
		t.Fatal(err)
	}
	_, err = svc.Deploy(ctx, acmeOwner, "site", DeployRequest{Spec: exposedSpec("site", "y.other.test")})
	wantBoundary(t, "deploy with Cloudflare off", err, strings.ReplaceAll(text, "<host>", "y.other.test"))

	// An assigned host (here under acme.test's subtree) passes.
	deployAs(t, f, acme.ID, "site", exposedSpec("site", "site.acme.test"), nil)
}

// P5: the default organisation keeps its hosts, but not one another
// organisation's app serves.
func TestDefaultOrgHostServedElsewhereRefused(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	svc := f.srv.Service()
	dOwner := OwnerActor(org, SourceCLI)
	const want = "domain shop.acme.test is served by another organisation"
	_, err := svc.Deploy(ctx, dOwner, "blog", DeployRequest{Spec: exposedSpec("blog", "shop.acme.test")})
	wantBoundary(t, "d's deploy onto acme's host", err, want, "organisation acme", "app shop", acme.ID)
	wantNothingStored(t, f, org, "blog")
	_, err = svc.SetDomain(ctx, dOwner, "shop", "web", "shop.acme.test", false)
	wantBoundary(t, "d's domain set onto acme's host", err, want, "organisation acme", "app shop", acme.ID)

	// d's own hosts are as before: its redeploy, and a host nobody serves.
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	deployAs(t, f, org, "blog", exposedSpec("blog", "blog.example.test"), nil)
}

// One organisation per managed zone: acme cannot list a zone d manages,
// by id or by name; another zone saves.
func TestZoneManagedByOneOrgOnly(t *testing.T) {
	f, acme := twoOrgs(t, false)
	op := operatorOf(acme.ID)
	own := config.ZoneConf{ID: "55555555555555555555555555555555", Name: "acme.test"}
	for _, z := range []config.ZoneConf{
		{ID: zoneIDGalerie, Name: "other.test"},
		{ID: "33333333333333333333333333333333", Name: "example.net"},
	} {
		for _, dry := range []bool{true, false} {
			err := saveAs(t, f, op, map[string]any{"cloudflare.zones": []config.ZoneConf{own, z}}, dry)
			wantBoundary(t, "acme lists d's zone "+z.ID+" "+z.Name, err, "zone "+z.Name+" is managed by another organisation", "default")
		}
	}
	snap, err := f.srv.Service().snapshot(context.Background(), acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Cloudflare.Zones) != 1 || snap.Cloudflare.Zones[0] != own {
		t.Errorf("acme's zones %+v after refusals, want only its own", snap.Cloudflare.Zones)
	}
	other := config.ZoneConf{ID: "44444444444444444444444444444444", Name: "acme.example"}
	if err := saveAs(t, f, op, map[string]any{"cloudflare.zones": []config.ZoneConf{own, other}}, false); err != nil {
		t.Fatalf("another zone: %v", err)
	}
	// d cannot take acme's zone either.
	dZones := []config.ZoneConf{{ID: zoneIDGalerie, Name: "example.net"}, other}
	err = saveAs(t, f, operatorOf(org), map[string]any{"cloudflare.zones": dZones}, false)
	wantBoundary(t, "d lists acme's zone", err, "zone acme.example is managed by another organisation", "acme ")
	// d saving its own zones again is as before.
	if err := saveAs(t, f, operatorOf(org), map[string]any{"cloudflare.zones": []config.ZoneConf{{ID: zoneIDGalerie, Name: "example.net"}}}, false); err != nil {
		t.Errorf("d's own zone: %v", err)
	}
}

// ingress.node and telemetry.node name a node the default organisation is
// granted: the box's platform runs under its grant.
func TestPlatformNodeSettingsNeedDefaultGrant(t *testing.T) {
	f, acme := twoOrgs(t, false)
	registerFar(t, f, acme.ID)
	for _, key := range []string{"ingress.node", "telemetry.node"} {
		err := saveAs(t, f, operatorOf(org), map[string]any{key: "far"}, false)
		wantBoundary(t, key+"=far", err, key+": node far is not granted to the default organisation, whose grant carries the box's platform; "+
			"an operator grants it first with sheerglass platform nodes grant far default")
	}
	// A node not registered yet saves, as before.
	if err := saveAs(t, f, operatorOf(org), map[string]any{"telemetry.node": "later"}, true); err != nil {
		t.Errorf("telemetry.node=later: %v", err)
	}
}

// The revoke of the default organisation's grant reads the platform nodes
// from the settings as stored, in its transaction, not from a snapshot
// that may be behind.
func TestRevokeReadsPlatformNodesInTx(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	farID := registerFar(t, f, acme.ID)
	if err := f.st.GrantNode(ctx, farID, org, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Stored behind the held snapshot's back.
	if _, _, err := f.settings.Commit(ctx, "owner", allApps(f.st, org), map[string]json.RawMessage{"telemetry.node": json.RawMessage(`"far"`)}); err != nil {
		t.Fatal(err)
	}
	err := f.srv.Service().RevokeNodeGrant(ctx, grantOp(), "far", org)
	wantBoundary(t, "revoke of far, the stored telemetry node", err,
		"node far carries the box's platform (telemetry (telemetry.node)); the default organisation keeps its grant there until the setting names another node")
}
