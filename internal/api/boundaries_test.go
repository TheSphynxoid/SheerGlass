package api

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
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
	// The edge subnet is refused on every node: the ingress may move.
	_, err = svc.Deploy(ctx, acmeOwner, "worker", DeployRequest{Spec: netSpec("worker", "far", "10.254.254.0/25")})
	wantBoundary(t, "a subnet inside ingress.edge_subnet on far", err,
		"network default pins 10.254.254.0/25, which overlaps the box's edge network (ingress.edge_subnet)", "organisation "+d.Slug)
	wantNothingStored(t, f, acme.ID, "worker")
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
		_, err = svc.PlanDomainChange(ctx, OwnerActor(acme.ID, "test"), "shop", "web", host)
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

	// An assigned host (here under acme.test's subtree) passes, in any
	// spelling, and its route carries the host in one form.
	deployAs(t, f, acme.ID, "site", exposedSpec("site", "Site.Acme.Test."), nil)
	if _, err := f.srv.Service().PlanDomainChange(ctx, OwnerActor(acme.ID, "test"), "shop", "web", "Other.acme.test."); err != nil {
		t.Errorf("domain set --dry-run Other.acme.test.: %v", err)
	}
	err = f.st.Tx(ctx, func(tx *store.Store) error {
		hs, err := nodeRoutes(ctx, tx, f.srv.Service().systemScope(acme.ID).In(tx), f.nodeID, "shop")
		if err != nil {
			return err
		}
		if len(hs) != 1 || hs[0].route.Domain != "site.acme.test" {
			t.Errorf("acme's site routes %+v, want one on site.acme.test", hs)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// P5: the default organisation keeps its hosts, but not one another
// organisation's app serves.
func TestDefaultOrgHostServedElsewhereRefused(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	svc := f.srv.Service()
	dOwner := OwnerActor(org, SourceCLI)
	// shop.acme.test is assigned to acme (twoOrgs): refused as such (A2b
	// Task 13), naming no organisation.
	want := "domain shop.acme.test is assigned to another organisation by an operator"
	_, err := svc.Deploy(ctx, dOwner, "blog", DeployRequest{Spec: exposedSpec("blog", "shop.acme.test")})
	wantBoundary(t, "d's deploy onto acme's host", err, want, "organisation acme", "app shop", acme.ID)
	wantNothingStored(t, f, org, "blog")
	_, err = svc.SetDomain(ctx, dOwner, "shop", "web", "shop.acme.test", false)
	wantBoundary(t, "d's domain set onto acme's host", err, want, "organisation acme", "app shop", acme.ID)

	// Another spelling of the host is the same host.
	for _, h := range []string{"Shop.Acme.Test", "shop.acme.test.", "SHOP.acme.test."} {
		_, err = svc.Deploy(ctx, dOwner, "blog", DeployRequest{Spec: exposedSpec("blog", h)})
		wantBoundary(t, "d's deploy onto "+h, err, want, "organisation acme", "app shop", acme.ID)
		_, err = svc.SetDomain(ctx, dOwner, "shop", "web", h, false)
		wantBoundary(t, "d's domain set onto "+h, err, want, "organisation acme", "app shop", acme.ID)
	}
	wantNothingStored(t, f, org, "blog")
	// A host acme serves without an assignment (as before v0.16.0): served
	// by another organisation.
	if err := f.st.DeleteHostAssignment(ctx, "acme.test"); err != nil {
		t.Fatal(err)
	}
	want = "domain shop.acme.test is served by another organisation"
	_, err = svc.Deploy(ctx, dOwner, "blog", DeployRequest{Spec: exposedSpec("blog", "Shop.Acme.Test")})
	wantBoundary(t, "d's deploy onto acme's served host", err, want, "organisation acme", "app shop", acme.ID)
	_, err = svc.SetDomain(ctx, dOwner, "shop", "web", "shop.acme.test.", false)
	wantBoundary(t, "d's domain set onto acme's served host", err, want, "organisation acme", "app shop", acme.ID)
	wantNothingStored(t, f, org, "blog")
	// d's own hosts are as before: its redeploy, and a host nobody serves.
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	deployAs(t, f, org, "blog", exposedSpec("blog", "blog.example.test"), nil)
}

// One organisation per managed zone. Outside the default organisation no
// zone is listed (Cloudflare is the default organisation's): any non-empty
// save is refused with one text that says nothing of who manages which
// zone, and an empty one clears old zones. The default organisation is
// refused a zone another organisation still lists.
func TestZoneManagedByOneOrgOnly(t *testing.T) {
	f, acme := twoOrgs(t, false)
	op := operatorOf(acme.ID)
	legacy := acmeLegacyZone // seeded by twoOrgs
	for _, zs := range [][]config.ZoneConf{
		{{ID: zoneIDGalerie, Name: "example.net"}},                      // d's
		{{ID: "33333333333333333333333333333333", Name: "nobody.test"}}, // nobody's
		{legacy}, // acme's own, as before
	} {
		for _, dry := range []bool{true, false} {
			err := saveAs(t, f, op, map[string]any{"cloudflare.zones": zs}, dry)
			wantKind(t, "acme lists "+zs[0].Name, err, KindInvalid)
			if err.Error() != zonesOutsideDefault {
				t.Errorf("acme lists %s: refusal %q, want %q", zs[0].Name, err, zonesOutsideDefault)
			}
		}
	}
	// The default organisation cannot take a zone acme still lists.
	// (acme.test stays listed: it holds the hosts assigned to acme.)
	box := config.ZoneConf{ID: zoneIDAcme, Name: "acme.test"}
	dZones := []config.ZoneConf{{ID: zoneIDGalerie, Name: "example.net"}, box, legacy}
	err := saveAs(t, f, operatorOf(org), map[string]any{"cloudflare.zones": dZones}, false)
	wantBoundary(t, "d lists acme's zone", err, "zone acme-own.test is managed by another organisation")
	// acme clears its zones; then d may list the zone.
	if err := saveAs(t, f, op, map[string]any{"cloudflare.zones": []config.ZoneConf{}}, false); err != nil {
		t.Fatalf("acme clears its zones: %v", err)
	}
	if err := saveAs(t, f, operatorOf(org), map[string]any{"cloudflare.zones": dZones}, false); err != nil {
		t.Errorf("d lists acme-own.test once acme cleared it: %v", err)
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
}

// A platform node name saved before any node has it takes effect only once
// a node of that name is granted to the default organisation: a node of
// that name registered under another organisation's join token gets none
// of the box's platform, its tunnel token or its log collector.
func TestPlatformNodeNameRegisteredElsewhere(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	tok, err := f.vault.Resolve(ctx, allApps(f.st, org), ingress.PlatformApp, ingress.TunnelTokenSecret)
	if err != nil || tok == "" {
		t.Fatalf("no tunnel token after d's deploy: %q, %v", tok, err)
	}
	for _, key := range []string{"telemetry.node", "ingress.node"} {
		if err := saveAs(t, f, operatorOf(org), map[string]any{key: "later"}, false); err != nil {
			t.Fatalf("%s=later: %v", key, err)
		}
	}
	join, err := CreateJoinToken(ctx, f.st, f.log, acme.ID, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, join, NodeInfo{Name: "later", Arch: "amd64", Location: "home",
		Availability: "always-on", CPUs: 2, MemoryMB: 4096}, "")
	if err != nil {
		t.Fatal(err)
	}
	// acme's app on later, and every node recomposed.
	deployAs(t, f, acme.ID, "worker", "name: worker\nservices:\n  job:\n    image: busybox:1\n", nil)
	if _, err := f.srv.Service().RecomposeStale(ctx, org); err != nil {
		t.Fatal(err)
	}
	later, _ := nodeAssignment(t, f, reg.NodeID)
	if _, ok := container(later, objName(t, f.st, acme.ID, "worker", "job")); !ok {
		t.Fatalf("later's assignment %v lacks acme's worker", containerNames(later))
	}
	for _, n := range []string{ingress.CaddyName, ingress.CloudflaredName, telemetry.OtelName} {
		if _, ok := container(later, n); ok {
			t.Errorf("%s on later, a node of acme's", n)
		}
	}
	b, err := json.Marshal(later)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), tok) {
		t.Error("later's assignment carries the box's tunnel token")
	}
}

// Two organisations racing onto one host: the one that commits first
// keeps it, the other is refused in its transaction.
func TestHostRaceRefusedInTx(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{
		"domain": "acme.test", "registry": "ghcr.io/acme"}), false); err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, f.nodeID, acme.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.st.PutHostAssignment(ctx, store.HostAssignment{Host: "Race.Example.test.", Org: acme.ID, CreatedAt: time.Now(), CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	// In acme's window the host is unassigned, d takes it, and it is
	// assigned to acme again (d cannot take an assigned host).
	hook := func() {
		svc.beforeDeployTx.Store(nil)
		if err := f.st.DeleteHostAssignment(ctx, "race.example.test"); err != nil {
			t.Error(err)
		}
		if _, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "blog", DeployRequest{Spec: exposedSpec("blog", "race.example.test")}); err != nil {
			t.Error(err)
		}
		if err := f.st.PutHostAssignment(ctx, store.HostAssignment{Host: "race.example.test", Org: acme.ID, CreatedAt: time.Now(), CreatedBy: "test"}); err != nil {
			t.Error(err)
		}
	}
	svc.beforeDeployTx.Store(&hook)
	_, err = svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "site", DeployRequest{Spec: exposedSpec("site", "RACE.example.test")})
	svc.beforeDeployTx.Store(nil)
	wantBoundary(t, "acme's deploy after d took the host", err, "domain race.example.test is served by another organisation", "blog", "default")
	wantNothingStored(t, f, acme.ID, "site")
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
