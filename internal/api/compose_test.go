package api

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// acmeShopSpec is acme's shop: web exposed on shop.acme.test (a host
// twoOrgs assigns to acme; the test Cloudflare serves only the default
// organisation since A2b Task 11), mounting the volume files.
const acmeShopSpec = `name: shop
services:
  web:
    image: nginx:1.27
    mounts:
      /data: files
    expose:
      port: 8080
      domain: shop.acme.test
resources:
  files:
    volume:
      owner: "1000:1000"
`

// The targets of the two organisations: each has its own off-box target,
// named as its backup.offbox_default, with its own password.
var (
	defaultNAS = config.TargetConf{Name: "nas", Repo: "sftp:nas:/d", PasswordSecret: "NAS_PASSWORD", Offbox: true}
	acmeNAS    = config.TargetConf{Name: "acmenas", Repo: "sftp:acmenas:/a", PasswordSecret: "ACME_NAS_PASSWORD", Offbox: true}
)

const (
	defaultNASPassword = "default-nas-password-canary"
	acmeNASPassword    = "acme-nas-password-canary"
)

// zoneIDAcme is the box's zone acme.test, whose names twoOrgs assigns to
// acme.
const zoneIDAcme = "66666666666666666666666666666666"

// acmeLegacyZone is acme's own zone from before v0.16.0 (in its own
// Cloudflare account), which twoOrgs seeds.
var acmeLegacyZone = config.ZoneConf{ID: "55555555555555555555555555555555", Name: "acme-own.test"}

// twoOrgs is the fixture's box (ingress with Cloudflare, telemetry, the
// default organisation's nas target) with acme, an organisation with its
// own domain, registry and acmenas target. grant says whether box is
// granted to acme.
func twoOrgs(t *testing.T, grant bool) (*fixture, store.Org) {
	t.Helper()
	ctx := context.Background()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Cloudflare = newFakeCloudflare()
		// The box's zones, acme.test among them: the zone of the hosts
		// assigned to acme below, published with the box's Cloudflare.
		o.Settings["cloudflare.zones"] = []config.ZoneConf{
			{ID: zoneIDExample, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}, {ID: zoneIDGalerie, Name: "example.net"},
			{ID: zoneIDAcme, Name: "acme.test"}}
		withTelemetry(telemetryConf)(o)
		o.Settings["backup.targets"] = []config.TargetConf{defaultNAS}
		o.Settings["backup.offbox_default"] = defaultNAS.Name
	})
	if err := f.vault.Set(ctx, allApps(f.st, org), backup.PlatformApp, defaultNAS.PasswordSecret, defaultNASPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.vault.Set(ctx, allApps(f.st, acme.ID), backup.PlatformApp, acmeNAS.PasswordSecret, acmeNASPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{
		"domain": "acme.test", "registry": "ghcr.io/acme"}), false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{
		"backup.targets": []config.TargetConf{acmeNAS}, "backup.offbox_default": acmeNAS.Name}), false); err != nil {
		t.Fatal(err)
	}
	// acme's own zone, as a box upgraded from before v0.16.0 may hold it
	// (a save outside the default organisation lists no zone now).
	zones, err := json.Marshal([]config.ZoneConf{acmeLegacyZone})
	if err != nil {
		t.Fatal(err)
	}
	snap, _, err := f.settings.Commit(ctx, "owner", allApps(f.st, acme.ID), map[string]json.RawMessage{"cloudflare.zones": zones})
	if err != nil {
		t.Fatal(err)
	}
	f.holder.Set(acme.ID, snap)
	// acme serves only hosts assigned to it (A2b Task 10): acme.test and
	// every name under it.
	if err := f.st.PutHostAssignment(ctx, store.HostAssignment{Host: "acme.test", Subtree: true, Org: acme.ID,
		CreatedAt: time.Now(), CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	if grant {
		if err := f.st.GrantNode(ctx, f.nodeID, acme.ID, "test", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	return f, acme
}

// deployAs deploys spec as app in org (its owner, through the service).
func deployAs(t *testing.T, f *fixture, orgID, app, spec string, images map[string]string) DeployResponse {
	t.Helper()
	res, err := f.srv.Service().Deploy(context.Background(), OwnerActor(orgID, SourceCLI), app, DeployRequest{Spec: spec, Images: images})
	if err != nil {
		t.Fatalf("deploy %s in %s: %v", app, orgID, err)
	}
	return res
}

// nodeAssignment is nodeID's stored assignment and generation (none: an
// empty one, 0).
func nodeAssignment(t *testing.T, f *fixture, nodeID string) (*model.Assignment, int64) {
	t.Helper()
	b, g, err := f.st.Assignment(context.Background(), nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return &model.Assignment{}, 0
	}
	if err != nil {
		t.Fatal(err)
	}
	var a model.Assignment
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatal(err)
	}
	return &a, g
}

// countNames counts each name of containers, networks and volumes of a.
func countNames(a *model.Assignment) (cs, ns, vs map[string]int) {
	cs, ns, vs = map[string]int{}, map[string]int{}, map[string]int{}
	for _, c := range a.Containers {
		cs[c.Name]++
	}
	for _, n := range a.Networks {
		ns[n.Name]++
	}
	for _, v := range a.Volumes {
		vs[v.Name]++
	}
	return cs, ns, vs
}

// twoOrgsDeployed is twoOrgs with box granted to acme, the default
// organisation's galerie and shop and acme's shop deployed on box.
func twoOrgsDeployed(t *testing.T) (*fixture, store.Org) {
	t.Helper()
	f, acme := twoOrgs(t, true)
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	deployAs(t, f, acme.ID, "shop", acmeShopSpec, nil)
	return f, acme
}

// A node granted to two organisations carries both organisations' apps,
// the box's platform containers once, and each organisation's backup jobs
// with that organisation's targets alone. Two apps of one name, one in
// each organisation, keep their own containers, networks and volumes.
func TestComposeTwoOrgsOneNode(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	a, _ := nodeAssignment(t, f, f.nodeID)
	cs, ns, vs := countNames(a)

	for _, n := range []string{ingress.CaddyName, ingress.CloudflaredName, telemetry.OtelName} {
		if cs[n] != 1 {
			t.Errorf("%s %d times in %v, want once", n, cs[n], containerNames(a))
		}
	}
	dShop, aShop := objName(t, f.st, org, "shop", "web"), objName(t, f.st, acme.ID, "shop", "web")
	gal := func(rest string) string { return objName(t, f.st, org, "galerie", rest) }
	if dShop == aShop {
		t.Fatalf("both organisations' shop/web are named %s", dShop)
	}
	for _, n := range []string{gal("api"), gal("web"), gal("caddy"), gal("db"), dShop, aShop} {
		if cs[n] != 1 {
			t.Errorf("container %s %d times in %v, want once", n, cs[n], containerNames(a))
		}
	}
	for name, n := range cs {
		if n != 1 {
			t.Errorf("container %s %d times", name, n)
		}
	}
	for name, n := range ns {
		if n != 1 {
			t.Errorf("network %s %d times", name, n)
		}
	}
	for name, n := range vs {
		if n != 1 {
			t.Errorf("volume %s %d times", name, n)
		}
	}
	// Each organisation's shop is on its own network, with its own volume.
	netOf := func(name string) []string {
		c, ok := container(a, name)
		if !ok {
			t.Fatalf("no %s", name)
		}
		return c.Networks
	}
	if slices.ContainsFunc(netOf(aShop), func(n string) bool { return slices.Contains(netOf(dShop), n) && n != ingress.EdgeNetwork }) {
		t.Errorf("the two shops share an app network: %v and %v", netOf(dShop), netOf(aShop))
	}
	aFiles := objName(t, f.st, acme.ID, "shop", "files")
	if vs[aFiles] != 1 {
		t.Errorf("acme's volume %s not in %v", aFiles, vs)
	}
	// Labels say whose each container is.
	for name, want := range map[string]string{dShop: org, aShop: acme.ID, gal("api"): org,
		ingress.CaddyName: org, ingress.CloudflaredName: org, telemetry.OtelName: org} {
		if c, _ := container(a, name); c.Labels[resolve.LabelOrg] != want {
			t.Errorf("%s labelled org %q, want %q", name, c.Labels[resolve.LabelOrg], want)
		}
	}
	// The default organisation's apps come first, then acme's; the box's
	// platform after every app.
	idx := func(n string) int { return slices.Index(containerNames(a), n) }
	if !(idx(gal("db")) < idx(dShop) && idx(dShop) < idx(aShop) && idx(aShop) < idx(ingress.CaddyName)) {
		t.Errorf("container order %v: want the default organisation's apps, then acme's, then the platform", containerNames(a))
	}

	// Backup jobs: each organisation's resources, with its own targets.
	dLocal, err := f.vault.Resolve(ctx, allApps(f.st, org), backup.PlatformApp, backup.LocalPasswordSecret)
	if err != nil {
		t.Fatal(err)
	}
	aLocal, err := f.vault.Resolve(ctx, allApps(f.st, acme.ID), backup.PlatformApp, backup.LocalPasswordSecret)
	if err != nil {
		t.Fatal(err)
	}
	if dLocal == aLocal {
		t.Fatal("the two organisations share a local password")
	}
	var acmeJobs int
	for _, j := range a.Backups {
		var names, pws []string
		for _, tg := range j.Targets {
			names = append(names, tg.Name)
			pws = append(pws, tg.Password)
		}
		switch j.Org {
		case acme.ID:
			acmeJobs++
			if j.App != "shop" || j.Resource != "files" {
				t.Errorf("acme's job %s/%s", j.App, j.Resource)
			}
			if !slices.Equal(names, []string{backup.LocalTarget, acmeNAS.Name}) || !slices.Equal(pws, []string{aLocal, acmeNASPassword}) {
				t.Errorf("acme's job targets %v: want local and acmenas with acme's passwords", names)
			}
		case org:
			if slices.Contains(names, acmeNAS.Name) || slices.Contains(pws, aLocal) || slices.Contains(pws, acmeNASPassword) {
				t.Errorf("the default organisation's job %s/%s carries acme's target %v", j.App, j.Resource, names)
			}
			if !slices.Contains(names, defaultNAS.Name) {
				t.Errorf("the default organisation's job %s/%s targets %v, want nas among them", j.App, j.Resource, names)
			}
		default:
			t.Errorf("job of organisation %q", j.Org)
		}
	}
	if acmeJobs != 1 {
		t.Errorf("acme's jobs: %d, want 1", acmeJobs)
	}

	// The inputs carry each organisation's targets, its default off-box
	// target under defaultOffbox among them (P7).
	in, err := f.srv.Service().nodeInputs(ctx, []string{f.nodeID}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for o, want := range map[string]config.TargetConf{org: defaultNAS, acme.ID: acmeNAS} {
		oi, ok := in.orgs[o]
		if !ok {
			t.Fatalf("no inputs for %s", o)
		}
		if d, ok := oi.targets[defaultOffbox]; !ok || d.Name != want.Name || d.Repo != want.Repo {
			t.Errorf("%s's defaultOffbox target = %+v, %v; want %s", o, d, ok, want.Name)
		}
		if oi.prefix != prefixOf(t, f.st, o) || oi.prefix == "" {
			t.Errorf("%s's prefix %q", o, oi.prefix)
		}
	}
	if in.orgs[acme.ID].targets[defaultOffbox].Password != acmeNASPassword || in.orgs[org].targets[defaultOffbox].Password != defaultNASPassword {
		t.Error("an organisation's defaultOffbox target has another's password")
	}

	// A deploy of one organisation's shop keeps the other's containers.
	before := configHashes(a)
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), map[string]string{"web": "nginx:1.28"})
	after, _ := nodeAssignment(t, f, f.nodeID)
	if c, ok := container(after, aShop); !ok || c.ConfigHash != before[aShop] {
		t.Errorf("acme's shop after the default organisation's deploy: %v (hash moved: %v)", ok, c.ConfigHash != before[aShop])
	}
	mid := configHashes(after)
	deployAs(t, f, acme.ID, "shop", acmeShopSpec, map[string]string{"web": "nginx:1.28"})
	after, _ = nodeAssignment(t, f, f.nodeID)
	for _, n := range []string{dShop, gal("api"), gal("web"), gal("caddy"), gal("db")} {
		if c, ok := container(after, n); !ok || c.ConfigHash != mid[n] {
			t.Errorf("the default organisation's %s after acme's deploy: present %v, hash moved %v", n, ok, c.ConfigHash != mid[n])
		}
	}
}

// The one sg-caddy routes every granted organisation's exposed hosts, each
// to its own container.
func TestCaddySitesAllOrgs(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	a, _ := nodeAssignment(t, f, f.nodeID)
	caddy, ok := container(a, ingress.CaddyName)
	if !ok {
		t.Fatalf("no sg-caddy in %v", containerNames(a))
	}
	var conf string
	for _, file := range caddy.Files {
		conf += string(file.Content)
	}
	aShop, dShop := objName(t, f.st, acme.ID, "shop", "web"), objName(t, f.st, org, "shop", "web")
	for _, want := range []string{"shop.acme.test", "galerie.example.net", "shop.example.test",
		`"` + aShop + `:8080"`, `"` + dShop + `:8080"`, `"` + objName(t, f.st, org, "galerie", "caddy") + `:80"`} {
		if !strings.Contains(conf, want) {
			t.Errorf("sg-caddy's config lacks %s", want)
		}
	}
	// sg-caddy joins acme's shop network to reach it.
	aWeb, _ := container(a, aShop)
	if len(aWeb.Networks) == 0 || !slices.Contains(caddy.Networks, aWeb.Networks[0]) {
		t.Errorf("sg-caddy on %v, acme's shop on %v", caddy.Networks, aWeb.Networks)
	}

	// The routes compose reads carry their organisation.
	err := f.st.Tx(ctx, func(tx *store.Store) error {
		for _, o := range []string{org, acme.ID} {
			hs, err := nodeRoutes(ctx, tx, f.srv.Service().systemScope(o).In(tx), f.nodeID, "")
			if err != nil {
				return err
			}
			if len(hs) == 0 {
				t.Errorf("no routes of %s", o)
			}
			for _, h := range hs {
				if h.org != o {
					t.Errorf("route %s of %s carries org %q", h.route.Domain, o, h.org)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// A recompose of the box keeps every route; nothing changes.
	es, err := f.srv.Service().RecomposeStale(ctx, org)
	if err != nil || len(es) != 0 {
		t.Errorf("recompose after the deploys: %+v, %v; want no change", es, err)
	}
}

// An organisation with no node granted is refused a deploy, with the
// operator's command; one granted only far is placed on far, and nothing
// of it reaches box.
func TestPlacementOnlyOnGrantedNodes(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	_, g0 := nodeAssignment(t, f, f.nodeID)

	_, err := f.srv.Service().Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: acmeShopSpec})
	wantKind(t, "deploy with no node", err, KindConflict)
	const want = "no node is granted to organisation acme; an operator grants one with sheerglass platform nodes grant <node> acme"
	if err == nil || err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
	if _, g := nodeAssignment(t, f, f.nodeID); g != g0 {
		t.Errorf("box's generation moved %d -> %d on a refused deploy", g0, g)
	}
	if _, _, err := allApps(f.st, acme.ID).LatestSpec(ctx, "shop"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("acme's shop spec stored on a refused deploy: %v", err)
	}

	// far, registered with acme's join token, is acme's alone.
	join, err := CreateJoinToken(ctx, f.st, f.log, acme.ID, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, join, NodeInfo{Name: "far", Arch: "amd64", Location: "home", Availability: "always-on", CPUs: 2, MemoryMB: 4096}, "")
	if err != nil {
		t.Fatal(err)
	}
	// acme's worker goes to far, the one node acme is granted.
	res := deployAs(t, f, acme.ID, "worker", "name: worker\nservices:\n  job:\n    image: busybox:1\n", nil)
	frags, err := appFragments(ctx, allApps(f.st, acme.ID), "worker")
	if err != nil || len(frags) != 1 || frags[0].node != reg.NodeID {
		t.Fatalf("acme's worker fragments = %+v, %v; want one on far", frags, err)
	}
	far, _ := nodeAssignment(t, f, reg.NodeID)
	if _, ok := container(far, objName(t, f.st, acme.ID, "worker", "job")); !ok {
		t.Errorf("far's assignment %v lacks acme's worker", containerNames(far))
	}
	box, g := nodeAssignment(t, f, f.nodeID)
	if g != g0 {
		t.Errorf("box's generation moved %d -> %d by acme's deploy %s", g0, g, res.DeploymentID)
	}
	for _, c := range box.Containers {
		if c.Labels[resolve.LabelOrg] == acme.ID {
			t.Errorf("acme's %s on box", c.Name)
		}
	}
	// No platform container goes to far: the box's platform is on box.
	for _, c := range far.Containers {
		if c.Labels[resolve.LabelApp] == resolve.PlatformApp {
			t.Errorf("platform container %s on far", c.Name)
		}
	}
}

// Review Focus 4: a grant revoked between the deploy's placement and its
// transaction refuses the deploy, and nothing is stored.
func TestDeployRechecksGrantInTx(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	before, g0 := nodeAssignment(t, f, f.nodeID)
	hook := func() {
		if err := f.st.RevokeNodeGrant(ctx, f.nodeID, acme.ID); err != nil {
			t.Error(err)
		}
	}
	f.srv.Service().beforeDeployTx.Store(&hook)
	_, err := f.srv.Service().Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: acmeShopSpec})
	f.srv.Service().beforeDeployTx.Store(nil)
	wantKind(t, "deploy after the grant's revoke", err, KindConflict)
	const want = "node box is no longer granted to this organisation; deploy again"
	if err == nil || err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
	after, g := nodeAssignment(t, f, f.nodeID)
	if g != g0 {
		t.Errorf("box's generation %d -> %d", g0, g)
	}
	if !slices.Equal(containerNames(after), containerNames(before)) {
		t.Errorf("box's containers %v -> %v", containerNames(before), containerNames(after))
	}
	acmeAll := allApps(f.st, acme.ID)
	if _, _, err := acmeAll.LatestSpec(ctx, "shop"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("acme's shop spec stored: %v", err)
	}
	if fs, err := appFragments(ctx, acmeAll, "shop"); err != nil || len(fs) != 0 {
		t.Errorf("acme's shop fragments %+v, %v; want none", fs, err)
	}
	if ds, err := acmeAll.Deployments(ctx, "shop"); err != nil || len(ds) != 0 {
		t.Errorf("acme's shop deployments %+v, %v; want none", ds, err)
	}
	if rows := objectRows(t, f.st, acme.ID); len(rows) != 0 {
		t.Errorf("acme's objects recorded: %v", rows)
	}
}

// Composition keeps keepOldNames for a node without rename=1, whichever
// organisations it serves: a pending rename of acme's container on box
// (shared with the default organisation) is sent under its old name.
func TestSharedNodeKeepsOldNamesWithoutRename(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	old := objName(t, f.st, acme.ID, "shop", "web")
	const next = "sg-zz9zz9-shop-web"
	before, _ := nodeAssignment(t, f, f.nodeID)
	web0, _ := container(before, old)
	var raw string
	if err := storetest.Read(t, f.st).QueryRowContext(ctx, `SELECT fragment FROM app_fragments WHERE org_id=? AND app='shop' AND node_id=?`, acme.ID, f.nodeID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var frag model.Assignment
	if err := json.Unmarshal([]byte(raw), &frag); err != nil {
		t.Fatal(err)
	}
	for i := range frag.Containers {
		if c := &frag.Containers[i]; c.Name == old {
			c.PriorName, c.Name = old, next
		}
	}
	b, _ := json.Marshal(frag)
	if err := storetest.Exec(ctx, f.st, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app='shop' AND node_id=?`, string(b), acme.ID, f.nodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	web, ok := container(a, old)
	if !ok {
		t.Fatalf("acme's web not under its old name %s: %v", old, containerNames(a))
	}
	if _, ok := container(a, next); ok {
		t.Errorf("the new name %s reached a node that cannot rename", next)
	}
	if web.PriorName != "" || web.ConfigHash != web0.ConfigHash {
		t.Errorf("acme's web: prior name %q, hash moved %v", web.PriorName, web.ConfigHash != web0.ConfigHash)
	}
	caddy, _ := container(a, ingress.CaddyName)
	for _, file := range caddy.Files {
		if strings.Contains(string(file.Content), next) {
			t.Errorf("sg-caddy dials %s on a node that cannot rename", next)
		}
	}
}

// The box's platform is the default organisation's: another
// organisation's deploy onto its node (rolling, so a platform container
// joins a new app network live, as for any new app) keeps every platform
// container's deployment label and hash; the default organisation's own
// deploy labels them with its deployment, as before A2b.
func TestPlatformKeepsItsDeploymentOnOtherOrgsDeploy(t *testing.T) {
	f, acme := twoOrgs(t, true)
	dep := deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	// The node's agent rolls (set directly: a node granted to two
	// organisations cannot poll before A2b Task 5).
	if _, err := f.st.SetNodeRolling(context.Background(), f.nodeID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.recompose(context.Background(), []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	platform := func(a *model.Assignment) map[string][2]string {
		out := map[string][2]string{}
		for _, c := range a.Containers {
			if c.Labels[resolve.LabelApp] == resolve.PlatformApp {
				out[c.Name] = [2]string{c.Labels[resolve.LabelDeployment], c.ConfigHash}
			}
		}
		for _, n := range a.Networks {
			if n.Labels[resolve.LabelApp] == resolve.PlatformApp {
				out["network "+n.Name] = [2]string{n.Labels[resolve.LabelDeployment], ""}
			}
		}
		return out
	}
	a0, _ := nodeAssignment(t, f, f.nodeID)
	before := platform(a0)
	for _, n := range []string{ingress.CaddyName, ingress.CloudflaredName, telemetry.OtelName} {
		if before[n][0] != dep.DeploymentID {
			t.Fatalf("%s labelled %q after the default organisation's deploy, want %s", n, before[n][0], dep.DeploymentID)
		}
	}
	acmeDep := deployAs(t, f, acme.ID, "shop", acmeShopSpec, nil)
	a1, _ := nodeAssignment(t, f, f.nodeID)
	after := platform(a1)
	if len(after) != len(before) {
		t.Errorf("platform parts %v, were %v", after, before)
	}
	for n, was := range before {
		// sg-otel's config names every app network it receives OTLP on,
		// so acme's new network moves its hash; it keeps its deployment.
		if n == telemetry.OtelName && after[n][0] == was[0] {
			continue
		}
		if after[n] != was {
			t.Errorf("%s after acme's deploy: label, hash %v; were %v", n, after[n], was)
		}
	}
	otel, _ := container(a1, telemetry.OtelName)
	// Read as the collector reads it: YAML quotes an organisation's id that
	// happens to look like a number.
	var conf struct {
		Receivers map[string]struct {
			Protocols map[string]map[string]any
		}
		Processors map[string]struct {
			Attributes []map[string]any
		}
	}
	if len(otel.Files) != 1 {
		t.Fatalf("sg-otel has %d files, want its config alone", len(otel.Files))
	}
	if err := yaml.Unmarshal(otel.Files[0].Content, &conf); err != nil {
		t.Fatal(err)
	}
	for _, n := range a1.Networks {
		if n.Labels[resolve.LabelOrg] != acme.ID {
			continue
		}
		if !slices.Contains(otel.Networks, n.Name) {
			t.Errorf("sg-otel joins %v, not acme's %s", otel.Networks, n.Name)
		}
		if got := conf.Receivers["otlp/"+n.Name].Protocols["http"]["endpoint"]; got != "sg-otel."+n.Name+":4318" {
			t.Errorf("sg-otel receives acme's %s on %v", n.Name, got)
		}
		stamp := conf.Processors["resource/"+n.Name].Attributes
		if !slices.ContainsFunc(stamp, func(a map[string]any) bool { return a["key"] == resolve.LabelOrg && a["value"] == acme.ID }) {
			t.Errorf("sg-otel stamps %v on what arrives on %s, not acme's id %q", stamp, n.Name, acme.ID)
		}
	}
	for _, c := range a1.Containers {
		if c.Labels[resolve.LabelDeployment] == acmeDep.DeploymentID && c.Labels[resolve.LabelOrg] != acme.ID {
			t.Errorf("%s carries acme's deployment", c.Name)
		}
	}
	// A recompose keeps them as well.
	if _, err := f.srv.recompose(context.Background(), []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	a2, _ := nodeAssignment(t, f, f.nodeID)
	for n, was := range before {
		if got := platform(a2)[n]; got[0] != was[0] {
			t.Errorf("%s after a recompose labelled %q, want %q", n, got[0], was[0])
		}
	}
}

// M8: a node granted to another organisation (with its apps there) between
// a deploy's input read and its transaction makes the deploy retry, with
// a text that says nothing of another organisation sharing the node.
func TestDeployRetryTextNamesNoSharing(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	hook := func() {
		f.srv.Service().beforeDeployTx.Store(nil)
		if err := f.st.GrantNode(ctx, f.nodeID, acme.ID, "test", time.Now()); err != nil {
			t.Error(err)
		}
		if err := f.st.Tx(ctx, func(tx *store.Store) error {
			_, err := writeFragments(ctx, allApps(tx, acme.ID), "shop", "dep-acme", map[string]*model.Assignment{f.nodeID: {
				Containers: []model.Container{{Name: "sg-acmepx-shop-web", Image: "nginx:1.27",
					Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: acme.ID, resolve.LabelApp: "shop", resolve.LabelService: "web"}}},
			}})
			return err
		}); err != nil {
			t.Error(err)
		}
	}
	f.srv.Service().beforeDeployTx.Store(&hook)
	_, err := f.srv.Service().Deploy(ctx, OwnerActor(org, SourceCLI), "galerie", DeployRequest{Spec: galerieSpec(t), Images: galerieImages})
	f.srv.Service().beforeDeployTx.Store(nil)
	wantKind(t, "deploy across a grant", err, KindConflict)
	const want = "the composition of a node of app galerie changed while it was deploying; deploy again"
	if err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
}

// A deploy rechecks, inside its transaction, the backup settings of every
// organisation whose apps the composed node carries: acme's Backups save
// between the default organisation's input read and its transaction
// refuses the deploy, and acme's recomposed jobs stand.
func TestDeployRechecksOtherOrgsTargetsInTx(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	deployAs(t, f, acme.ID, "shop", acmeShopSpec, nil)
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	moved := config.TargetConf{Name: acmeNAS.Name, Repo: "sftp:acmenas:/moved", PasswordSecret: acmeNAS.PasswordSecret, Offbox: true}
	hook := func() {
		if _, err := f.srv.Service().SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{
			"backup.targets": []config.TargetConf{moved}}), false); err != nil {
			t.Error(err)
		}
	}
	f.srv.Service().beforeDeployTx.Store(&hook)
	_, err := f.srv.Service().Deploy(ctx, OwnerActor(org, SourceCLI), "galerie", DeployRequest{Spec: galerieSpec(t), Images: galerieImages})
	f.srv.Service().beforeDeployTx.Store(nil)
	wantKind(t, "deploy after acme's Backups save", err, KindConflict)
	// M8: one neutral text, which says nothing of another organisation.
	const want = "the composition of a node of app galerie changed while it was deploying; deploy again"
	if err == nil || err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	var repos []string
	for _, j := range a.Backups {
		if j.Org != acme.ID {
			continue
		}
		for _, tg := range j.Targets {
			repos = append(repos, tg.Repo)
		}
	}
	if !slices.Contains(repos, moved.Repo) || slices.Contains(repos, acmeNAS.Repo) {
		t.Errorf("acme's job repos %v: want its saved target %s, not the old one", repos, moved.Repo)
	}
	// Deployed again, it goes through and keeps acme's save.
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	a, _ = nodeAssignment(t, f, f.nodeID)
	for _, j := range a.Backups {
		for _, tg := range j.Targets {
			if j.Org == acme.ID && tg.Repo == acmeNAS.Repo {
				t.Errorf("acme's job %s/%s back on its old target", j.App, j.Resource)
			}
		}
	}
}
