package api

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/data"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// prefixOf is org's prefix.
func prefixOf(t *testing.T, st *store.Store, org string) string {
	t.Helper()
	o, err := st.Org(context.Background(), org)
	if err != nil {
		t.Fatal(err)
	}
	if o.Prefix == "" {
		t.Fatalf("org %s has no prefix", org)
	}
	return o.Prefix
}

// objName is the name a new object rest of app gets in org.
func objName(t *testing.T, st *store.Store, org, app, rest string) string {
	t.Helper()
	return names.Object(prefixOf(t, st, org), app, rest)
}

// appPrefix is the start of every new object name of app in org:
// "sg-<prefix>-<app>-".
func appPrefix(t *testing.T, st *store.Store, org, app string) string {
	t.Helper()
	return names.Object(prefixOf(t, st, org), app, "")
}

// objectRows are org's objects rows: "app kind ref name origin".
func objectRows(t *testing.T, st *store.Store, org string) []string {
	t.Helper()
	rows, err := store.Unscoped(st, "test").QueryContext(context.Background(),
		`SELECT a.name, o.kind, o.ref, o.name, o.origin FROM objects o JOIN apps a ON a.id=o.app_id
		WHERE o.org_id=? ORDER BY a.name, o.kind, o.ref`, org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var app, kind, ref, name, origin string
		if err := rows.Scan(&app, &kind, &ref, &name, &origin); err != nil {
			t.Fatal(err)
		}
		out = append(out, strings.Join([]string{app, kind, ref, name, origin}, " "))
	}
	return out
}

// storedFragment is app's stored fragment on the fixture's node.
func storedFragment(t *testing.T, f *fixture, app string) *model.Assignment {
	t.Helper()
	frags, err := appFragments(context.Background(), allApps(f.st, org), app)
	if err != nil || len(frags) != 1 {
		t.Fatalf("fragments of %s: %v, %v", app, frags, err)
	}
	var a model.Assignment
	if err := json.Unmarshal([]byte(frags[0].fragment), &a); err != nil {
		t.Fatal(err)
	}
	return &a
}

// fragmentNames are every container, volume and network name of a.
func fragmentNames(a *model.Assignment) []string {
	var out []string
	for _, c := range a.Containers {
		out = append(out, "container "+c.Name)
	}
	for _, v := range a.Volumes {
		out = append(out, "volume "+v.Name)
	}
	for _, n := range a.Networks {
		out = append(out, "network "+n.Name)
	}
	slices.Sort(out)
	return out
}

// TestNewAppsArePrefixed: a new app's objects are named with its
// organisation's prefix, and the deploy records each of them.
func TestNewAppsArePrefixed(t *testing.T) {
	f := newFixture(t, time.Second)
	if _, err := f.owner.Deploy(context.Background(), "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	p := appPrefix(t, f.st, org, "shop")
	a := storedFragment(t, f, "shop")
	if got, want := fragmentNames(a), []string{"container " + p + "web", "network " + p + "default"}; !slices.Equal(got, want) {
		t.Errorf("shop's objects = %v, want %v", got, want)
	}
	if got, want := objectRows(t, f.st, org), []string{
		"shop container web " + p + "web deploy",
		"shop network default " + p + "default deploy",
	}; !slices.Equal(got, want) {
		t.Errorf("objects = %v, want %v", got, want)
	}
	// A redeploy keeps the names and records nothing more.
	if _, err := f.owner.Deploy(context.Background(), "shop", shopSpec, nil); err != nil {
		t.Fatal(err)
	}
	if got := fragmentNames(storedFragment(t, f, "shop")); !slices.Equal(got, fragmentNames(a)) {
		t.Errorf("after a redeploy = %v, want %v", got, fragmentNames(a))
	}
	if got := objectRows(t, f.st, org); len(got) != 2 {
		t.Errorf("objects after a redeploy = %v", got)
	}
}

// TestNewNameTakenIsRefused: a new app's name that another app of the
// organisation already holds (app a's b-c and app a-b's c are both
// sg-<prefix>-a-b-c) refuses the deploy before anything is stored.
func TestNewNameTakenIsRefused(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "a", volumeApp("a", "b-c"), nil); err != nil {
		t.Fatal(err)
	}
	_, err := f.owner.Deploy(ctx, "a-b", volumeApp("a-b", "c"), nil)
	wantStatus(t, err, 400)
	if err == nil || !strings.Contains(err.Error(), `volume "c" is already another app's`) || strings.Contains(err.Error(), `app a `) {
		t.Errorf("refusal = %v", err)
	}
	if _, _, err := allApps(f.st, org).LatestSpec(ctx, "a-b"); err == nil {
		t.Error("the refused deploy stored a-b's spec")
	}
}

// volumeApp is app with a web service mounting the volume resource vol,
// capped at 1GB.
func volumeApp(app, vol string) string {
	return "name: " + app + `
services:
  web:
    image: nginx:1.27
    mounts:
      /data: ` + vol + `
resources:
  ` + vol + `:
    volume:
      size: 1GB
`
}

// v015Driver is the fixture's data driver as it was before v0.16.0 when
// old is set: the postgres outputs name the resource's container.
type v015Driver struct {
	fakeDriver
	old *atomic.Bool
}

func (d v015Driver) Outputs(ctx context.Context, nm *names.Table, id store.DataIdentity, org, app, name string, r spec.Resource) (map[string]data.Output, error) {
	outs, err := d.fakeDriver.Outputs(ctx, nm, id, org, app, name, r)
	if err != nil || !d.old.Load() {
		return outs, err
	}
	c := nm.Name(names.Container, name)
	u := outs["url"]
	u.Value = strings.Replace(u.Value, "@"+name+":", "@"+c+":", 1)
	outs["url"], outs["host"] = u, data.Output{Value: c}
	return outs, nil
}

// TestExistingNamesKept: galerie as v0.15 deployed it (legacy names, the
// postgres outputs naming the db container) and as migration 0021 left it
// (each name recorded, the app legacy). Redeployed unchanged, every
// object keeps its recorded name; db's config and deploy hashes stay;
// only the env values fed by db's url move, from the container's name to
// its alias, and only the containers using them change.
func TestExistingNamesKept(t *testing.T) {
	old := &atomic.Bool{}
	old.Store(true)
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.Data = v015Driver{old: old} })
	ctx := context.Background()
	db := store.Unscoped(f.st, "test")
	// Before v0.16.0 every name was sg-<app>-<rest>.
	if _, err := db.ExecContext(ctx, `INSERT INTO apps(id, org_id, name, created_at, names, data_org, data_name) VALUES('id-galerie', ?, 'galerie', 1, 'legacy', ?, 'galerie')`, org, org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	before := storedFragment(t, f, "galerie")
	if c, ok := container(before, "sg-galerie-api"); !ok || !strings.Contains(c.Env["DATABASE_URL"], "@sg-galerie-db:5432") {
		t.Fatalf("the v0.15 fixture: api %+v", c.Env)
	}
	// Migration 0021: every name the fragment holds, recorded.
	for _, n := range fragmentNames(before) {
		kind, name, _ := strings.Cut(n, " ")
		ref, ok := names.LegacyRef("galerie", name)
		if !ok {
			t.Fatalf("fixture name %s", name)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO objects(org_id, app_id, kind, ref, name, origin, created_at)
			VALUES(?, 'id-galerie', ?, ?, ?, 'migration', 1)`, org, kind, ref, name); err != nil {
			t.Fatal(err)
		}
	}
	recorded := objectRows(t, f.st, org)

	old.Store(false) // v0.16.0
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	after := storedFragment(t, f, "galerie")
	if got, want := fragmentNames(after), fragmentNames(before); !slices.Equal(got, want) {
		t.Errorf("names after the redeploy = %v, want the recorded %v", got, want)
	}
	if got := objectRows(t, f.st, org); !slices.Equal(got, recorded) {
		t.Errorf("objects after the redeploy = %v, want %v", got, recorded)
	}
	for _, b := range before.Containers {
		a, ok := container(after, b.Name)
		if !ok {
			t.Errorf("%s is gone", b.Name)
			continue
		}
		var changed []string
		for _, k := range slices.Sorted(maps.Keys(b.Env)) {
			if a.Env[k] != b.Env[k] {
				changed = append(changed, k)
			}
		}
		if len(a.Env) != len(b.Env) {
			t.Errorf("%s: env names %v, were %v", b.Name, slices.Sorted(maps.Keys(a.Env)), slices.Sorted(maps.Keys(b.Env)))
		}
		switch b.Name {
		case "sg-galerie-api":
			if !slices.Equal(changed, []string{"DATABASE_URL"}) {
				t.Errorf("api: changed env %v, want DATABASE_URL alone", changed)
			}
			if want := strings.Replace(b.Env["DATABASE_URL"], "@sg-galerie-db:", "@db:", 1); a.Env["DATABASE_URL"] != want {
				t.Error("api: DATABASE_URL is not the old one with the alias for the container's name")
			}
		default:
			if len(changed) != 0 || a.ConfigHash != b.ConfigHash {
				t.Errorf("%s: changed env %v, config hash moved %v", b.Name, changed, a.ConfigHash != b.ConfigHash)
			}
		}
	}
	bdb, _ := container(before, "sg-galerie-db")
	adb, _ := container(after, "sg-galerie-db")
	bh, err1 := resolve.DeployHash(bdb)
	ah, err2 := resolve.DeployHash(adb)
	if err1 != nil || err2 != nil || ah != bh || adb.ConfigHash != bdb.ConfigHash || adb.ConfigHash == "" {
		t.Errorf("db: deploy hash %v (%v %v), config hash %q, was %q", ah == bh, err1, err2, adb.ConfigHash, bdb.ConfigHash)
	}
}

// TestLegacyAppWithoutRecordsKeepsLegacyNames: an app marked legacy that
// lost every name in a clash at migration (two organisations each ran a
// shop: the first's names were recorded) keeps the legacy form for every
// object, its runs included, and records nothing. One that lost some of
// them keeps those as its fragments hold them; a new object of it is
// prefixed.
func TestLegacyAppWithoutRecordsKeepsLegacyNames(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	ao, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	db := store.Unscoped(f.st, "test")
	frag := `{"containers":[{"name":"sg-shop-web"},{"name":"sg-shop-worker"}],"networks":[{"name":"sg-shop-default"}]}`
	for _, q := range []string{
		`INSERT INTO apps(id, org_id, name, created_at, names, data_org, data_name) VALUES('id-d-shop', 'default', 'shop', 1, 'legacy', 'default', 'shop'),
			('id-a-shop', 'acme', 'shop', 1, 'legacy', 'acme', 'shop')`,
		`INSERT INTO app_fragments(org_id, app, node_id, fragment, deployment, generation, settled) VALUES
			('default', 'shop', 'n-d', '{"containers":[{"name":"sg-shop-web"}],"networks":[{"name":"sg-shop-default"}]}', 'dep', 1, 1),
			('acme', 'shop', 'n-a', '` + frag + `', 'dep', 1, 1)`,
		`INSERT INTO objects(org_id, app_id, kind, ref, name, origin, created_at) VALUES
			('default', 'id-d-shop', 'container', 'web', 'sg-shop-web', 'migration', 1),
			('default', 'id-d-shop', 'network', 'default', 'sg-shop-default', 'migration', 1)`,
	} {
		if err := storetest.Exec(ctx, f.st, strings.ReplaceAll(q, "'acme'", "'"+ao.ID+"'")); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	acme := allApps(f.st, ao.ID)
	nm, err := svc.appNames(ctx, acme, "shop")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		kind      names.Kind
		ref, want string
	}{
		{names.Container, "web", "sg-shop-web"},
		{names.Container, "worker", "sg-shop-worker"},
		{names.Container, "admin", "sg-shop-admin"}, // new, still legacy
		{names.Network, "default", "sg-shop-default"},
		{names.Volume, "data", "sg-shop-data"},
	} {
		if got := nm.Name(c.kind, c.ref); got != c.want {
			t.Errorf("acme's shop %s %s = %q, want %q", c.kind, c.ref, got, c.want)
		}
	}
	if got := runContainerName(nm, "rn-ab12"); got != "sg-shop_run_ab12" {
		t.Errorf("acme's shop's run = %q", got)
	}
	if m := nm.Made(); len(m) != 0 {
		t.Errorf("acme's shop would record %v", m)
	}

	// The default organisation's shop holds its records; its new objects
	// are prefixed. Once acme's shop holds a record of its own, what it
	// lost in the clash is still read from its fragments.
	dnm, err := svc.appNames(ctx, allApps(f.st, org), "shop")
	if err != nil {
		t.Fatal(err)
	}
	if got := dnm.Name(names.Container, "web"); got != "sg-shop-web" {
		t.Errorf("default's shop web = %q", got)
	}
	if got, want := dnm.Name(names.Container, "admin"), objName(t, f.st, org, "shop", "admin"); got != want {
		t.Errorf("default's shop admin = %q, want %q", got, want)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO objects(org_id, app_id, kind, ref, name, origin, created_at)
		VALUES(?, 'id-a-shop', 'container', 'worker', 'sg-shop-worker', 'migration', 1)`, ao.ID); err != nil {
		t.Fatal(err)
	}
	nm, err = svc.appNames(ctx, acme, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if got := nm.Name(names.Container, "web"); got != "sg-shop-web" {
		t.Errorf("acme's shop web, recorded elsewhere = %q, want its fragment's sg-shop-web", got)
	}
	if got, want := nm.Name(names.Container, "admin"), objName(t, f.st, ao.ID, "shop", "admin"); got != want {
		t.Errorf("acme's shop admin = %q, want %q", got, want)
	}
	if m := nm.Made(); len(m) != 1 || m[0].Ref != "admin" {
		t.Errorf("acme's shop would record %v, want admin alone", m)
	}
}

// TestVolumeUsageByRecordedName: app a's volume b-c and app a-b's volume
// c, in two organisations (in one they could not both be recorded), are
// two volumes: each app's usage, and the full-volume check of its deploy,
// are its own volume's only.
func TestVolumeUsageByRecordedName(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	ao, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.settings.Commit(ctx, "owner", allApps(f.st, ao.ID), map[string]json.RawMessage{
		"domain": json.RawMessage(`"example.org"`), "registry": json.RawMessage(`"ghcr.io/acme"`)}); err != nil {
		t.Fatal(err)
	}
	joinTok, err := CreateJoinToken(ctx, f.st, f.log, ao.ID, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, joinTok, NodeInfo{
		Name: "far", Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 2, MemoryMB: 4096,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	far := testClient(t, f.http.URL, reg.NodeToken)
	acme := OwnerActor(ao.ID, SourceCLI)
	if _, err := f.owner.Deploy(ctx, "a", volumeApp("a", "b-c"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deploy(ctx, acme, "a-b", DeployRequest{Spec: volumeApp("a-b", "c")}); err != nil {
		t.Fatal(err)
	}
	mine, theirs := objName(t, f.st, org, "a", "b-c"), objName(t, f.st, ao.ID, "a-b", "c")
	if mine == theirs {
		t.Fatalf("both volumes are %s", mine)
	}
	report := func(c *Client, node string, v VolumeUsage) {
		t.Helper()
		a, err := c.Assignment(ctx, node, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Report(ctx, node, Report{Generation: a.Generation, Volumes: []VolumeUsage{v}}); err != nil {
			t.Fatal(err)
		}
	}
	report(f.node, f.nodeID, VolumeUsage{Name: mine, UsedBytes: 10, CapBytes: 1_000_000_000})
	report(far, reg.NodeID, VolumeUsage{Name: theirs, UsedBytes: 1_000_000_000, CapBytes: 1_000_000_000})

	vols := func(a Actor, app string) []VolumeStatus {
		t.Helper()
		sc, err := svc.scope(ctx, a, "app.read")
		if err != nil {
			t.Fatal(err)
		}
		vs, err := svc.appVolumes(ctx, sc, app)
		if err != nil {
			t.Fatal(err)
		}
		return vs
	}
	if vs := vols(OwnerActor(org, SourceCLI), "a"); len(vs) != 1 || vs[0].Name != mine || vs[0].UsedBytes != 10 {
		t.Errorf("a's volumes = %+v, want %s at 10 bytes alone", vs, mine)
	}
	if vs := vols(acme, "a-b"); len(vs) != 1 || vs[0].Name != theirs || vs[0].Level != "full" {
		t.Errorf("a-b's volumes = %+v, want %s full alone", vs, theirs)
	}
	// a-b's full volume refuses a-b's next deploy, not a's.
	if _, err := f.owner.Deploy(ctx, "a", volumeApp("a", "b-c"), nil); err != nil {
		t.Errorf("a's redeploy: %v", err)
	}
	if _, err := svc.Deploy(ctx, acme, "a-b", DeployRequest{Spec: volumeApp("a-b", "c")}); err == nil || !strings.Contains(err.Error(), theirs+" is full") {
		t.Errorf("a-b's redeploy with its volume full: %v", err)
	}
}
