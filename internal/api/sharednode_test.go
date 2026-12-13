package api

import (
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// What an organisation reads of a shared node: its own containers,
// backups, logs and status, never another organisation's.

// shopDataSpec is a shop whose web mounts the volume data.
const shopDataSpec = `name: shop
services:
  web:
    image: nginx:1.27
    mounts:
      /data: data
resources:
  data:
    volume:
      owner: "1000:1000"
`

// sharedShops is box granted to acme, with the default organisation's
// legacy shop (its names as migration 0021 records them: sg-shop-web,
// sg-shop-default, sg-shop-data) and acme's new shop of the same spec,
// both deployed there.
func sharedShops(t *testing.T) (*fixture, store.Org) {
	t.Helper()
	ctx := context.Background()
	f, acme := twoOrgs(t, true)
	db := store.Unscoped(f.st, "test")
	for _, q := range []string{
		`INSERT INTO apps(id, org_id, name, created_at, names, data_org, data_name) VALUES('id-d-shop', 'default', 'shop', 1, 'legacy', 'default', 'shop')`,
		`INSERT INTO objects(org_id, app_id, kind, ref, name, origin, created_at) VALUES
			('default', 'id-d-shop', 'container', 'web', 'sg-shop-web', 'migration', 1),
			('default', 'id-d-shop', 'network', 'default', 'sg-shop-default', 'migration', 1),
			('default', 'id-d-shop', 'volume', 'data', 'sg-shop-data', 'migration', 1)`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	deployAs(t, f, org, "shop", shopDataSpec, nil)
	deployAs(t, f, acme.ID, "shop", shopDataSpec, nil)
	return f, acme
}

// reportAll has the node report every container of its stored
// assignment running, and extra besides.
func reportAll(t *testing.T, f *fixture, extra ...string) {
	t.Helper()
	a, gen := nodeAssignment(t, f, f.nodeID)
	rep := Report{Generation: gen}
	for _, c := range a.Containers {
		rep.Containers = append(rep.Containers, ContainerState{Name: c.Name, State: StateRunning})
	}
	for _, n := range extra {
		rep.Containers = append(rep.Containers, ContainerState{Name: n, State: StateRunning})
	}
	if err := f.node.Report(context.Background(), f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
}

// reportedNames are the names of the containers a reads.
func reportedNames(t *testing.T, f *fixture, a Actor) []string {
	t.Helper()
	cs, err := f.srv.Service().ReportedContainers(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range cs {
		out = append(out, c.Name)
	}
	return out
}

// TestSameAppNameTwoOrgsOneNode (Review Focus 1): the default
// organisation's legacy shop and acme's new shop on one node each keep
// their own containers, networks, volumes, runs, logs, backups and status,
// and a deploy of one never drops the other's.
func TestSameAppNameTwoOrgsOneNode(t *testing.T) {
	f, acme := sharedShops(t)
	ctx := context.Background()
	svc := f.srv.Service()
	dOwner, aOwner := OwnerActor(org, SourceCLI), OwnerActor(acme.ID, SourceCLI)
	ap := "sg-" + prefixOf(t, f.st, acme.ID) + "-"

	// Names: the default organisation's as recorded, acme's prefixed.
	dWeb, dNet, dVol := "sg-shop-web", "sg-shop-default", "sg-shop-data"
	aWeb, aNet, aVol := objName(t, f.st, acme.ID, "shop", "web"), objName(t, f.st, acme.ID, "shop", "default"), objName(t, f.st, acme.ID, "shop", "data")
	if aWeb != ap+"shop-web" || aNet != ap+"shop-default" || aVol != ap+"shop-data" {
		t.Fatalf("acme's names %s %s %s", aWeb, aNet, aVol)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	cs, ns, vs := countNames(a)
	for _, n := range []string{dWeb, aWeb} {
		if cs[n] != 1 {
			t.Errorf("container %s %d times in %v", n, cs[n], containerNames(a))
		}
	}
	for _, n := range []string{dNet, aNet} {
		if ns[n] != 1 {
			t.Errorf("network %s %d times", n, ns[n])
		}
	}
	for _, n := range []string{dVol, aVol} {
		if vs[n] != 1 {
			t.Errorf("volume %s %d times", n, vs[n])
		}
	}
	dv, _ := volumeOf(a, dVol)
	av, _ := volumeOf(a, aVol)
	if dv.Path != org+"/shop/data" || av.Path != acme.ID+"/shop/data" {
		t.Errorf("volume paths %q and %q, want each under its organisation", dv.Path, av.Path)
	}

	// A redeploy of either keeps the other's containers, unchanged.
	before := configHashes(a)
	deployAs(t, f, org, "shop", shopDataSpec, map[string]string{"web": "nginx:1.28"})
	a, _ = nodeAssignment(t, f, f.nodeID)
	if c, ok := container(a, aWeb); !ok || c.ConfigHash != before[aWeb] {
		t.Errorf("acme's shop after the default organisation's deploy: present %v", ok)
	}
	mid := configHashes(a)
	deployAs(t, f, acme.ID, "shop", shopDataSpec, map[string]string{"web": "nginx:1.28"})
	a, _ = nodeAssignment(t, f, f.nodeID)
	if c, ok := container(a, dWeb); !ok || c.ConfigHash != mid[dWeb] {
		t.Errorf("the default organisation's shop after acme's deploy: present %v", ok)
	}

	// The node reports every container, and one nobody records.
	const stray = "sg-stray-web"
	reportAll(t, f, stray)
	markDoneIn(t, f, org, "shop")
	markDoneIn(t, f, acme.ID, "shop")

	// The default organisation reads its shop and the box's platform.
	got := reportedNames(t, f, dOwner)
	for _, n := range []string{dWeb, ingress.CaddyName, telemetry.OtelName} {
		if !slices.Contains(got, n) {
			t.Errorf("the default organisation's containers %v lack %s", got, n)
		}
	}
	for _, n := range got {
		if strings.HasPrefix(n, ap) || n == stray {
			t.Errorf("the default organisation reads %s", n)
		}
	}
	// acme reads its own shop alone.
	if got := reportedNames(t, f, aOwner); !slices.Equal(got, []string{aWeb}) {
		t.Errorf("acme's containers %v, want only %s", got, aWeb)
	}
	for who, a := range map[string]Actor{"default": dOwner, "acme": aOwner} {
		st, err := svc.AppContainerStates(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		if s := st["shop"]; s.Running != 1 || s.Failed != 0 || s.Unknown {
			t.Errorf("%s's shop states %+v, want its one container running", who, s)
		}
		cs, err := svc.ReportedContainers(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		if who == "acme" && CountContainers(cs) != (ContainerCounts{Running: 1}) {
			t.Errorf("acme's overview counts %+v, want its one container", CountContainers(cs))
		}
		app, err := svc.App(ctx, a, "shop")
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"default": dWeb, "acme": aWeb}[who]
		if len(app.Containers) != 1 || app.Containers[0].Name != want {
			t.Errorf("%s's shop detail containers %+v, want %s", who, app.Containers, want)
		}
	}

	// Status: each organisation's backup of shop/data once, no other
	// organisation's container named.
	for who, c := range map[string]struct {
		a      Actor
		absent []string
	}{
		"default": {dOwner, []string{ap, stray}},
		"acme":    {aOwner, []string{dWeb, ingress.CaddyName, telemetry.OtelName, ingress.CloudflaredName, stray}},
	} {
		st, err := svc.Status(ctx, c.a)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, b := range st.Backups {
			if b.Resource == "shop/data" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s's status has %d backups of shop/data, want its own one: %+v", who, n, st.Backups)
		}
		b, _ := json.Marshal(st)
		for _, s := range c.absent {
			if strings.Contains(string(b), s) {
				t.Errorf("%s's status names %s", who, s)
			}
		}
		bs, err := svc.Backups(ctx, c.a)
		if err != nil || len(bs) != 1 {
			t.Errorf("%s's backups %+v %v, want its shop/data alone", who, bs, err)
		}
	}

	// Each organisation's local backups: its own repository and password.
	repos, pws := map[string]string{}, map[string]string{}
	for _, j := range a.Backups {
		for _, tg := range j.Targets {
			if tg.Name == backup.LocalTarget {
				repos[j.Org], pws[j.Org] = tg.Repo, tg.Password
			}
		}
	}
	if repos[org] != "backups/restic" || repos[acme.ID] != "backups/restic-orgs/"+acme.ID {
		t.Errorf("local repositories %v: want the default organisation's backups/restic, acme's under its id", repos)
	}
	if pws[org] == "" || pws[org] == pws[acme.ID] {
		t.Error("the two organisations' local repositories share a password")
	}

	// Logs: each organisation's read asks the node only for its own
	// containers.
	for who, c := range map[string]struct {
		a    Actor
		want string
	}{"default": {dOwner, dWeb}, "acme": {aOwner, aWeb}} {
		done := make(chan error, 1)
		go func() {
			rc, err := svc.Logs(ctx, c.a, "shop", "", time.Hour, false)
			if err == nil {
				_, err = io.ReadAll(rc)
				rc.Close()
			}
			done <- err
		}()
		r := nextLogs(t, f.node, f.nodeID)
		if r.Org != c.a.Org || len(r.Containers) != 1 || r.Containers[0].Name != c.want {
			t.Errorf("%s's log read %+v, want %s alone", who, r, c.want)
		}
		if err := f.node.RefuseLogs(ctx, f.nodeID, r.ID, "done"); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Errorf("%s's log read: %v", who, err)
		}
	}

	// Runs: each organisation's is named with its own prefix (a run is a
	// new object, so the default organisation's recorded shop names it
	// with its prefix too).
	byID := map[string]string{}
	for _, a := range []Actor{dOwner, aOwner} {
		run, err := svc.StartRun(ctx, a, "shop", RunRequest{Service: "web", Command: []string{"true"}})
		if err != nil {
			t.Fatal(err)
		}
		byID[run.ID] = a.Org
	}
	nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
	if err != nil || len(nr.Runs) != 2 {
		t.Fatalf("node runs %+v %v", nr, err)
	}
	for _, r := range nr.Runs {
		o := byID[r.ID]
		if want := appPrefix(t, f.st, o, "shop"); !strings.HasPrefix(r.Container.Name, strings.TrimSuffix(want, "-")+"_run_") {
			t.Errorf("%s's run is named %s, want %s_run_…", o, r.Container.Name, strings.TrimSuffix(want, "-"))
		}
	}
	if nr.Runs[0].Container.Name == nr.Runs[1].Container.Name {
		t.Errorf("both runs are named %s", nr.Runs[0].Container.Name)
	}
}

// The follows a node serves are counted over every organisation granted
// it: acme's follow is refused once the default organisation's fill the
// node, with the node's own refusal, which names no organisation.
func TestFollowNodeCapAcrossOrgs(t *testing.T) {
	f, acme := sharedShops(t)
	svc := f.srv.Service()
	for i := 0; i < maxNodeLogFollows; i++ {
		rc, err := svc.Logs(context.Background(), OwnerActor(org, SourceCLI), "shop", "", time.Hour, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { rc.Close() })
	}
	_, err := svc.Logs(context.Background(), OwnerActor(acme.ID, SourceCLI), "shop", "", time.Hour, true)
	const want = "node box is already following 8 log streams; close one"
	if kindOf(err) != KindConflict || err.Error() != want {
		t.Fatalf("acme's follow: %v, want a conflict saying %q", err, want)
	}
}

// backupResources are the resources of a's backup statuses, sorted.
func backupResources(t *testing.T, f *fixture, a Actor) []string {
	t.Helper()
	bs, err := f.srv.Service().Backups(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, b := range bs {
		out = append(out, b.Resource)
	}
	slices.Sort(out)
	return out
}

// tonightTotal is a's BackupNights total of tonight: how many backup jobs
// it counts.
func tonightTotal(t *testing.T, f *fixture, a Actor) int {
	t.Helper()
	ns, err := f.srv.Service().BackupNights(context.Background(), a, 1, time.Now())
	if err != nil || len(ns) != 1 {
		t.Fatalf("BackupNights: %+v %v", ns, err)
	}
	return ns[0].Total
}

// On the shared node acme has a backup job (files/data) the default
// organisation has not: each organisation's backup strip and backups list
// count and name its own jobs alone. An app-scoped member of acme's shop
// reads its shop's containers, backups and logs, never acme's other app's
// or the default organisation's shop of the same name.
func TestSharedNodeBackupsAndAppScopedMember(t *testing.T) {
	f, acme := sharedShops(t)
	ctx := context.Background()
	svc := f.srv.Service()
	deployAs(t, f, acme.ID, "files", strings.Replace(shopDataSpec, "name: shop", "name: files", 1), nil)
	reportAll(t, f)
	dOwner, aOwner := OwnerActor(org, SourceCLI), OwnerActor(acme.ID, SourceCLI)
	aWeb := objName(t, f.st, acme.ID, "shop", "web")

	if got := backupResources(t, f, dOwner); !slices.Equal(got, []string{"shop/data"}) {
		t.Errorf("the default organisation's backups %v, want shop/data alone", got)
	}
	if got := backupResources(t, f, aOwner); !slices.Equal(got, []string{"files/data", "shop/data"}) {
		t.Errorf("acme's backups %v, want files/data and shop/data", got)
	}
	if n := tonightTotal(t, f, dOwner); n != 1 {
		t.Errorf("the default organisation's backup night counts %d jobs, want its 1", n)
	}
	if n := tonightTotal(t, f, aOwner); n != 2 {
		t.Errorf("acme's backup night counts %d jobs, want its 2", n)
	}

	// dee: a deployer of acme's shop alone.
	dee := memberActor(t, f.st, acme.ID, "dee", RoleDeployer)
	dee.Access.Bindings = []authz.Binding{{Role: RoleDeployer,
		Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appIDOf(t, f.st, acme.ID, "shop")}}}
	if got := reportedNames(t, f, dee); !slices.Equal(got, []string{aWeb}) {
		t.Errorf("dee's containers %v, want %s alone", got, aWeb)
	}
	st, err := svc.AppContainerStates(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	if len(st) != 1 || st["shop"].Running != 1 {
		t.Errorf("dee's app states %+v, want shop's one container", st)
	}
	if got := backupResources(t, f, dee); !slices.Equal(got, []string{"shop/data"}) {
		t.Errorf("dee's backups %v, want shop/data alone", got)
	}
	if n := tonightTotal(t, f, dee); n != 1 {
		t.Errorf("dee's backup night counts %d jobs, want shop's 1", n)
	}
	if _, err := svc.App(ctx, dee, "files"); kindOf(err) != KindNotFound {
		t.Errorf("dee's App(files): %v, want not found", err)
	}
	status, err := svc.Status(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(status)
	for _, s := range []string{"sg-shop-web", "files", ingress.CaddyName, telemetry.OtelName} {
		if strings.Contains(string(b), s) {
			t.Errorf("dee's status names %s", s)
		}
	}
	done := make(chan error, 1)
	go func() {
		rc, err := svc.Logs(ctx, dee, "shop", "", time.Hour, false)
		if err == nil {
			_, err = io.ReadAll(rc)
			rc.Close()
		}
		done <- err
	}()
	r := nextLogs(t, f.node, f.nodeID)
	if r.Org != acme.ID || len(r.Containers) != 1 || r.Containers[0].Name != aWeb {
		t.Errorf("dee's log read %+v, want %s alone", r, aWeb)
	}
	if err := f.node.RefuseLogs(ctx, f.nodeID, r.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Errorf("dee's log read: %v", err)
	}
}

// A recorded name the node's assignment labels with another organisation
// or another app is not read under the record; an unlabelled one is; the
// platform's are the default organisation's on every app alone.
func TestContainerReaderLabelsVeto(t *testing.T) {
	r := containerReader{org: "o1", byName: map[string]string{"sg-a-web": "a"}, others: map[string]bool{"sg-a-old": true}, every: true}
	lab := func(o, app string) map[string]string {
		return map[string]string{resolve.LabelOrg: o, resolve.LabelApp: app}
	}
	for _, c := range []struct {
		what, name string
		l          map[string]string
		app        string
		ok         bool
	}{
		{"own, labelled", "sg-a-web", lab("o1", "a"), "a", true},
		{"own, not in the assignment", "sg-a-web", nil, "a", true},
		{"own, unlabelled", "sg-a-web", map[string]string{}, "a", true},
		{"labelled another organisation", "sg-a-web", lab("o2", "a"), "", false},
		{"labelled another app", "sg-a-web", lab("o1", "b"), "", false},
		{"other, own", "sg-a-old", lab("o1", "a"), "", true},
		{"other, another organisation", "sg-a-old", lab("o2", "a"), "", false},
		{"unrecorded", "sg-x", lab("o1", "a"), "", false},
		{"platform, not the default's reader", "sg-caddy", lab("o1", resolve.PlatformApp), "", false},
	} {
		if app, ok := r.reads(c.name, c.l); ok != c.ok || app != c.app {
			t.Errorf("%s: %q %v, want %q %v", c.what, app, ok, c.app, c.ok)
		}
	}
	r.platform = true
	if _, ok := r.reads("sg-caddy", lab("o1", resolve.PlatformApp)); !ok {
		t.Error("the default organisation's reader does not read its platform container")
	}
	if _, ok := r.reads("sg-caddy", lab("o2", resolve.PlatformApp)); ok {
		t.Error("a platform container labelled with another organisation is read")
	}
	r.every = false
	if _, ok := r.reads("sg-a-old", nil); ok {
		t.Error("a handle on some apps reads a container of no app")
	}
}
