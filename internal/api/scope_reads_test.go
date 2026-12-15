package api

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// scopedSpec is app's spec for the scope tests: a service exposed on
// <app>.example.net with a volume, and a database.
func scopedSpec(app, host string) string {
	return fmt.Sprintf(`name: %[1]s
services:
  web:
    image: nginx:1.27
    expose:
      port: 80
      domain: %[2]s
    mounts:
      /data: media
resources:
  db:
    postgres: "17"
  media:
    volume: {}
`, app, host)
}

// scopedReads is the fixture of the scope tests: the default organisation
// holds apps x and y, deployed on the fixture's node, with containers and
// volume use reported, backup runs, secrets, a run and an import of y's;
// a second organisation, shop, holds an x and a y of its own whose rows
// all carry "shop". dee is a member bound deployer on x alone.
type scopedReads struct {
	f     *fixture
	svc   *Service
	owner Actor
	dee   Actor
	// xPre and yPre start x's and y's object names.
	xPre, yPre string
	// x's latest deployment; y's records; shop's records.
	xDep                string
	yDep, yRun, yImport string
	yProposal           string   // an agent's proposal on y
	shopIDs             []string // a deployment, a run and an import of shop's x
	xVolumes            int      // how many volumes x's fragment holds
}

const (
	xVolumeUse = 100
	yVolumeUse = 5000
)

func newScopedReads(t *testing.T) *scopedReads {
	t.Helper()
	ctx := context.Background()
	f := newBackupFixture(t, b2Conf)
	svc := f.srv.Service()
	for _, app := range []string{"x", "y"} {
		if _, err := f.owner.Deploy(ctx, app, scopedSpec(app, app+".example.net"), nil); err != nil {
			t.Fatal(err)
		}
	}
	asg, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := &scopedReads{f: f, svc: svc, owner: OwnerActor(org, SourceCLI),
		xPre: appPrefix(t, f.st, org, "x"), yPre: appPrefix(t, f.st, org, "y")}
	var vols []VolumeUsage
	for _, v := range asg.Volumes {
		switch {
		case strings.HasPrefix(v.Name, r.xPre):
			vols = append(vols, VolumeUsage{Name: v.Name, UsedBytes: xVolumeUse})
			r.xVolumes++
		case strings.HasPrefix(v.Name, r.yPre):
			vols = append(vols, VolumeUsage{Name: v.Name, UsedBytes: yVolumeUse})
		}
	}
	if r.xVolumes == 0 {
		t.Fatalf("x has no volume in %+v", asg.Volumes)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: asg.Generation, Volumes: vols, Containers: []ContainerState{
		{Name: r.xPre + "web", State: "running"},
		{Name: r.yPre + "web", State: "running"},
		{Name: r.yPre + "db", State: "running"},
		{Name: "sg-otel", State: "running"},
	}}); err != nil {
		t.Fatal(err)
	}
	// x's deployment failed; y's is done, so only y is a first app.
	all := allApps(f.st, org)
	for app, state := range map[string]string{"x": DeployFailed, "y": DeployDone} {
		ds, err := all.Deployments(ctx, app)
		if err != nil || len(ds) == 0 {
			t.Fatalf("deployments of %s: %v %v", app, ds, err)
		}
		d := ds[0]
		d.State, d.FinishedAt = state, time.Now()
		if err := all.PutDeployment(ctx, d); err != nil {
			t.Fatal(err)
		}
		if app == "x" {
			r.xDep = d.ID
		} else {
			r.yDep = d.ID
		}
	}
	now := time.Now()
	for _, res := range []BackupResult{
		{App: "x", Resource: "media", OK: false, Error: "x-disk"},
		{App: "y", Resource: "media", OK: true},
		{App: "y", Resource: "db", OK: false, Error: "y-disk"},
	} {
		res.Target, res.Kind, res.At = "local", backup.KindBackup, now
		if err := f.node.BackupResult(ctx, f.nodeID, res); err != nil {
			t.Fatal(err)
		}
	}
	for _, app := range []string{"x", "y"} {
		if err := f.owner.SetSecret(ctx, app, "KEY", "value-of-"+app); err != nil {
			t.Fatal(err)
		}
	}
	run, err := f.owner.StartRun(ctx, "y", RunRequest{Service: "web", Command: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	r.yRun = run.ID
	imp, err := f.owner.Import(ctx, "y", "db", pgImportReq)
	if err != nil {
		t.Fatal(err)
	}
	r.yImport = imp
	r.yProposal = "prop-y"
	if err := all.PutProposal(ctx, store.Proposal{ID: r.yProposal, AppID: appIDOf(t, f.st, org, "y"), GrantID: "g-y",
		AccountID: "acc-y", Diagnosis: "y", State: store.ProposalOpen, Basis: []byte("{}"), CreatedAt: now,
		ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	// The second organisation: an x and a y, every row marked "shop". It
	// shares the node (composition refuses a node holding the fragments of
	// an organisation it is not granted to).
	o, err := f.st.CreateOrg(ctx, "shop", "shop")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, f.nodeID, o.ID, "test", now); err != nil {
		t.Fatal(err)
	}
	shop := allApps(f.st, o.ID)
	for _, app := range []string{"x", "y"} {
		if _, err := shop.PutSpec(ctx, app, []byte(scopedSpec(app, "shop-"+app+".example.net")), "d"); err != nil {
			t.Fatal(err)
		}
		dep := "dep-shop-" + app
		if err := shop.PutDeployment(ctx, store.Deployment{ID: dep, App: app, SpecVersion: 1, State: DeployDone,
			Actor: "shop", StartedAt: now, FinishedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := shop.InsertRun(ctx, store.Run{ID: "rn-shop-" + app, App: app, Service: "web", Actor: "shop",
			Command: []string{"shop"}, State: store.RunQueued, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := shop.PutProposal(ctx, store.Proposal{ID: "prop-shop-" + app, AppID: appIDOf(t, f.st, o.ID, app), GrantID: "g-shop",
			AccountID: "acc-shop", Diagnosis: "shop", State: store.ProposalOpen, Basis: []byte("{}"), CreatedAt: now,
			ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := f.vault.Set(ctx, shop, app, "SHOPKEY", "shop-value", "shop"); err != nil {
			t.Fatal(err)
		}
		// The node is shared: shop's rows on it must stay shop's.
		db := store.Unscoped(f.st, "test")
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO app_fragments(org_id, app, node_id, fragment, deployment, generation) VALUES(?,?,?,?,?,1)`,
				[]any{o.ID, app, f.nodeID, `{"volumes":[{"name":"sg-` + app + `-media"}]}`, dep}},
			{`INSERT INTO volume_usage(org_id, node_id, name, used_bytes, cap_bytes, at) VALUES(?,?,?,777777,0,?)`,
				[]any{o.ID, f.nodeID, "sg-" + app + "-media", now.UnixNano()}},
			{`INSERT INTO backup_runs(org_id, seq, node_id, app, resource, target, kind, ok, error, size_bytes, at)
				VALUES(?,?,?,?,?,?,?,1,'shop-ok',0,?)`,
				[]any{o.ID, len(app) + int(app[0]), f.nodeID, app, "db", "b2", backup.KindBackup, now.UnixNano()}},
			{`INSERT INTO imports(org_id, id, node_id, app, resource, spec, actor, created_at) VALUES(?,?,?,?,?,?,?,?)`,
				[]any{o.ID, "imp-shop-" + app, f.nodeID, app, "db", `{"kind":"postgres"}`, "shop", now.UnixNano()}},
		} {
			if _, err := db.ExecContext(context.Background(), q.sql, q.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	r.shopIDs = []string{"dep-shop-x", "rn-shop-x", "imp-shop-x"}

	r.dee = memberActor(t, f.st, org, "dee", RoleDeployer)
	r.dee.Access.Bindings = []authz.Binding{{Role: RoleDeployer,
		Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appIDOf(t, f.st, org, "x")}}}
	return r
}

// leaks fails if what, as JSON, names y, y's records, or anything of
// shop's.
func (r *scopedReads) leaks(t *testing.T, what string, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, m := range []string{`"y"`, `"y/`, ` y/`, `sg-y-`, r.yPre, `y.example.net`, `value-of-y`, `y-disk`,
		r.yDep, r.yRun, r.yImport, "shop"} {
		if strings.Contains(s, m) {
			t.Errorf("%s names %q: %s", what, m, s)
		}
	}
	return s
}

// The filters answer an app-scoped member with its apps alone: Apps,
// Status, SecretApps, ReportedContainers, DataVolumes and Backups name x,
// never y (or another organisation's apps); the owner's name y.
func TestFiltersReturnOnlyScopedApps(t *testing.T) {
	r := newScopedReads(t)
	ctx := context.Background()
	svc, dee, owner := r.svc, r.dee, r.owner

	apps, err := svc.Apps(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	if s := r.leaks(t, "Apps", apps); len(apps) != 1 || apps[0].Name != "x" {
		t.Errorf("Apps = %s, want x alone", s)
	}
	if all, err := svc.Apps(ctx, owner); err != nil || len(all) != 2 {
		t.Errorf("the owner's Apps = %+v, %v", all, err)
	}

	st, err := svc.Status(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	s := r.leaks(t, "Status", st)
	if len(st.Apps) != 1 || st.Apps[0].Name != "x" || !strings.Contains(s, "backup of x/media failed") {
		t.Errorf("Status = %s, want x and its failed backup", s)
	}
	if len(st.Apps[0].Volumes) == 0 || len(st.Nodes) != 1 || st.SelfBackupState != "" {
		t.Errorf("Status: x's volumes %v, nodes %v, self backup %q", st.Apps[0].Volumes, st.Nodes, st.SelfBackupState)
	}
	if ost, err := svc.Status(ctx, owner); err != nil || len(ost.Apps) != 2 || !strings.Contains(toJSON(t, ost), "backup of y/db failed") {
		t.Errorf("the owner's Status = %+v, %v", ost, err)
	}

	held, err := svc.SecretApps(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	if s := r.leaks(t, "SecretApps", held); !slices.Equal(held, []string{"x"}) {
		t.Errorf("SecretApps = %s, want [x]", s)
	}

	cs, err := svc.ReportedContainers(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	r.leaks(t, "ReportedContainers", cs)
	if len(cs) != 1 || cs[0].App != "x" || cs[0].Name != r.xPre+"web" {
		t.Errorf("ReportedContainers = %+v, want x's web alone", cs)
	}
	// The owner reads x's and y's three; sg-otel, which the node reports
	// but no assignment holds (telemetry is off) and nobody records, is
	// read by nobody.
	if all, err := svc.ReportedContainers(ctx, owner); err != nil || len(all) != 3 {
		t.Errorf("the owner's ReportedContainers = %+v, %v", all, err)
	}

	dv, err := svc.DataVolumes(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	r.leaks(t, "DataVolumes", dv)
	if v := dv[r.f.nodeID]; len(dv) != 1 || v.UsedBytes != int64(r.xVolumes*xVolumeUse) {
		t.Errorf("DataVolumes = %+v, want x's %d bytes on %s", dv, r.xVolumes*xVolumeUse, r.f.nodeID)
	}
	if all, err := svc.DataVolumes(ctx, owner); err != nil || all[r.f.nodeID].UsedBytes <= int64(r.xVolumes*xVolumeUse) ||
		all[r.f.nodeID].UsedBytes >= 777777 {
		t.Errorf("the owner's DataVolumes = %+v, %v", all, err)
	}

	bs, err := svc.Backups(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	r.leaks(t, "Backups", bs)
	if len(bs) == 0 {
		t.Error("Backups lists nothing of x")
	}
	for _, b := range bs {
		if !strings.HasPrefix(b.Resource, "x/") {
			t.Errorf("Backups lists %s", b.Resource)
		}
	}
	if all, err := svc.Backups(ctx, owner); err != nil || len(all) != 2*len(bs) {
		t.Errorf("the owner's Backups = %d of them, %v; dee's %d", len(all), err, len(bs))
	}
}

// Review Focus 2: the per-app maps and counts the design does not list as
// filters carry only the member's apps: AppContainerStates and AppDomains
// have x's key alone, BackupNights counts x's jobs and runs alone,
// Checklist's first app is x's (failed, so not done, while y's is), and
// the Overview reads its metrics for Status's apps, x alone.
func TestPerAppMapsCarryOnlyScopedApps(t *testing.T) {
	r := newScopedReads(t)
	ctx := context.Background()
	svc, dee, owner := r.svc, r.dee, r.owner

	states, err := svc.AppContainerStates(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	r.leaks(t, "AppContainerStates", states)
	if keys := slices.Sorted(maps.Keys(states)); !slices.Equal(keys, []string{"x"}) || states["x"].Running != 1 {
		t.Errorf("AppContainerStates = %+v, want x alone, running", states)
	}
	if all, err := svc.AppContainerStates(ctx, owner); err != nil || len(all) != 2 {
		t.Errorf("the owner's AppContainerStates = %+v, %v", all, err)
	}

	doms, err := svc.AppDomains(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	r.leaks(t, "AppDomains", doms)
	if len(doms) != 1 || !slices.Equal(doms["x"], []string{"x.example.net"}) {
		t.Errorf("AppDomains = %v, want x's alone", doms)
	}
	if all, err := svc.AppDomains(ctx, owner); err != nil || len(all) != 2 {
		t.Errorf("the owner's AppDomains = %v, %v", all, err)
	}

	bs, err := svc.Backups(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	nights, err := svc.BackupNights(ctx, dee, 7, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.leaks(t, "BackupNights", nights)
	// Tonight: x's jobs; x/media tried and failed. shop's x/db succeeded
	// tonight and must not count.
	if n := nights[len(nights)-1]; n.Total != len(bs) || n.Attempted != 1 || n.OK != 0 {
		t.Errorf("tonight = %+v, want total %d, attempted 1, ok 0", n, len(bs))
	}
	all, err := svc.BackupNights(ctx, owner, 7, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n := all[len(all)-1]; n.Total != 2*len(bs) || n.Attempted != 3 || n.OK != 1 {
		t.Errorf("the owner's tonight = %+v", n)
	}

	// The checklist: dee, who lacks org.read at organisation scope, gets
	// the first-app item alone (never the organisation's setup); the owner
	// gets every item.
	firstApp := func(a Actor, want int) bool {
		t.Helper()
		items, err := svc.Checklist(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		r.leaks(t, "Checklist", items)
		if len(items) != want {
			t.Errorf("%s's checklist = %+v, want %d items", a.Name, items, want)
		}
		for _, it := range items {
			if it.ID == "first-app" {
				return it.Done
			}
		}
		t.Fatal("no first-app item")
		return false
	}
	if firstApp(dee, 1) {
		t.Error("dee's first app is done: y's deployment (or shop's) counted")
	}
	if !firstApp(owner, 7) {
		t.Error("the owner's first app is not done")
	}

	// The Overview's apps, and the apps it reads metrics for, are Status's.
	st, err := svc.Status(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, a := range st.Apps {
		names = append(names, a.Name)
	}
	if !slices.Equal(names, []string{"x"}) {
		t.Errorf("the Overview's apps = %v, want [x]", names)
	}
}

// A record of an app outside the member's scope, or of another
// organisation, answers as an unknown one does, byte for byte:
// deployments, runs, run output, stopping a run and imports.
func TestRecordsOutsideScopeNotFound(t *testing.T) {
	r := newScopedReads(t)
	ctx := context.Background()
	svc, dee := r.svc, r.dee

	if d, err := svc.Deployment(ctx, dee, r.xDep); err != nil || d.App != "x" {
		t.Fatalf("x's deployment = %+v, %v", d, err)
	}
	type call func(id string) error
	calls := map[string]call{
		"Deployment": func(id string) error { _, err := svc.Deployment(ctx, dee, id); return err },
		"RunInfo":    func(id string) error { _, err := svc.RunInfo(ctx, dee, id); return err },
		"RunOutput":  func(id string) error { _, err := svc.RunOutput(ctx, dee, id, 0, 0); return err },
		"StopRun":    func(id string) error { return svc.StopRun(ctx, dee, id) },
		"ImportStatus": func(id string) error {
			_, err := svc.ImportStatus(ctx, dee, id)
			return err
		},
		"ProposalByID": func(id string) error { _, err := svc.ProposalByID(ctx, dee, id); return err },
	}
	ids := map[string][]string{
		"Deployment":   {r.yDep, "dep-shop-x"},
		"RunInfo":      {r.yRun, "rn-shop-x"},
		"RunOutput":    {r.yRun, "rn-shop-x"},
		"StopRun":      {r.yRun, "rn-shop-x"},
		"ImportStatus": {r.yImport, "imp-shop-x"},
		"ProposalByID": {r.yProposal, "prop-shop-x"},
	}
	for _, name := range slices.Sorted(maps.Keys(calls)) {
		unknown := calls[name]("nosuch-0123456789")
		if kindOf(unknown) != KindNotFound {
			t.Fatalf("%s of an unknown id: %v, want KindNotFound", name, unknown)
		}
		for _, id := range ids[name] {
			err := calls[name](id)
			if err == nil || err.Error() != unknown.Error() || kindOf(err) != kindOf(unknown) {
				t.Errorf("%s(%s) = %v, want %q as for an unknown id", name, id, err, unknown)
			}
		}
	}
	// An app outside the scope answers as an unknown app does, byte for
	// byte once the name is the same: App, Deployments, PlanRedeploy, Runs.
	byApp := map[string]func(app string) (any, error){
		"App":          func(app string) (any, error) { return svc.App(ctx, dee, app) },
		"Deployments":  func(app string) (any, error) { return svc.Deployments(ctx, dee, app, 0) },
		"PlanRedeploy": func(app string) (any, error) { return svc.PlanRedeploy(ctx, dee, app, "") },
		"Runs":         func(app string) (any, error) { return svc.Runs(ctx, dee, app, "") },
	}
	const unknownApp = "nosuchapp"
	for _, name := range slices.Sorted(maps.Keys(byApp)) {
		uv, uerr := byApp[name](unknownApp)
		yv, yerr := byApp[name]("y")
		if (uerr == nil) != (yerr == nil) {
			t.Errorf("%s(y) = %v, %v; unknown app: %v, %v", name, yv, yerr, uv, uerr)
			continue
		}
		if uerr != nil {
			want := strings.ReplaceAll(uerr.Error(), unknownApp, "y")
			if yerr.Error() != want || kindOf(yerr) != kindOf(uerr) {
				t.Errorf("%s(y) = %q (kind %d), want %q (kind %d) as for an unknown app", name, yerr, kindOf(yerr), want, kindOf(uerr))
			}
			continue
		}
		if got, want := toJSON(t, yv), toJSON(t, uv); got != want {
			t.Errorf("%s(y) = %s, want %s as for an unknown app", name, got, want)
		}
	}
	if _, err := svc.App(ctx, dee, "x"); err != nil {
		t.Errorf("dee's App(x): %v", err)
	}

	// The owner reaches y's: the fixture's records exist.
	if _, err := svc.RunInfo(ctx, r.owner, r.yRun); err != nil {
		t.Errorf("the owner's RunInfo(y's run): %v", err)
	}
	if _, err := svc.ImportStatus(ctx, r.owner, r.yImport); err != nil {
		t.Errorf("the owner's ImportStatus(y's import): %v", err)
	}
}

// Info is a deploy's: an app-scoped member reads the registry and the
// version (a deploy that builds pushes to the registry), never the base
// domain, which needs org.read at organisation scope; the owner reads all
// three.
func TestInfoDomainNeedsOrgRead(t *testing.T) {
	r := newScopedReads(t)
	ctx := context.Background()
	info, err := r.svc.Info(ctx, r.dee)
	if err != nil || info.Registry == "" || info.Domain != "" {
		t.Errorf("an app-scoped Info = %+v, %v; want the registry and no domain", info, err)
	}
	info, err = r.svc.Info(ctx, r.owner)
	if err != nil || info.Registry == "" || info.Domain == "" {
		t.Errorf("the owner's Info = %+v, %v; want the registry and the domain", info, err)
	}
}

// DNS names a record's or route's app only to a principal that may read
// it: one holding org.read but no app.read (an org binding narrowed to
// org.read) sees galerie's record in use, without galerie's name or the
// last writer's deployment.
func TestDNSNamesOnlyReadableApps(t *testing.T) {
	f, _ := dnsFixture(t)
	ctx := context.Background()
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "sheerglass", Action: "dns.change", Target: "old.example.net",
		Data: map[string]any{"host": "old.example.net", "action": "create", "app": "galerie", "deployment": "dep-1"}}); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	all, err := svc.DNS(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := dnsRow(all, "r-galerie"); r.App != "galerie" || !r.InUse {
		t.Fatalf("the owner's galerie row = %+v", r)
	}
	if r, _ := dnsRow(all, "r-old"); r.App != "galerie" || r.Deployment != "dep-1" {
		t.Fatalf("the owner's old row = %+v", r)
	}
	narrow := owner
	narrow.Access.Limits = []authz.Limit{{Perms: authz.SetOf(authz.OrgRead)}}
	v, err := svc.DNS(ctx, narrow)
	if err != nil {
		t.Fatal(err)
	}
	if s := toJSON(t, v); strings.Contains(s, `"galerie"`) || strings.Contains(s, "dep-1") {
		t.Errorf("DNS without app.read names an app: %s", s)
	}
	if r, ok := dnsRow(v, "r-galerie"); !ok || !r.InUse || r.App != "" {
		t.Errorf("galerie row without app.read = %+v (found %v), want in use and unnamed", r, ok)
	}
	if r, ok := dnsRow(v, "r-old"); !ok || r.App != "" || r.Deployment != "" {
		t.Errorf("old row without app.read = %+v (found %v), want unnamed", r, ok)
	}
}
