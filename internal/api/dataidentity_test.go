package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/data"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An app's data is found by its recorded data identity (R-2), never by its
// current organisation and name. Until renaming and moving exist, these
// tests make an app perline whose data identity is galerie's, as a rename
// of galerie (same organisation) or a move of it (another organisation)
// leaves it.

// perlineSpec is perline: a postgres db and a volume media, no host.
const perlineSpec = `name: perline
services:
  web:
    image: nginx:1.27
    env:
      DATABASE_URL: ${resources.db.url}
      DB_USER: ${resources.db.user}
    mounts:
      /data: media
resources:
  db:
    postgres: "17"
  media:
    volume:
      owner: "1000:1000"
`

// perlineWithGalerieData makes app perline in orgID with the data identity
// dataOrg/galerie, as a rename (dataOrg = orgID) or a move of galerie
// leaves it, and deploys it.
func perlineWithGalerieData(t *testing.T, f *fixture, orgID, dataOrg string) {
	t.Helper()
	db := store.Unscoped(f.st, "test")
	if _, err := db.ExecContext(context.Background(), `INSERT INTO apps(id, org_id, name, created_at, data_org, data_name)
		VALUES('id-perline', ?, 'perline', 1, ?, 'galerie')`, orgID, dataOrg); err != nil {
		t.Fatal(err)
	}
	deployAs(t, f, orgID, "perline", perlineSpec, nil)
}

// jobsOf are the backup jobs of orgID in a, by resource.
func jobsOf(a *model.Assignment, orgID string) map[string]model.BackupJob {
	out := map[string]model.BackupJob{}
	for _, j := range a.Backups {
		if j.Org == orgID {
			out[j.Resource] = j
		}
	}
	return out
}

// TestBackupJobFromIdentity: perline, renamed from galerie, keeps
// galerie's data: its backup jobs name the app galerie (so its tags and
// dump name are galerie's), its postgres job's user and database are
// galerie, its volumes stay at <org>/galerie/..., while its containers are
// labelled perline. Its status, on-demand runs and imports are perline's,
// and what the node is sent names galerie, as its jobs do.
func TestBackupJobFromIdentity(t *testing.T) {
	f := newFixture(t, 0)
	ctx := context.Background()
	perlineWithGalerieData(t, f, org, org)
	a, _ := nodeAssignment(t, f, f.nodeID)

	jobs := jobsOf(a, org)
	dbJob, mediaJob := jobs["db"], jobs["media"]
	if len(jobs) != 2 || dbJob.App != "galerie" || mediaJob.App != "galerie" {
		t.Fatalf("backup jobs %+v, want db and media of galerie", jobs)
	}
	if dbJob.User != "galerie" || dbJob.Database != "galerie" || dbJob.Kind != model.BackupPostgres {
		t.Errorf("db job: user %q database %q kind %q, want galerie's", dbJob.User, dbJob.Database, dbJob.Kind)
	}
	if got := backup.Tags(dbJob.Org, dbJob.App, dbJob.Resource); got != "org="+org+",app=galerie,resource=db" {
		t.Errorf("db job's tags %q", got)
	}
	if mediaJob.Path != org+"/galerie/media" {
		t.Errorf("media job's path %q, want %s/galerie/media", mediaJob.Path, org)
	}
	paths := map[string]bool{}
	for _, v := range a.Volumes {
		paths[v.Path] = true
	}
	for _, p := range []string{org + "/galerie/media", org + "/galerie/db"} {
		if !paths[p] {
			t.Errorf("no volume at %s in %v", p, paths)
		}
	}
	for p := range paths {
		if strings.Contains(p, "perline") {
			t.Errorf("a volume at %s: the app's current name", p)
		}
	}
	for _, c := range a.Containers {
		if app := c.Labels[resolve.LabelApp]; c.Labels[resolve.LabelOrg] == org && app != resolve.PlatformApp && app != "perline" {
			t.Errorf("%s labelled app %q, want perline", c.Name, c.Labels[resolve.LabelApp])
		}
		if c.Env["DB_USER"] != "" && c.Env["DB_USER"] != "galerie" {
			t.Errorf("%s's DB_USER %q, want the data's role galerie", c.Name, c.Env["DB_USER"])
		}
	}

	// Status: perline's resources, never galerie's.
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	bs, err := svc.Backups(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	var res []string
	for _, b := range bs {
		res = append(res, b.Resource)
	}
	if !slices.Equal(res, []string{"perline/db", "perline/media"}) {
		t.Errorf("backup statuses %v, want perline/db and perline/media", res)
	}
	set, err := svc.backupJobSet(ctx, allApps(f.st, org))
	if err != nil || !set["perline/db"] || !set["perline/media"] || len(set) != 2 {
		t.Errorf("backup job set %v, %v", set, err)
	}

	// An on-demand run of perline/db is sent to the node as galerie's.
	run, err := svc.RunBackup(ctx, owner, BackupRunRequest{App: "perline", Resource: "db"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RunBackup(ctx, owner, BackupRunRequest{App: "galerie", Resource: "db"}); kindOf(err) != KindNotFound {
		t.Errorf("a run of galerie/db (the data name, no app's): %v, want not found", err)
	}
	imp, err := svc.Import(ctx, owner, "perline", "media", ImportRequest{Kind: backup.ImportVolume, FromPath: "/srv/old-media"})
	if err != nil {
		t.Fatal(err)
	}
	reqs, err := f.node.BackupRequests(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 2 {
		t.Fatalf("node requests %+v, want the run and the import", reqs)
	}
	for _, r := range reqs {
		if r.App != "galerie" || r.Org != org {
			t.Errorf("request %s names %s/%s, want %s/galerie", r.ID, r.Org, r.App, org)
		}
	}

	// The node reports both by the data name; they are perline's.
	if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{RequestID: run.RequestID, Org: org, App: "galerie", Resource: "db",
		Target: backup.LocalTarget, Kind: backup.KindBackup, OK: true, SizeBytes: 7}); err != nil {
		t.Fatal(err)
	}
	if err := f.node.ReportImport(ctx, f.nodeID, ImportResult{RequestID: imp.RequestID, App: "galerie", Resource: "media",
		Kind: backup.ImportVolume, OK: true, Files: 1}); err != nil {
		t.Fatal(err)
	}
	if reqs, err := f.node.BackupRequests(ctx, f.nodeID); err != nil || len(reqs) != 0 {
		t.Errorf("node requests after both reports: %+v, %v", reqs, err)
	}
	st, err := svc.ImportStatus(ctx, owner, imp.RequestID)
	if err != nil || st.State != ImportDone || st.App != "perline" || st.Result == nil || st.Result.App != "perline" {
		t.Errorf("import status %+v, %v; want done, of perline", st, err)
	}
	bs, err = svc.Backups(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(bs, func(b BackupStatus) bool { return b.Resource == "perline/db" }); i < 0 || bs[i].LastOK.IsZero() || bs[i].SizeBytes != 7 {
		t.Errorf("perline/db's status %+v: the run is not perline's", bs)
	}
	// An import reported under the app's current name is no job's.
	imp2, err := svc.Import(ctx, owner, "perline", "media", ImportRequest{Kind: backup.ImportVolume, FromPath: "/srv/old-media"})
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, f.node.ReportImport(ctx, f.nodeID, ImportResult{RequestID: imp2.RequestID, App: "perline", Resource: "media",
		Kind: backup.ImportVolume, OK: true}), http.StatusBadRequest)
}

// TestBackupResultMappedByDataName: perline, moved into acme from the
// default organisation, keeps galerie's data path; the node's result
// Result{Org: acme, App: galerie} is stored and audited for acme's
// perline, and the default organisation sees none of it. A result naming
// the current name, or a data name no app of acme holds, is refused.
func TestBackupResultMappedByDataName(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	perlineWithGalerieData(t, f, acme.ID, org)
	a, _ := nodeAssignment(t, f, f.nodeID)
	jobs := jobsOf(a, acme.ID)
	if j := jobs["db"]; j.App != "galerie" || j.User != "galerie" || j.Database != "galerie" {
		t.Fatalf("acme's db job %+v, want galerie's", j)
	}
	if j := jobs["media"]; j.App != "galerie" || j.Path != org+"/galerie/media" {
		t.Fatalf("acme's media job %+v, want galerie's data path %s/galerie/media", j, org)
	}
	if got := backup.Tags(acme.ID, jobs["db"].App, "db"); got != "org="+acme.ID+",app=galerie,resource=db" {
		t.Errorf("tags %q", got)
	}

	r := BackupResult{Org: acme.ID, App: "galerie", Resource: "db", Target: backup.LocalTarget, Kind: backup.KindBackup, OK: true, SizeBytes: 11}
	if err := f.node.BackupResult(ctx, f.nodeID, r); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	bs, err := svc.Backups(ctx, OwnerActor(acme.ID, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(bs, func(b BackupStatus) bool { return b.Resource == "perline/db" })
	if i < 0 || bs[i].LastOK.IsZero() || bs[i].SizeBytes != 11 {
		t.Errorf("acme's statuses %+v: the run is not perline's", bs)
	}
	es, err := f.log.List(ctx, allApps(f.st, acme.ID), audit.Filter{Action: "backup.ok"})
	if err != nil || len(es) != 1 || es[0].AppID != "id-perline" || es[0].Target != "perline/db" {
		t.Errorf("acme's backup.ok entries %+v, %v; want one of perline/db", es, err)
	}
	if es, err := f.log.List(ctx, allApps(f.st, org), audit.Filter{Action: "backup.ok"}); err != nil || len(es) != 0 {
		t.Errorf("the default organisation's backup.ok entries %+v, %v; want none", es, err)
	}
	if bs, err := svc.Backups(ctx, OwnerActor(org, SourceCLI)); err != nil || slices.ContainsFunc(bs, func(b BackupStatus) bool {
		return strings.HasPrefix(b.Resource, "galerie/") || strings.HasPrefix(b.Resource, "perline/")
	}) {
		t.Errorf("the default organisation's statuses %+v, %v", bs, err)
	}

	for _, bad := range []BackupResult{
		{Org: acme.ID, App: "perline", Resource: "db", Target: backup.LocalTarget, Kind: backup.KindBackup, OK: true}, // the current name
		{Org: acme.ID, App: "nobody", Resource: "db", Target: backup.LocalTarget, Kind: backup.KindBackup, OK: true},
		{Org: org, App: "galerie", Resource: "db", Target: backup.LocalTarget, Kind: backup.KindBackup, OK: true}, // the data's org, not the app's
	} {
		wantStatus(t, f.node.BackupResult(ctx, f.nodeID, bad), http.StatusBadRequest)
	}
}

// TestIdentityUnchangedHashes (the owner's box does not change): on the
// v0.15.3 fixture upgraded through 0022, each app resolves through its
// recorded identity to fragments byte-identical to those of the
// organisation and name v0.16.0 derived them from; and a redeploy of each
// keeps every stored volume path, postgres setting and health check, and
// backup job, byte for byte.
func TestIdentityUnchangedHashes(t *testing.T) {
	st, svc, _ := openV0153(t)
	ctx := context.Background()
	before, _ := storedNodes(t, st)
	orgs, err := st.Orgs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	napps := 0
	for _, o := range orgs {
		sc := allApps(st, o.ID)
		apps, err := sc.Apps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range apps {
			ri, err := svc.runInputs(ctx, sc, a.Name)
			if err != nil {
				t.Fatalf("%s/%s: %v", o.ID, a.Name, err)
			}
			napps++
			in := ri.in
			in.Deployment = "dep-check"
			if in.Data != (store.DataIdentity{Org: o.ID, Name: a.Name}) {
				t.Errorf("%s/%s: identity %+v", o.ID, a.Name, in.Data)
			}
			// With the test's data driver and with the real postgres one.
			for _, drv := range []data.Driver{in.DataDriver, postgres.New(fixedPassword{}, postgres.Options{})} {
				in.DataDriver, in.Data = drv, ri.in.Data
				now, _, err := resolve.Resolve(ctx, in)
				if err != nil {
					t.Fatalf("%s/%s: %v", o.ID, a.Name, err)
				}
				in.Data = store.DataIdentity{Org: in.Org, Name: in.App.Name} // v0.16.0's derivation
				was, _, err := resolve.Resolve(ctx, in)
				if err != nil {
					t.Fatal(err)
				}
				nb, _ := json.Marshal(now)
				wb, _ := json.Marshal(was)
				if string(nb) != string(wb) {
					// Not printed: the fragments hold the app's secrets.
					t.Errorf("%s/%s (%T) resolves otherwise through its identity", o.ID, a.Name, drv)
				}
			}
		}
	}
	if napps < 3 {
		t.Fatalf("%d apps in the fixture", napps)
	}

	owner := OwnerActor(org, SourceCLI)
	for _, app := range []string{"blog", "shop", "galerie"} {
		if _, err := svc.Redeploy(ctx, owner, app, RedeployRequest{}); err != nil {
			t.Fatalf("redeploy %s: %v", app, err)
		}
	}
	after, _ := storedNodes(t, st)
	var vols, pgs, jobs int
	for id, sealed := range before {
		// Sealed values (passwords) are blanked: they are sealed afresh
		// each time, and never printed.
		oldPlain, nowPlain := plainView(sealed), plainView(after[id])
		old, now := &oldPlain, &nowPlain
		if same, err := sameJSON(old.Backups, now.Backups); err != nil || !same {
			ob, _ := json.Marshal(old.Backups)
			nb, _ := json.Marshal(now.Backups)
			t.Errorf("node %s: backup jobs changed:\nwas %s\nnow %s", id, ob, nb)
		}
		jobs += len(old.Backups)
		paths := func(a *model.Assignment) map[string]string {
			m := map[string]string{}
			for _, v := range a.Volumes {
				m[v.Name] = v.Path + " " + v.Owner
			}
			return m
		}
		op, np := paths(old), paths(now)
		for n, p := range op {
			if np[n] != p {
				t.Errorf("node %s: volume %s at %q, was %q", id, n, np[n], p)
			}
			vols++
		}
		for _, oc := range old.Containers {
			if oc.Labels[resolve.LabelResource] == "" {
				continue
			}
			nc, ok := container(now, oc.Name)
			if !ok {
				t.Errorf("node %s: %s gone", id, oc.Name)
				continue
			}
			ob, _ := json.Marshal([]any{oc.Env, oc.SecretEnv, oc.Mounts, oc.Health, oc.ConfigHash, oc.PriorHash})
			nb, _ := json.Marshal([]any{nc.Env, nc.SecretEnv, nc.Mounts, nc.Health, nc.ConfigHash, nc.PriorHash})
			if string(ob) != string(nb) {
				t.Errorf("node %s: %s changed:\nwas %s\nnow %s", id, oc.Name, ob, nb)
			}
			pgs++
		}
	}
	t.Logf("compared %d apps, %d volumes, %d resource containers, %d backup jobs", napps, vols, pgs, jobs)
	if vols == 0 || pgs == 0 || jobs == 0 {
		t.Error("the fixture lacks a volume, a resource container or a backup job")
	}
}

// fixedPassword is a postgres.Secrets holding one password for every
// resource.
type fixedPassword struct{}

func (fixedPassword) Resolve(context.Context, string, string, string) (string, error) {
	return "fixed-password", nil
}

func (fixedPassword) Generate(context.Context, string, string, string, int) (string, error) {
	return "fixed-password", nil
}
