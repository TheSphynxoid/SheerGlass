package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// TestMoveEndToEndFromV0153 (Task 14) takes the v0.15.3 fixture through
// the upgrade to A2c and the box's planned move: migrations 0021 and 0022
// over the v0.15.3 database; the upgrade recorded as completed and the
// prefix rename of galerie's dataless containers finished; organisation
// acme made with its registry login and backup target; galerie moved into
// acme as perline; perline deployed there under its new name, backed up
// and read; the move back refused; perline renamed inside acme. Every
// container on box is kept as it runs throughout: the move, its settle,
// the deploy and the rename create, stop, remove and rename nothing. The
// database stays on its volume path with its role and database galerie,
// and its backups go to acme's repository tagged app=galerie.
func TestMoveEndToEndFromV0153(t *testing.T) {
	r := newRenameRig(t)
	ctx, st, svc := r.ctx, r.st, r.svc
	owner := OwnerActor(org, SourceCLI)

	// The upgrade: 0022 recorded galerie's data identity at what its data
	// was made under.
	if d, err := allApps(st, org).AppData(ctx, "galerie"); err != nil || d != (store.DataIdentity{Org: org, Name: "galerie"}) {
		t.Fatalf("galerie's data identity after 0022: %+v, %v", d, err)
	}
	// galerie's first deploy on this release (its api's DATABASE_URL takes
	// the alias db), then the prefix rename of its caddy and web, confirmed.
	if _, err := svc.Redeploy(ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	deployDone(t, st, org, "galerie")
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.throughCaddy()
	r.pass(later(0))
	nCaddy, nWeb, nShop := r.newName("galerie", "caddy"), r.newName("galerie", "web"), r.newName("shop", "web")
	r.applied(r.box, r.gen(r.box), []string{nCaddy, nWeb, nShop})
	if n := r.nextNames("galerie"); len(n) != 0 {
		t.Fatalf("galerie's prefix rename still pending: %v", n)
	}
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Fatalf("PriorNames %v once the prefix rename is confirmed", p)
	}
	namesBefore := map[string]string{}
	for ref, o := range r.objects("galerie") {
		namesBefore[ref] = o.Name
	}
	if namesBefore["caddy"] != nCaddy || namesBefore["web"] != nWeb || namesBefore["db"] != "sg-galerie-db" || namesBefore["api"] != "sg-galerie-api" {
		t.Fatalf("galerie's names after the prefix rename: %v", namesBefore)
	}
	logsBefore := r.logNames("galerie", "")
	before, _ := r.stored(r.box)
	plainBefore := plainView(before)
	jobsBefore := jobsOf(&plainBefore, org)
	if len(jobsBefore) == 0 {
		t.Fatal("fixture: galerie has no backup job on box")
	}

	// acme: its registry login and its own off-box target with its password.
	acme, err := st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, values := range []map[string]any{
		{"domain": "acme.test", "registry": "ghcr.io/acme"},
		{"registry.pull_token": acmePullToken},
		{"backup.targets": []config.TargetConf{acmeB2}},
	} {
		if _, err := svc.SaveSettings(ctx, operatorOf(acme.ID), settingsRequest(t, values), false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.SetBackupSecret(ctx, OwnerActor(acme.ID, SourceCLI), acmeB2.PasswordSecret, acmeB2Password); err != nil {
		t.Fatal(err)
	}
	// olga: an operator, the owner of both.
	olga := putMember(t, st, org, "olga", RoleOwner, true)
	if err := allApps(st, acme.ID).SetMember(ctx, olga.ID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	actor := func(orgID string) Actor {
		t.Helper()
		p, err := svc.loadAccess(ctx, orgID, olga.ID)
		if err != nil {
			t.Fatal(err)
		}
		return Actor{Org: orgID, Name: "olga", Account: olga.ID, Source: SourceCLI, Access: p, Operator: true}
	}

	// The move: plan, then confirm that plan.
	plan, err := svc.PlanMove(ctx, actor(org), "galerie", MoveRequest{To: "acme", Name: "perline"})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	res, err := svc.MoveApp(ctx, actor(org), "galerie", MoveRequest{To: "acme", Name: "perline", Plan: plan.Digest})
	if err != nil {
		t.Fatalf("move: %v", err)
	}
	if res.State != "" {
		t.Fatalf("perline still %q after the move's settle", res.State)
	}
	moved, _ := r.stored(r.box)
	plainMoved := plainView(moved)
	sameContainers(t, "after the move", &plainBefore, &plainMoved, nil)
	if mode, err := allApps(st, acme.ID).AppNames(ctx, "perline"); err != nil || mode != store.NamesFinal {
		t.Errorf("perline's names %q, %v; want final", mode, err)
	}

	// ps --app perline: the same names, now acme's.
	r.applied(r.box, r.gen(r.box), nil)
	rows, err := svc.PS(ctx, OwnerActor(acme.ID, SourceCLI), PSFilter{App: "perline"})
	if err != nil {
		t.Fatal(err)
	}
	var shown []string
	for _, row := range rows {
		shown = append(shown, row.Container)
	}
	slices.Sort(shown)
	want := []string{nCaddy, "sg-galerie-api", "sg-galerie-db", nWeb}
	slices.Sort(want)
	if !slices.Equal(shown, want) {
		t.Errorf("ps --app perline shows %v, want %v", shown, want)
	}
	// Its logs read the same containers: the lines from before the move and after.
	cs, _, _, err := svc.logContainers(ctx, allApps(st, acme.ID), "perline", "")
	if err != nil {
		t.Fatal(err)
	}
	var logs []string
	for _, c := range cs[r.box] {
		logs = append(logs, c.Name)
	}
	slices.Sort(logs)
	if !slices.Equal(logs, logsBefore) {
		t.Errorf("perline's logs read %v, galerie's read %v", logs, logsBefore)
	}

	// perline deployed in acme under its name.
	raw, _, err := allApps(st, acme.ID).LatestSpec(ctx, "perline")
	if err != nil || !bytes.Contains(raw, []byte("name: perline")) {
		t.Fatalf("perline's spec does not name it perline (%v)", err)
	}
	acmeOwner := OwnerActor(acme.ID, SourceCLI)
	if _, err := svc.Redeploy(ctx, acmeOwner, "perline", RedeployRequest{}); err != nil {
		t.Fatalf("deploy perline in acme: %v", err)
	}
	deployDone(t, st, acme.ID, "perline")
	deployed, _ := r.stored(r.box)
	plainDeployed := plainView(deployed)
	// The fixture runs telemetry: a service's OTEL_SERVICE_NAME and
	// OTEL_RESOURCE_ATTRIBUTES name its app, so the first deploy under the
	// new name replaces the services that carry them (ruling T7-2: the
	// telemetry roll, start-first where a service has a health check).
	// Nothing else of them changes, and every other container (the
	// database) is kept as it runs.
	otel := map[string]bool{}
	for _, c := range plainMoved.Containers {
		if _, ok := c.Env["OTEL_SERVICE_NAME"]; ok && c.Labels["sheerglass.app"] == "perline" {
			otel[c.Name] = true
		}
	}
	if otel["sg-galerie-db"] || !otel["sg-galerie-api"] {
		t.Fatalf("telemetry env on %v: want galerie's services, not its database", otel)
	}
	sameContainers(t, "perline deployed in acme", &plainBefore, &plainDeployed, otel)
	for name := range otel {
		was, _ := container(&plainMoved, name)
		now, ok := container(&plainDeployed, name)
		if !ok || now.PriorName != "" {
			t.Errorf("%s renamed or gone at the deploy", name)
			continue
		}
		if withoutEnvAndHashes(withoutPriorHash(was)) != withoutEnvAndHashes(withoutPriorHash(now)) {
			t.Errorf("%s changed beyond its env at the deploy", name)
		}
		for k, v := range was.Env {
			if !strings.HasPrefix(k, "OTEL_") && now.Env[k] != v {
				t.Errorf("%s's env %s changed at the deploy", name, k)
			}
		}
	}
	paths := map[string]string{}
	for _, v := range plainDeployed.Volumes {
		paths[v.Name] = v.Path
	}
	for _, v := range plainBefore.Volumes {
		if paths[v.Name] != v.Path {
			t.Errorf("volume %s at %q after the deploy, was %q", v.Name, paths[v.Name], v.Path)
		}
	}
	db, ok := container(&plainDeployed, "sg-galerie-db")
	if !ok || db.Labels[resolve.LabelResource] != "db" || len(db.Mounts) == 0 {
		t.Fatalf("perline's db %+v", db)
	}
	if p := paths[db.Mounts[0].Volume]; !strings.HasPrefix(p, org+"/galerie/db") {
		t.Errorf("perline's database at %q, want under %s/galerie/", p, org)
	}
	jobs := jobsOf(&plainDeployed, acme.ID)
	if left := jobsOf(&plainDeployed, org); len(left) != 0 {
		t.Errorf("the default organisation still holds %d of galerie's backup jobs", len(left))
	}
	if len(jobs) != len(jobsBefore) {
		t.Fatalf("acme's backup jobs for %d resources, galerie had %d", len(jobs), len(jobsBefore))
	}
	for res, was := range jobsBefore {
		j := jobs[res]
		if j.App != "galerie" || j.User != was.User || j.Database != was.Database || j.Path != was.Path || j.Container != was.Container {
			t.Errorf("%s's backup job: app %q user %q database %q path %q container %q, was %q %q %q %q %q",
				res, j.App, j.User, j.Database, j.Path, j.Container, was.App, was.User, was.Database, was.Path, was.Container)
		}
		if got := backup.Tags(j.Org, j.App, j.Resource); got != "org="+acme.ID+",app=galerie,resource="+res {
			t.Errorf("%s's backup tags %s", res, got)
		}
		if !slices.ContainsFunc(j.Targets, func(tg model.BackupTarget) bool {
			return tg.Name == backup.LocalTarget && tg.Repo == "backups/restic-orgs/"+acme.ID
		}) {
			t.Errorf("%s's backup goes to %+v, not acme's local repository", res, j.Targets)
		}
	}
	if j := jobs["db"]; j.User != "galerie" || j.Database != "galerie" {
		t.Errorf("perline's db backup job: user %q database %q, want galerie", j.User, j.Database)
	}

	// backup run perline/db: the node is asked for galerie's job of acme,
	// and its result is listed as perline's.
	if _, err := svc.RunBackup(ctx, acmeOwner, BackupRunRequest{App: "perline", Resource: "db"}); err != nil {
		t.Fatalf("backup run perline/db: %v", err)
	}
	node := principal{kind: kindNode, nodeID: r.box, nodeName: "box"}
	rec := httptest.NewRecorder()
	r.srv.handleBackupRequests(rec, httptest.NewRequest(http.MethodGet, "/v1/nodes/"+r.box+"/backup-requests", nil), node)
	var reqs BackupRequestsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &reqs); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("backup requests: %d %s", rec.Code, rec.Body)
	}
	i := slices.IndexFunc(reqs.Requests, func(q BackupRequest) bool { return q.Org == acme.ID && q.Resource == "db" })
	if i < 0 || reqs.Requests[i].App != "galerie" || reqs.Requests[i].Kind != backup.KindBackup {
		t.Fatalf("the node is asked %+v, want acme's galerie/db backup", reqs.Requests)
	}
	result, _ := json.Marshal(BackupResult{RequestID: reqs.Requests[i].ID, Org: acme.ID, App: "galerie", Resource: "db",
		Target: backup.LocalTarget, Kind: backup.KindBackup, OK: true, SizeBytes: 1, At: time.Now()})
	rec = httptest.NewRecorder()
	r.srv.handleBackupResult(rec, httptest.NewRequest(http.MethodPost, "/v1/nodes/"+r.box+"/backups", bytes.NewReader(result)), node)
	if rec.Code/100 != 2 {
		t.Fatalf("backup result: %d %s", rec.Code, rec.Body)
	}
	bs, err := svc.Backups(ctx, acmeOwner)
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(bs, func(b BackupStatus) bool { return b.Resource == "perline/db" }); i < 0 || bs[i].LastOK.IsZero() {
		t.Errorf("acme's backup list %+v: want perline/db with the run just made", bs)
	}

	// The move back is refused (one move per app in this release), and
	// changes nothing.
	dbBefore := dumpDB(t, st)
	if _, err := svc.PlanMove(ctx, actor(acme.ID), "perline", MoveRequest{To: "default"}); err == nil {
		t.Error("the move back was planned; want it refused")
	} else if se := (*ServiceError)(nil); !errors.As(err, &se) || se.Kind != KindConflict {
		t.Errorf("the move back: %v, want a conflict", err)
	}
	sameDB(t, "the refused move back", dbBefore, dumpDB(t, st))

	// A rename inside acme: records only.
	if _, err := svc.RenameApp(ctx, acmeOwner, "perline", RenameRequest{Name: "gallery"}); err != nil {
		t.Fatalf("rename perline to gallery: %v", err)
	}
	renamed, _ := r.stored(r.box)
	plainRenamed := plainView(renamed)
	sameContainers(t, "after the rename in acme", &plainDeployed, &plainRenamed, nil)
	if d, err := allApps(st, acme.ID).AppData(ctx, "gallery"); err != nil || d != (store.DataIdentity{Org: org, Name: "galerie"}) {
		t.Errorf("gallery's data identity %+v, %v", d, err)
	}
	for _, v := range plainBefore.Volumes {
		if !slices.ContainsFunc(plainRenamed.Volumes, func(w model.VolumeSpec) bool { return w.Name == v.Name && w.Path == v.Path }) {
			t.Errorf("volume %s at %q is gone after the rename", v.Name, v.Path)
		}
	}
}

// deployDone marks app's latest deployment in orgID done, as its node's
// report of it would.
func deployDone(t *testing.T, st *store.Store, orgID, app string) {
	t.Helper()
	ctx := context.Background()
	deps, err := allApps(st, orgID).Deployments(ctx, app)
	if err != nil || len(deps) == 0 {
		t.Fatalf("deployments of %s: %v %v", app, deps, err)
	}
	d := deps[0]
	d.State, d.FinishedAt = DeployDone, time.Now()
	if err := allApps(st, orgID).PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
}

// withoutPriorHash is c without the legacy hash a container built before
// U1 carries until its first replacement.
func withoutPriorHash(c model.Container) model.Container {
	c.PriorHash = ""
	return c
}
