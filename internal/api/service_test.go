package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// The service is usable without HTTP, and its audit entries carry the
// actor's source.
func TestServiceDeployWithoutHTTP(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()

	res, err := svc.Deploy(ctx, OwnerActor(org, audit.SourceUI), "galerie",
		DeployRequest{Spec: galerieSpec(t), Images: galerieImages})
	if err != nil {
		t.Fatal(err)
	}
	if res.DeploymentID == "" {
		t.Fatal("empty deployment id")
	}
	e, ok := findEntry(f.auditActions(t), "deploy.start")
	if !ok || e.Source != audit.SourceUI || e.Actor != ActorOwner || e.Data["deployment"] != res.DeploymentID {
		t.Errorf("deploy.start = %+v (found %v)", e, ok)
	}
	d, err := svc.Deployment(ctx, OwnerActor(org, SourceCLI), res.DeploymentID)
	if err != nil || d.ID != res.DeploymentID || d.App != "galerie" || d.State != DeployRunning {
		t.Errorf("Deployment = %+v, %v", d, err)
	}
	// Another org sees no such deployment.
	if _, err := svc.Deployment(ctx, OwnerActor("other", SourceCLI), res.DeploymentID); kindOf(err) != KindNotFound {
		t.Errorf("other org: err = %v", err)
	}
	if err := svc.SetEnv(ctx, OwnerActor(org, SourceUI), "galerie", "api.LOG_LEVEL", "debug"); err != nil {
		t.Fatal(err)
	}
	if e, ok := findEntry(f.auditActions(t), "env.set"); !ok || e.Source != audit.SourceUI {
		t.Errorf("env.set = %+v (found %v)", e, ok)
	}
	view, err := svc.Env(ctx, OwnerActor(org, SourceCLI), "galerie")
	if err != nil || len(view) == 0 {
		t.Errorf("Env = %v, %v", view, err)
	}
}

func kindOf(err error) Kind {
	var se *ServiceError
	if errors.As(err, &se) {
		return se.Kind
	}
	return 0
}

func TestServiceErrorKinds(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	a := OwnerActor(org, SourceUI)

	_, err := svc.Deploy(ctx, a, "Bad_App", DeployRequest{Spec: blogSpec})
	if kindOf(err) != KindInvalid {
		t.Errorf("bad app name: err = %v", err)
	}
	if _, err := svc.RevealSecret(ctx, a, "galerie", "MISSING"); kindOf(err) != KindNotFound {
		t.Errorf("missing secret: err = %v", err)
	}
	if _, err := svc.RevealSecret(ctx, a, backup.PlatformApp, backup.LocalPasswordSecret); kindOf(err) != KindForbidden {
		t.Errorf("platform reveal: err = %v", err)
	}
	if e, ok := findEntry(f.auditActions(t), "secret.reveal_refused"); !ok || e.Source != audit.SourceUI {
		t.Errorf("secret.reveal_refused = %+v (found %v)", e, ok)
	}
	const pw = "l0cal-restic-p4ss"
	if _, err := svc.SetSecret(ctx, a, backup.PlatformApp, backup.LocalPasswordSecret, pw); err != nil {
		t.Fatal(err)
	}
	_, err = svc.SetSecret(ctx, a, backup.PlatformApp, backup.LocalPasswordSecret, pw+"-new")
	if kindOf(err) != KindConflict {
		t.Errorf("local password overwrite: err = %v", err)
	}
	if err != nil && strings.Contains(err.Error(), pw) {
		t.Error("the error carries the secret value")
	}
	for _, e := range f.auditActions(t) {
		if strings.Contains(e.Action+e.Target+toJSON(t, e.Data), pw) {
			t.Errorf("secret value in audit entry %s", e.Action)
		}
	}
}

func TestErrorStatusHidesInternal(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	code, msg := ErrorStatus(errors.New("open /var/lib/sheerglass/state.db: disk I/O error"))
	if code != http.StatusInternalServerError || msg != "internal error" {
		t.Errorf("plain error = %d %q", code, msg)
	}
	if !strings.Contains(buf.String(), "disk I/O error") {
		t.Errorf("internal error not logged: %q", buf.String())
	}
	for kind, want := range map[Kind]int{
		KindInvalid: http.StatusBadRequest, KindNotFound: http.StatusNotFound, KindConflict: http.StatusConflict,
		KindForbidden: http.StatusForbidden, KindUnavailable: http.StatusBadGateway,
	} {
		err := fmt.Errorf("wrapped: %w", &ServiceError{Kind: kind, Message: "why"})
		if code, msg := ErrorStatus(err); code != want || msg != "why" {
			t.Errorf("kind %d = %d %q, want %d", kind, code, msg, want)
		}
	}
}

func TestServiceAuthenticate(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	tok, err := CreateLegacyOwnerToken(ctx, f.st, f.log, org)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.srv.Service().Authenticate(ctx, tok); err != nil || got.Org != org || got.Name != ActorOwner {
		t.Errorf("owner token: %+v, %v", got, err)
	}
	for _, bad := range []string{"", "not-a-token"} {
		if _, err := f.srv.Service().Authenticate(ctx, bad); !errors.Is(err, errNoToken) || !IsUnauthenticated(err) {
			t.Errorf("token %q: err = %v", bad, err)
		}
	}
}

// Routes lists exactly the routes the server registers.
func TestRoutesMatchMux(t *testing.T) {
	f := newFixture(t, time.Second)
	rs := Routes()
	if len(rs) == 0 || !slices.Contains(rs, "POST /v1/apps/{app}/deploy") {
		t.Fatalf("Routes = %v", rs)
	}
	for _, rt := range rs {
		method, path, _ := strings.Cut(rt, " ")
		path = strings.NewReplacer("{app}", "x", "{id}", "x", "{name}", "X", "{resource}", "x", "{service}", "x", "{key}", "ingress.node").Replace(path)
		req, err := http.NewRequest(method, f.http.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, pattern := f.srv.mux.Handler(req); pattern != rt {
			t.Errorf("%s is served by %q", rt, pattern)
		}
	}
}

// An on-demand backup asked through the service is queued for the node and
// audited with the actor's source.
func TestServiceBackupRunQueues(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	a := OwnerActor(org, SourceUI)
	run, err := svc.RunBackup(ctx, a, BackupRunRequest{App: "galerie", Resource: "db"})
	if err != nil {
		t.Fatal(err)
	}
	check, err := svc.CheckBackup(ctx, a, BackupRunRequest{App: "galerie", Resource: "media", Full: true})
	if err != nil {
		t.Fatal(err)
	}
	reqs, err := f.node.BackupRequests(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	want := []BackupRequest{
		{ID: run.RequestID, Org: org, App: "galerie", Resource: "db", Kind: backup.KindBackup},
		{ID: check.RequestID, Org: org, App: "galerie", Resource: "media", Kind: backup.KindCheckFull},
	}
	if !slices.Equal(reqs, want) {
		t.Fatalf("requests = %+v, want %+v", reqs, want)
	}
	e, ok := findEntry(f.auditActions(t), "backup.request")
	if !ok || e.Source != audit.SourceUI || e.Actor != ActorOwner || e.Data["request"] != run.RequestID {
		t.Errorf("backup.request = %+v (found %v)", e, ok)
	}
	if _, err := svc.RunBackup(ctx, a, BackupRunRequest{App: "galerie", Resource: "db", Full: true}); kindOf(err) != KindInvalid {
		t.Errorf("full run: err = %v", err)
	}
	if _, err := svc.RunBackup(ctx, a, BackupRunRequest{App: "galerie", Resource: "nope"}); kindOf(err) != KindNotFound {
		t.Errorf("unknown resource: err = %v", err)
	}
	// Another org has no such job.
	if _, err := svc.RunBackup(ctx, OwnerActor("other", SourceUI), BackupRunRequest{App: "galerie", Resource: "db"}); kindOf(err) != KindNotFound {
		t.Errorf("other org: err = %v", err)
	}
	bs, err := svc.Backups(ctx, OwnerActor(org, SourceCLI))
	if err != nil || len(bs) == 0 {
		t.Errorf("Backups = %v, %v", bs, err)
	}
	st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil || len(st.Apps) != 1 || st.Apps[0].Name != "galerie" || len(st.Nodes) != 1 || len(st.Backups) == 0 {
		t.Errorf("Status = %+v, %v", st, err)
	}
	if st, err := svc.Status(ctx, OwnerActor("other", SourceCLI)); err != nil || len(st.Apps) != 0 || len(st.Nodes) != 0 {
		t.Errorf("other org Status = %+v, %v", st, err)
	}
}

func TestServiceImportValidation(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	svc := f.srv.Service()
	a := OwnerActor(org, SourceUI)

	req := pgImportReq
	req.FromContainer = "sg-galerie-db"
	_, err := svc.Import(ctx, a, "galerie", "db", req)
	if kindOf(err) != KindInvalid || !strings.Contains(err.Error(), "managed by SheerGlass") {
		t.Errorf("managed source: err = %v", err)
	}
	if _, err := svc.Import(ctx, a, "Bad_App", "db", pgImportReq); kindOf(err) != KindInvalid {
		t.Errorf("bad app: err = %v", err)
	}
	if _, err := svc.Import(ctx, a, "galerie", "nope", pgImportReq); kindOf(err) != KindNotFound {
		t.Errorf("unknown resource: err = %v", err)
	}
	res, err := svc.Import(ctx, a, "galerie", "db", pgImportReq)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Import(ctx, a, "galerie", "db", pgImportReq); kindOf(err) != KindConflict {
		t.Errorf("second import: err = %v", err)
	}
	if e, ok := findEntry(f.auditActions(t), "import.request"); !ok || e.Source != audit.SourceUI || e.Data["request"] != res.RequestID {
		t.Errorf("import.request = %+v (found %v)", e, ok)
	}
	st, err := svc.ImportStatus(ctx, OwnerActor(org, SourceCLI), res.RequestID)
	if err != nil || st.State != ImportPending || st.App != "galerie" {
		t.Errorf("ImportStatus = %+v, %v", st, err)
	}
	if _, err := svc.ImportStatus(ctx, OwnerActor("other", SourceCLI), res.RequestID); kindOf(err) != KindNotFound {
		t.Errorf("other org: err = %v", err)
	}
}

func TestServiceLogsTelemetryOff(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	// Neither a follow nor a past read needs telemetry: an app held by no
	// node reads empty (a follow then waits for a node to hold it).
	follow, err := svc.Logs(ctx, OwnerActor(org, SourceCLI), "galerie", "", time.Hour, true)
	if err != nil {
		t.Fatalf("Logs follow: %v", err)
	}
	follow.Close()
	rc, err := svc.Logs(ctx, OwnerActor(org, SourceCLI), "galerie", "", time.Hour, false)
	if err != nil {
		t.Fatalf("Logs past: %v", err)
	}
	if b, err := io.ReadAll(rc); err != nil || len(b) != 0 {
		t.Errorf("Logs past = %q, %v", b, err)
	}
	rc.Close()
	if _, err := svc.Metrics(ctx, OwnerActor(org, SourceCLI), "galerie"); kindOf(err) != KindConflict {
		t.Errorf("Metrics: err = %v", err)
	}
	if _, err := svc.Logs(ctx, OwnerActor(org, SourceCLI), "Bad_App", "", time.Hour, false); kindOf(err) != KindInvalid {
		t.Errorf("Logs bad app: err = %v", err)
	}
	if _, err := svc.Logs(ctx, OwnerActor(org, SourceCLI), "galerie", "Bad_Svc", time.Hour, false); kindOf(err) != KindInvalid {
		t.Errorf("Logs bad service: err = %v", err)
	}
}

func TestServiceAudit(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	svc := f.srv.Service()
	if err := svc.SetEnv(ctx, OwnerActor(org, SourceUI), "galerie", "api.LOG_LEVEL", "debug"); err != nil {
		t.Fatal(err)
	}
	es, err := svc.Audit(ctx, OwnerActor(org, SourceCLI), AuditQuery{Source: SourceUI})
	if err != nil || len(es) != 1 || es[0].Action != "env.set" || es[0].Source != SourceUI {
		t.Errorf("Audit source=ui = %+v, %v", es, err)
	}
	es, err = svc.Audit(ctx, OwnerActor(org, SourceCLI), AuditQuery{Newest: true, Limit: 1})
	if err != nil || len(es) != 1 || es[0].Action != "env.set" {
		t.Errorf("Audit newest = %+v, %v", es, err)
	}
	if es, err := svc.Audit(ctx, OwnerActor("other", SourceCLI), AuditQuery{}); err != nil || len(es) != 0 {
		t.Errorf("other org Audit = %+v, %v", es, err)
	}
	if _, err := svc.Audit(ctx, OwnerActor(org, SourceCLI), AuditQuery{App: "Bad_App"}); kindOf(err) != KindInvalid {
		t.Errorf("bad app: err = %v", err)
	}
	if bad, err := svc.VerifyAudit(ctx, OwnerActor(org, SourceCLI)); err != nil || bad.FirstBad != 0 {
		t.Errorf("VerifyAudit = %+v, %v", bad, err)
	}
}

// A ServiceError whose kind maps to 500 (the zero Kind included) is
// internal: its message is logged, never sent.
func TestErrorStatusHidesInternalKinds(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	for _, k := range []Kind{0, Kind(99)} {
		buf.Reset()
		code, msg := ErrorStatus(&ServiceError{Kind: k, Message: "db path /var/lib/x"})
		if code != http.StatusInternalServerError || msg != "internal error" {
			t.Errorf("kind %d = %d %q", k, code, msg)
		}
		if !strings.Contains(buf.String(), "/var/lib/x") {
			t.Errorf("kind %d not logged: %q", k, buf.String())
		}
	}
}

func TestServiceAuthenticateRefusesNodeToken(t *testing.T) {
	f := newFixture(t, time.Second)
	if _, err := f.srv.Service().Authenticate(context.Background(), f.node.Token); !IsUnauthenticated(err) {
		t.Errorf("node token: err = %v", err)
	}
}

// An unknown access kind, or a perm route that needs no perm, is a
// programming error: guarding with it panics rather than serving the route
// unauthenticated.
func TestUnknownAccessPanics(t *testing.T) {
	f := newFixture(t, time.Second)
	for _, rt := range routeTable {
		switch {
		case rt.access.kind == byPerm && (rt.access.perms != 0 || rt.access == member || rt.access == orgOperator):
		case rt.access == operatorOnly, rt.access == nodeOnly, rt.access == anyone, rt.access == signedIn:
		default:
			t.Errorf("%s has access %+v", rt.pattern, rt.access)
		}
	}
	for _, a := range []access{{kind: 99}, {kind: byPerm}, {kind: byOperator, check: CheckOrg, perms: authz.SetOf(authz.OrgRead)}, {kind: byPerm, check: CheckOrg}, {kind: byPerm, check: CheckMember, perms: authz.SetOf(authz.OrgRead)}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("access %+v: no panic", a)
				}
			}()
			f.srv.guard(route{pattern: "GET /x", access: a}, func(http.ResponseWriter, *http.Request, principal) {})
		}()
	}
}

func TestContextWithSource(t *testing.T) {
	ctx := ContextWithSource(context.Background(), SourceUI)
	if got := audit.SourceFrom(ctx); got != SourceUI {
		t.Errorf("source = %q", got)
	}
}

// BackupNights counts, per local night, the current jobs with a successful
// backup run: runs on three of seven nights make three nights OK, and a
// night before the app's first deployment has no jobs.
func TestBackupNights(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	now := time.Now()
	at := func(daysAgo int) time.Time {
		l := now.In(time.Local)
		return time.Date(l.Year(), l.Month(), l.Day(), 3, 0, 0, 0, time.Local).AddDate(0, 0, -daysAgo)
	}
	post := func(res string, ok bool, kind string, when time.Time) {
		t.Helper()
		if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: res, Target: "local",
			Kind: kind, OK: ok, At: when}); err != nil {
			t.Fatal(err)
		}
	}
	// The app was first deployed six nights ago: the night before, it
	// had nothing to back up.
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE deployments SET started_at=? WHERE org_id=?`, at(5).UnixNano(), org); err != nil {
		t.Fatal(err)
	}
	for _, d := range []int{0, 2, 5} {
		post("db", true, backup.KindBackup, at(d))
		post("media", true, backup.KindBackup, at(d))
	}
	post("db", true, backup.KindBackup, at(5).Add(time.Hour)) // a second run counts once
	post("db", false, backup.KindBackup, at(1))               // failed: not OK
	post("media", true, backup.KindCheck, at(3))              // a check is not a backup
	post("db", true, backup.KindBackup, at(9))                // outside the window

	nights, err := svc.BackupNights(ctx, OwnerActor(org, SourceCLI), 7, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(nights) != 7 {
		t.Fatalf("nights = %d, want 7", len(nights))
	}
	okNights := 0
	for i, n := range nights {
		daysAgo := 6 - i
		if want := at(daysAgo).Format("2006-01-02"); n.Date != want {
			t.Errorf("night %d date = %s, want %s", i, n.Date, want)
		}
		wantTotal := 2
		if daysAgo == 6 {
			wantTotal = 0 // before the first deployment
		}
		if n.Total != wantTotal {
			t.Errorf("night %s total = %d, want %d", n.Date, n.Total, wantTotal)
		}
		wantOK := 0
		if daysAgo == 0 || daysAgo == 2 || daysAgo == 5 {
			wantOK = 2
			okNights++
		}
		if n.OK != wantOK {
			t.Errorf("night %s OK = %d, want %d", n.Date, n.OK, wantOK)
		}
	}
	if okNights != 3 {
		t.Errorf("OK nights = %d, want 3", okNights)
	}
	other, err := svc.BackupNights(ctx, OwnerActor("other", SourceCLI), 7, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range other {
		if n.OK != 0 || n.Total != 0 {
			t.Errorf("other org sees %+v", n)
		}
	}
}

// ReportedContainers reads the stored node reports of the org only, and
// CountContainers splits them into running, restarting and failed.
func TestReportedContainersAndDataVolumes(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation, Containers: []ContainerState{
		{Name: objName(t, f.st, org, "galerie", "api"), State: "running", Health: "healthy"},
		{Name: objName(t, f.st, org, "galerie", "web"), State: "restarting"},
		{Name: objName(t, f.st, org, "galerie", "caddy"), State: "exited", Error: "boom"},
		{Name: objName(t, f.st, org, "galerie", "db"), State: "running", Health: "unhealthy"},
	}}); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	cs, err := svc.ReportedContainers(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if got := CountContainers(cs); got != (ContainerCounts{Running: 1, Restarting: 1, Failed: 2}) {
		t.Errorf("counts = %+v (%d containers)", got, len(cs))
	}
	if other, err := svc.ReportedContainers(ctx, OwnerActor("other", SourceCLI)); err != nil || len(other) != 0 {
		t.Errorf("other org: %v, %v", other, err)
	}
	dv, err := svc.DataVolumes(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := dv[f.nodeID]; !ok || v.UsedBytes != 0 {
		t.Errorf("data volume = %+v (%v)", v, ok)
	}
	ds, err := svc.AppDomains(ctx, OwnerActor(org, SourceCLI))
	if err != nil || len(ds["galerie"]) == 0 {
		t.Errorf("AppDomains = %v, %v", ds, err)
	}
}

// A container belongs to the app whose service or resource names it
// exactly: apps foo and foo-bar do not share containers, and the platform's
// own containers belong to no app.
func TestAppContainerStatesMatchExactNames(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	for _, app := range []string{"foo", "foo-bar"} {
		spec := "name: " + app + "\nservices:\n  web:\n    image: nginx:1.27\n"
		if _, err := f.owner.Deploy(ctx, app, spec, nil); err != nil {
			t.Fatal(err)
		}
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation, Containers: []ContainerState{
		{Name: objName(t, f.st, org, "foo", "web"), State: "running"},
		{Name: objName(t, f.st, org, "foo", "bar-web"), State: "restarting"},
		{Name: "sg-otel", State: "running"},
	}}); err != nil {
		t.Fatal(err)
	}
	st, err := f.srv.Service().AppContainerStates(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if got := st["foo"]; got != (AppContainers{ContainerCounts: ContainerCounts{Running: 1}}) {
		t.Errorf("foo = %+v", got)
	}
	if got := st["foo-bar"]; got != (AppContainers{ContainerCounts: ContainerCounts{Restarting: 1}}) {
		t.Errorf("foo-bar = %+v", got)
	}
}

// What an offline node last reported is not shown: its containers are left
// out and its apps are Unknown.
func TestStaleReportsAreNotShown(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "foo", "name: foo\nservices:\n  web:\n    image: nginx:1.27\n", nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
		Containers: []ContainerState{{Name: objName(t, f.st, org, "foo", "web"), State: "running"}}}); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	if cs, _ := svc.ReportedContainers(ctx, OwnerActor(org, SourceCLI)); len(cs) != 1 {
		t.Fatalf("online node: %d containers", len(cs))
	}
	nodes, err := svc.Nodes(ctx, org)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("nodes: %v, %v", nodes, err)
	}
	n := nodes[0]
	if err := f.st.UpsertNode(ctx, store.Node{ID: n.ID, Name: n.Name, Arch: n.Arch, Location: n.Location,
		Availability: n.Availability, CPUs: n.CPUs, MemoryMB: n.MemoryMB,
		LastSeen: time.Now().Add(-NodeOnlineWithin - time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if cs, err := svc.ReportedContainers(ctx, OwnerActor(org, SourceCLI)); err != nil || len(cs) != 0 {
		t.Errorf("offline node: %v, %v", cs, err)
	}
	st, err := svc.AppContainerStates(ctx, OwnerActor(org, SourceCLI))
	if err != nil || !st["foo"].Unknown || st["foo"].Running != 0 {
		t.Errorf("foo on an offline node = %+v, %v", st["foo"], err)
	}
}

func TestBackupNightsAttemptedAndBounds(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
		Kind: backup.KindBackup, OK: false, Error: "boom", At: now}); err != nil {
		t.Fatal(err)
	}
	nights, err := f.srv.Service().BackupNights(ctx, OwnerActor(org, SourceCLI), 7, now)
	if err != nil {
		t.Fatal(err)
	}
	if last := nights[6]; last.OK != 0 || last.Attempted != 1 || last.Total != 2 {
		t.Errorf("today = %+v, want OK 0, Attempted 1, Total 2", last)
	}
	for _, n := range []int{0, MaxBackupNights + 1} {
		if _, err := f.srv.Service().BackupNights(ctx, OwnerActor(org, SourceCLI), n, now); kindOf(err) != KindInvalid {
			t.Errorf("n=%d: err = %v", n, err)
		}
	}
	if _, err := f.srv.Service().BackupNights(ctx, OwnerActor(org, SourceCLI), MaxBackupNights, now); err != nil {
		t.Errorf("n=%d: %v", MaxBackupNights, err)
	}
}

// An online node whose report could not list its containers leaves its
// apps Unknown, not Waiting.
func TestContainersUnknownMakesAppsUnknown(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "foo", "name: foo\nservices:\n  web:\n    image: nginx:1.27\n", nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation, ContainersUnknown: true}); err != nil {
		t.Fatal(err)
	}
	st, err := f.srv.Service().AppContainerStates(ctx, OwnerActor(org, SourceCLI))
	if err != nil || !st["foo"].Unknown {
		t.Errorf("foo = %+v, %v", st["foo"], err)
	}
}

func checklistByID(t *testing.T, f *fixture) map[string]ChecklistItem {
	t.Helper()
	items, err := f.srv.Service().Checklist(context.Background(), OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, len(items))
	m := map[string]ChecklistItem{}
	for i, it := range items {
		ids[i] = it.ID
		m[it.ID] = it
		if it.Title == "" || it.Explain == "" || it.Link == "" {
			t.Errorf("%s: title %q explain %q link %q: all must be set", it.ID, it.Title, it.Explain, it.Link)
		}
	}
	if !slices.Equal(ids, settings.ChecklistIDs) {
		t.Fatalf("items = %v, want %v", ids, settings.ChecklistIDs)
	}
	return m
}

func TestChecklistItems(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.Settings = map[string]any{} })
	ctx := context.Background()
	m := checklistByID(t, f)
	for id, it := range m {
		if it.Done || it.Dismissed {
			t.Errorf("fresh install: %s done %v dismissed %v", id, it.Done, it.Dismissed)
		}
		if it.Dismissable != (id != settings.ChecklistDomainRegistry) {
			t.Errorf("%s: dismissable = %v", id, it.Dismissable)
		}
	}
	if !strings.Contains(m["domain-registry"].Explain, "Deploys are refused") {
		t.Errorf("domain-registry explain = %q, want the registry's", m["domain-registry"].Explain)
	}

	// Domain alone is not enough; both are.
	mustSaveSettings(t, f, map[string]any{"domain": "example.com"}, false)
	if checklistByID(t, f)["domain-registry"].Done {
		t.Error("domain-registry done with the registry unset")
	}
	mustSaveSettings(t, f, map[string]any{"registry": "ghcr.io/example"}, false)
	if !checklistByID(t, f)["domain-registry"].Done {
		t.Error("domain-registry not done with both set")
	}

	// Cloudflare needs the switch and the companions.
	mustSaveSettings(t, f, map[string]any{"cloudflare.account_id": strings.Repeat("a", 32), "cloudflare.zones": []config.ZoneConf{{ID: strings.Repeat("b", 32), Name: "example.com"}}}, false)
	if checklistByID(t, f)["cloudflare"].Done {
		t.Error("cloudflare done while off")
	}
	mustSaveSettings(t, f, map[string]any{"cloudflare.api_token": "cf-token-value"}, false)
	mustSaveSettings(t, f, map[string]any{"cloudflare.enabled": true}, false)
	if !checklistByID(t, f)["cloudflare"].Done {
		t.Error("cloudflare not done when on with account, zone and token")
	}

	// Recovery key, off-box backup.
	if err := f.srv.Service().ConfirmRecoveryKey(ctx, OwnerActor(org, SourceUI)); err != nil {
		t.Fatal(err)
	}
	if !checklistByID(t, f)["recovery-key"].Done {
		t.Error("recovery-key not done after confirming")
	}
	local := config.TargetConf{Name: "local2", Repo: "/srv/restic", PasswordSecret: "LOCAL_PW"}
	if err := f.vault.Set(ctx, allApps(f.st, org), backup.PlatformApp, "LOCAL_PW", "pw", "owner"); err != nil {
		t.Fatal(err)
	}
	mustSaveSettings(t, f, map[string]any{"backup.targets": []config.TargetConf{local}, "backup.self_target": nil}, false)
	if checklistByID(t, f)["offbox-backup"].Done {
		t.Error("offbox-backup done with no self target")
	}
	b2 := b2Conf.Targets[0]
	b2.Repo = "rest:https://backup.example.com/bucket" // a new s3: target is refused
	if err := f.vault.Set(ctx, allApps(f.st, org), backup.PlatformApp, b2.PasswordSecret, b2Password, "owner"); err != nil {
		t.Fatal(err)
	}
	mustSaveSettings(t, f, map[string]any{"backup.targets": []config.TargetConf{b2}}, false)
	mustSaveSettings(t, f, map[string]any{"backup.self_target": b2.Name}, false)
	if !checklistByID(t, f)["offbox-backup"].Done {
		t.Error("offbox-backup not done with an off-box self target")
	}
}

func TestChecklistRegistryLoginAndFirstApp(t *testing.T) {
	f := newFixture(t, time.Second) // registry ghcr.io/example, one node
	ctx := context.Background()
	item := func(id string) ChecklistItem { return checklistByID(t, f)[id] }

	// Unknown (an older agent) is not logged in.
	if item("registry-login").Done {
		t.Error("registry-login done for a node that reported nothing")
	}
	if err := f.node.Report(ctx, f.nodeID, Report{RegistryHosts: []string{"docker.io"}}); err != nil {
		t.Fatal(err)
	}
	if item("registry-login").Done {
		t.Error("registry-login done for a node logged out of the registry")
	}
	if err := f.node.Report(ctx, f.nodeID, Report{RegistryHosts: []string{"ghcr.io"}}); err != nil {
		t.Fatal(err)
	}
	if !item("registry-login").Done {
		t.Error("registry-login not done with every node logged in")
	}
	// A second node that has not reported keeps it open.
	join, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(f.http.URL, "").Register(ctx, join, NodeInfo{Name: "box2", Arch: "amd64", Location: "home", Availability: "always-on", CPUs: 2, MemoryMB: 2048}, ""); err != nil {
		t.Fatal(err)
	}
	if item("registry-login").Done {
		t.Error("registry-login done with a node that has not reported")
	}

	if item("first-app").Done {
		t.Error("first-app done before any deploy")
	}
	if err := allApps(f.st, org).PutDeployment(ctx, store.Deployment{ID: "d1", OrgID: org, App: "galerie", State: DeployRunning, StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if item("first-app").Done {
		t.Error("first-app done with only a running deployment")
	}
	if err := allApps(f.st, org).PutDeployment(ctx, store.Deployment{ID: "d2", OrgID: org, App: "galerie", State: DeployDone, StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if !item("first-app").Done {
		t.Error("first-app not done with a done deployment")
	}
}

func TestChecklistNoNodes(t *testing.T) {
	st, err := storetest.Open(t, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := audit.New(st)
	svc := NewService(Options{Store: st, Audit: log, Vault: secrets.New(log)})
	items, err := svc.Checklist(context.Background(), OwnerActor(DefaultOrg, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.ID == "registry-login" && it.Done {
			t.Error("registry-login done with no nodes")
		}
	}
}

func TestChecklistExplainCopy(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.Settings = map[string]any{} })
	for id, it := range checklistByID(t, f) {
		if strings.Contains(it.Explain, "`") || strings.Contains(strings.ToLower(it.Explain), "below") || strings.Contains(it.Explain, "{") {
			t.Errorf("%s explain %q has a backtick, template syntax or 'below'", id, it.Explain)
		}
	}
}
