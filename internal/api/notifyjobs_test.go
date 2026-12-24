package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// deploySecret is a secret value of blog's that a failing container's
// error carries.
const deploySecret = "bl0g-depl0y-s3cret-value"

// outbox is org's pending events (box: the box's), oldest first.
func outbox(t *testing.T, f *fixture, o string, box bool) []store.NotifyEvent {
	t.Helper()
	es, err := allApps(f.st, o).PendingNotifyEvents(context.Background(), box, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// ofKind is the events of es of kind k.
func ofKind(es []store.NotifyEvent, k string) []store.NotifyEvent {
	var out []store.NotifyEvent
	for _, e := range es {
		if e.Kind == k {
			out = append(out, e)
		}
	}
	return out
}

// appID is the id of org's app called name.
func appID(t *testing.T, f *fixture, name string) string {
	t.Helper()
	id, err := allApps(f.st, org).AppIDByName(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// breakOutbox drops the notification outbox, so every raise fails.
func breakOutbox(t *testing.T, f *fixture) {
	t.Helper()
	if _, err := store.Unscoped(f.st, "test: break the outbox").ExecContext(context.Background(), `DROP TABLE notify_events`); err != nil {
		t.Fatal(err)
	}
}

// failBlog deploys blog and has the node report its container failing
// with an error carrying deploySecret; it returns the deployment's id.
func failBlog(t *testing.T, f *fixture) string {
	t.Helper()
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "blog", "TOKEN", deploySecret, "owner"); err != nil {
		t.Fatal(err)
	}
	dep, err := f.owner.Deploy(ctx, "blog", blogSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
		Containers: []ContainerState{{Name: objName(t, f.st, org, "blog", "site"), State: "exited",
			Error: "start failed: bad token " + deploySecret}}}); err != nil {
		t.Fatal(err)
	}
	return dep
}

// scheduledRun inserts a running scheduled run of galerie's job nightly on
// the fixture's node.
func scheduledRun(t *testing.T, f *fixture, id string) {
	t.Helper()
	now := time.Now()
	if err := allApps(f.st, org).InsertRun(context.Background(), store.Run{Org: org, ID: id, App: "galerie", Service: "api",
		Job: "nightly", Trigger: store.TriggerSchedule, Actor: "scheduler", NodeID: f.nodeID, Image: "img",
		Command: []string{"true"}, Timeout: time.Hour, State: store.RunRunning, CreatedAt: now, FetchedAt: now, StartedAt: now}); err != nil {
		t.Fatal(err)
	}
}

// With the outbox gone, a node's report of a deploy's end, a backup result
// and a run's end still answer 2xx, leave their final state and audit
// entry, and only log the event as dropped.
func TestRaiseNeverFailsTheJob(t *testing.T) {
	ctx := context.Background()
	t.Run("deploy", func(t *testing.T) {
		f := newFixture(t, time.Second)
		breakOutbox(t, f)
		buf := captureLog(t)
		dep := failBlog(t, f)
		if d := latest(t, f, "blog"); d.ID != dep || d.State != DeployFailed {
			t.Errorf("deployment = %+v", d)
		}
		if e, ok := findEntry(f.auditActions(t), "deploy.failed"); !ok || e.Data["deployment"] != dep {
			t.Errorf("deploy.failed = %+v (found %v)", e, ok)
		}
		if !strings.Contains(buf.String(), "notify: event dropped: deploy.failed") {
			t.Errorf("log = %q", buf.String())
		}
	})
	t.Run("backup", func(t *testing.T) {
		f := newBackupFixture(t, b2Conf)
		if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
			t.Fatal(err)
		}
		breakOutbox(t, f)
		buf := captureLog(t)
		if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
			Kind: backup.KindBackup, OK: false, Error: "restic: exit status 1", At: time.Now()}); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := store.Unscoped(f.st, "test: the recorded backup run").QueryRowContext(ctx,
			`SELECT COUNT(*) FROM backup_runs WHERE app='galerie' AND resource='db' AND ok=0`).Scan(&n); err != nil || n != 1 {
			t.Errorf("failed backup runs = %d, %v", n, err)
		}
		if _, ok := findEntry(f.auditActions(t), "backup.failed"); !ok {
			t.Error("no backup.failed entry")
		}
		if !strings.Contains(buf.String(), "notify: event dropped: backup.failed") {
			t.Errorf("log = %q", buf.String())
		}
	})
	t.Run("run", func(t *testing.T) {
		f := runnableGalerie(t)
		scheduledRun(t, f, "rn-00000000000000b1")
		breakOutbox(t, f)
		buf := captureLog(t)
		if err := f.node.FinishRun(ctx, f.nodeID, "rn-00000000000000b1", RunFinish{State: store.RunFailed, Error: "exit status 2"}); err != nil {
			t.Fatal(err)
		}
		info, err := f.owner.Run(ctx, "rn-00000000000000b1")
		if err != nil || info.State != store.RunFailed {
			t.Errorf("run = %+v, %v", info, err)
		}
		if e, ok := findEntry(f.auditActions(t), "run.finished"); !ok || e.Data["run"] != "rn-00000000000000b1" {
			t.Errorf("run.finished = %+v (found %v)", e, ok)
		}
		if !strings.Contains(buf.String(), "notify: event dropped: job.failed") {
			t.Errorf("log = %q", buf.String())
		}
	})
	t.Run("job record", func(t *testing.T) {
		f := deployedGalerie(t)
		breakOutbox(t, f)
		buf := captureLog(t)
		j := spec.Job{Service: "api", Command: []string{"true"}}
		if err := f.srv.Service().recordJobRun(ctx, allApps(f.st, org), "galerie", "nightly", j, store.RunFailed,
			"could not start: no node", time.Now(), func(*store.Store) error { return nil }); err != nil {
			t.Fatal(err)
		}
		runs, err := allApps(f.st, org).Runs(ctx, "galerie", "nightly", 0)
		if err != nil || len(runs) != 1 || runs[0].State != store.RunFailed {
			t.Errorf("runs = %+v, %v", runs, err)
		}
		if e, ok := findEntry(f.auditActions(t), "run.finished"); !ok || e.Data["job"] != "nightly" {
			t.Errorf("run.finished = %+v (found %v)", e, ok)
		}
		if !strings.Contains(buf.String(), "notify: event dropped: job.failed") {
			t.Errorf("log = %q", buf.String())
		}
	})
	t.Run("self backup", func(t *testing.T) {
		conf := b2Conf
		conf.SelfTarget = "b2"
		f := newBackupFixture(t, conf)
		breakOutbox(t, f)
		buf := captureLog(t)
		if err := f.srv.RecordSelfBackup(ctx, org, backup.Result{App: backup.SelfApp, Resource: backup.SelfResource,
			Target: "b2", Kind: backup.KindBackup, OK: false, Error: "restic backup: exit status 1", At: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := store.Unscoped(f.st, "test: the recorded self backup run").QueryRowContext(ctx,
			`SELECT COUNT(*) FROM backup_runs WHERE app=? AND ok=0`, backup.SelfApp).Scan(&n); err != nil || n != 1 {
			t.Errorf("failed self backup runs = %d, %v", n, err)
		}
		if _, ok := findEntry(f.auditActions(t), "backup.failed"); !ok {
			t.Error("no backup.failed entry")
		}
		if !strings.Contains(buf.String(), "notify: event dropped: backup.failed") {
			t.Errorf("log = %q", buf.String())
		}
	})
}

// straddle is a secret value that an error carries across byte
// maxRunError, where the stored error is cut.
const straddle = "Q7straddl3-s3cret-acr0ss-the-cut"

// straddling is an error whose secret value starts 10 bytes before the
// cut of a stored error.
func straddling() string {
	return strings.Repeat("x", maxRunError-10) + straddle + " and more"
}

// noPrefixOf fails if body holds any prefix (two bytes or more) of
// straddle.
func noPrefixOf(t *testing.T, what, body string) {
	t.Helper()
	if body == "" {
		t.Errorf("%s: no body", what)
	}
	for k := 2; k <= len(straddle); k++ {
		if strings.Contains(body, straddle[:k]) {
			t.Errorf("%s: body holds %q of the secret", what, straddle[:k])
			return
		}
	}
}

// An error is redacted before it is cut: a secret across the stored
// error's cut leaves no prefix of itself in the event's body, for a
// backup result and for a scheduled run's end.
func TestBodyRedactedBeforeCut(t *testing.T) {
	ctx := context.Background()
	t.Run("backup", func(t *testing.T) {
		f := newBackupFixture(t, b2Conf)
		if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
			t.Fatal(err)
		}
		if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "STRADDLE", straddle, "owner"); err != nil {
			t.Fatal(err)
		}
		if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
			Kind: backup.KindBackup, OK: false, Error: straddling(), At: time.Now()}); err != nil {
			t.Fatal(err)
		}
		es := ofKind(outbox(t, f, org, false), "backup.failed")
		if len(es) != 1 {
			t.Fatalf("backup.failed = %+v", es)
		}
		noPrefixOf(t, "backup.failed", es[0].Body)
	})
	t.Run("run", func(t *testing.T) {
		f := runnableGalerie(t)
		if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "STRADDLE", straddle, "owner"); err != nil {
			t.Fatal(err)
		}
		scheduledRun(t, f, "rn-00000000000000e1")
		if err := f.node.FinishRun(ctx, f.nodeID, "rn-00000000000000e1", RunFinish{State: store.RunFailed, Error: straddling()}); err != nil {
			t.Fatal(err)
		}
		es := ofKind(outbox(t, f, org, false), "job.failed")
		if len(es) != 1 {
			t.Fatalf("job.failed = %+v", es)
		}
		noPrefixOf(t, "job.failed", es[0].Body)
	})
}

// A failed deployment puts one deploy.failed in the outbox, of the app's
// id, its error redacted of the app's secret value.
func TestDeployFailedRaised(t *testing.T) {
	f := newFixture(t, time.Second)
	dep := failBlog(t, f)
	es := outbox(t, f, org, false)
	failed := ofKind(es, "deploy.failed")
	if len(failed) != 1 {
		t.Fatalf("deploy.failed events = %+v", es)
	}
	e := failed[0]
	if e.AppID != appID(t, f, "blog") || e.App != "blog" || e.Subject != "" || !strings.HasSuffix(e.Body, "\n\nDeployment "+dep+".") || e.Link != "/apps/blog" ||
		e.Severity != "critical" || e.Title != "blog: deploy failed" {
		t.Errorf("event = %+v", e)
	}
	if strings.Contains(e.Body, deploySecret) || strings.Contains(e.Body, "bad token") || !strings.Contains(e.Body, reasonUnknown) {
		t.Errorf("body = %q", e.Body)
	}
	if n := len(ofKind(es, "deploy.succeeded")); n != 0 {
		t.Errorf("deploy.succeeded events = %d", n)
	}
}

// A deployment that another supersedes raises nothing; only a deployment
// that ends does.
func TestSupersededRaisesNothing(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	second, err := f.owner.Deploy(ctx, "blog", strings.Replace(blogSpec, "1.27", "1.28", 1), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findEntry(f.auditActions(t), "deploy.failed"); !ok {
		t.Fatal("the first deployment was not superseded")
	}
	if es := outbox(t, f, org, false); len(es) != 0 {
		t.Errorf("events after a supersede = %+v", es)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
		Containers: []ContainerState{{Name: objName(t, f.st, org, "blog", "site"), State: "running", Health: "healthy"}}}); err != nil {
		t.Fatal(err)
	}
	es := outbox(t, f, org, false)
	if len(es) != 1 || es[0].Kind != "deploy.succeeded" || es[0].Body != "Deployment "+second+"." {
		t.Errorf("events after the second ends = %+v", es)
	}
}

// A failed backup raises backup.failed, a later success backup.recovered,
// both of resource@target and the app's id, and both reach the owner's
// inbox. A passing check recovers nothing of the backups.
func TestBackupFailThenRecover(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	owner := putMember(t, f.st, org, "ada", RoleOwner, false)
	svc := f.srv.Service()
	post := func(kind string, ok bool, why string) {
		t.Helper()
		if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
			Kind: kind, OK: ok, Error: why, At: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	inbox := func() []string {
		t.Helper()
		es, err := allApps(f.st, org).Inbox(ctx, owner.ID, store.InboxFilter{})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for i := len(es) - 1; i >= 0; i-- {
			out = append(out, es[i].Event.Kind+":"+es[i].Event.Subject)
		}
		return out
	}
	id := appID(t, f, "galerie")

	post(backup.KindBackup, false, "restic: exit status 1 "+sessionSecret)
	es := outbox(t, f, org, false)
	if len(es) != 1 || es[0].Kind != "backup.failed" || es[0].Subject != "db@local" || es[0].AppID != id ||
		es[0].Link != "/backups" || strings.Contains(es[0].Body, sessionSecret) {
		t.Fatalf("after a failure: %+v", es)
	}
	if err := svc.NotifyDeliver(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	post(backup.KindCheck, true, "")
	for _, e := range outbox(t, f, org, false) {
		if e.Subject == "db@local" {
			t.Errorf("a passing check raised %+v", e)
		}
	}
	if err := svc.NotifyDeliver(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	post(backup.KindBackup, true, "")
	es = outbox(t, f, org, false)
	if len(es) != 1 || es[0].Kind != "backup.recovered" || es[0].Subject != "db@local" || es[0].AppID != id {
		t.Fatalf("after a success: %+v", es)
	}
	if err := svc.NotifyDeliver(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, want := inbox(), []string{"backup.failed:db@local", "backup.recovered:db@local"}; !eq(got, want) {
		t.Errorf("owner's inbox = %v, want %v", got, want)
	}
}

// The control plane's own failed backup is a box event, to operators,
// with no app; its success raises the box's recovery.
func TestSelfBackupFailureIsABoxEvent(t *testing.T) {
	conf := b2Conf
	conf.SelfTarget = "b2"
	f := newBackupFixture(t, conf)
	ctx := context.Background()
	rec := func(ok bool, why string) {
		t.Helper()
		if err := f.srv.RecordSelfBackup(ctx, org, backup.Result{App: backup.SelfApp, Resource: backup.SelfResource,
			Target: "b2", Kind: backup.KindBackup, OK: ok, Error: why, At: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	rec(false, "restic backup: exit status 1 "+b2Password)
	if es := outbox(t, f, org, false); len(es) != 0 {
		t.Errorf("app events = %+v", es)
	}
	es := outbox(t, f, org, true)
	if len(es) != 1 || es[0].Kind != "backup.failed" || !es[0].Box || es[0].AppID != "" ||
		es[0].Subject != "control plane@b2" || es[0].Title != "backup of control plane@b2 failed" ||
		strings.Contains(es[0].Body, b2Password) {
		t.Fatalf("box events = %+v", es)
	}
	rec(true, "")
	es = outbox(t, f, org, true)
	if len(es) != 2 || es[1].Kind != "backup.recovered" || es[1].Subject != "control plane@b2" {
		t.Errorf("box events after a success = %+v", es)
	}
}

// A run a person started that fails raises nothing; a scheduled run that
// fails raises job.failed, of the job and the app's id.
func TestManualRunFailureRaisesNothing(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	id := fetchAndStart(t, f)
	if err := f.node.FinishRun(ctx, f.nodeID, id, RunFinish{State: store.RunFailed, Error: "exit status 3"}); err != nil {
		t.Fatal(err)
	}
	if es := ofKind(outbox(t, f, org, false), "job.failed"); len(es) != 0 {
		t.Errorf("a manual run raised %+v", es)
	}
	scheduledRun(t, f, "rn-00000000000000c1")
	if err := f.node.FinishRun(ctx, f.nodeID, "rn-00000000000000c1", RunFinish{State: store.RunTimedOut,
		Error: "timed out holding " + runExtraSecret}); err != nil {
		t.Fatal(err)
	}
	es := ofKind(outbox(t, f, org, false), "job.failed")
	if len(es) != 1 || es[0].Subject != "nightly" || es[0].AppID != appID(t, f, "galerie") ||
		es[0].Link != "/apps/galerie/runs/rn-00000000000000c1" || strings.Contains(es[0].Body, runExtraSecret) {
		t.Errorf("job.failed = %+v", es)
	}
}

// A scheduled run found lost raises job.failed, even when a person's read
// sweeps it; a lost manual run raises nothing.
func TestLostScheduledRunRaised(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	old := time.Now().Add(-48 * time.Hour)
	for _, r := range []struct{ id, trigger string }{{"rn-00000000000000d1", store.TriggerSchedule}, {"rn-00000000000000d2", store.TriggerManual}} {
		if err := allApps(f.st, org).InsertRun(ctx, store.Run{Org: org, ID: r.id, App: "galerie", Service: "api",
			Job: "nightly", Trigger: r.trigger, Actor: "scheduler", Image: "img", Command: []string{"true"},
			Timeout: time.Hour, State: store.RunQueued, CreatedAt: old}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.owner.Runs(ctx, "galerie", ""); err != nil {
		t.Fatal(err)
	}
	es := ofKind(outbox(t, f, org, false), "job.failed")
	if len(es) != 1 || es[0].Subject != "nightly" || es[0].Link != "/apps/galerie/runs/rn-00000000000000d1" {
		t.Errorf("job.failed = %+v", es)
	}
}

// A restore check that failed is closed by a check that passes, never by a
// backup that succeeds: the backup says nothing of whether it can be restored.
func TestFailedCheckRecoversOnlyByACheck(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	owner := putMember(t, f.st, org, "ada", RoleOwner, false)
	svc := f.srv.Service()
	post := func(kind string, ok bool) {
		t.Helper()
		why := ""
		if !ok {
			why = "restic check: exit status 1"
		}
		if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
			Kind: kind, OK: ok, Error: why, At: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := svc.NotifyDeliver(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	inbox := func() []string {
		t.Helper()
		es, err := allApps(f.st, org).Inbox(ctx, owner.ID, store.InboxFilter{})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for i := len(es) - 1; i >= 0; i-- {
			out = append(out, es[i].Event.Kind+":"+es[i].Event.Subject)
		}
		return out
	}
	post(backup.KindCheck, false)
	post(backup.KindBackup, true)
	if got, want := inbox(), []string{"backup.failed:db@local (restore check)"}; !eq(got, want) {
		t.Errorf("after a good backup: inbox = %v, want %v", got, want)
	}
	post(backup.KindCheckFull, true)
	if got, want := inbox(), []string{"backup.failed:db@local (restore check)", "backup.recovered:db@local (restore check)"}; !eq(got, want) {
		t.Errorf("after a good check: inbox = %v, want %v", got, want)
	}
}
