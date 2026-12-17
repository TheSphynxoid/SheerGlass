package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const b2Password = "b2-r3stic-p4ssword"

var b2Conf = config.BackupConf{Schedule: "0 3 * * *", Targets: []config.TargetConf{
	{Name: "b2", Repo: "rest:https://backup.example.com/bucket", PasswordSecret: "B2_RESTIC_PASSWORD", Offbox: true, PricePerGBMonth: 0.006},
	{Name: "nas", Repo: "/mnt/nas/restic", PasswordSecret: "NAS_RESTIC_PASSWORD"},
}}

// newBackupFixture is a fixture with the b2 and nas targets configured and
// b2's password set.
func newBackupFixture(t *testing.T, conf config.BackupConf) *fixture {
	t.Helper()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Settings["backup.schedule"] = conf.Schedule
		o.Settings["backup.targets"] = conf.Targets
		o.Settings["backup.self_target"] = conf.SelfTarget
	})
	if err := f.vault.Set(context.Background(), allApps(f.st, org), backup.PlatformApp, "B2_RESTIC_PASSWORD", b2Password, "owner"); err != nil {
		t.Fatal(err)
	}
	return f
}

// galerieWith is the galerie spec with extra lines under resource media.
func galerieWith(t *testing.T, media string) string {
	t.Helper()
	s := galerieSpec(t)
	const anchor = "      owner: \"10001:10001\"\n"
	if !strings.Contains(s, anchor) {
		t.Fatal("galerie spec changed: media owner line not found")
	}
	return strings.Replace(s, anchor, anchor+media, 1)
}

func jobOf(a *model.Assignment, resource string) (model.BackupJob, bool) {
	for _, j := range a.Backups {
		if j.Resource == resource {
			return j, true
		}
	}
	return model.BackupJob{}, false
}

func TestDeployPlansBackupJobs(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieWith(t, "    backup:\n      offbox: b2\n"), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	local, err := f.vault.Resolve(ctx, allApps(f.st, org), backup.PlatformApp, backup.LocalPasswordSecret)
	if err != nil || local == "" {
		t.Fatalf("local restic password not generated: %v", err)
	}
	db, ok := jobOf(a, "db")
	wantDB := model.BackupJob{Org: org, App: "galerie", Resource: "db", Kind: model.BackupPostgres,
		Container: objName(t, f.st, org, "galerie", "db"), User: "galerie", Database: "galerie", Schedule: "0 3 * * *",
		Targets: []model.BackupTarget{{Name: "local", Repo: "backups/restic", Password: local}}}
	if !ok || !jobsEqual(db, wantDB) {
		t.Errorf("db job = %+v, want %+v", db, wantDB)
	}
	media, ok := jobOf(a, "media")
	wantMedia := model.BackupJob{Org: org, App: "galerie", Resource: "media", Kind: model.BackupVolume,
		Path: "default/galerie/media", Schedule: "0 3 * * *",
		Targets: []model.BackupTarget{{Name: "local", Repo: "backups/restic", Password: local},
			{Name: "b2", Repo: "rest:https://backup.example.com/bucket", Password: b2Password, Offbox: true}}}
	if !ok || !jobsEqual(media, wantMedia) {
		t.Errorf("media job = %+v, want %+v", media, wantMedia)
	}
	for _, e := range f.auditActions(t) {
		if s := e.Action + e.Target + toJSON(t, e.Data); strings.Contains(s, local) || strings.Contains(s, b2Password) {
			t.Errorf("restic password in audit entry %+v", e)
		}
	}

	// Redeploying keeps the generated password.
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	b, err := f.node.Assignment(ctx, f.nodeID, a.Generation)
	if err != nil {
		t.Fatal(err)
	}
	if j, _ := jobOf(b, "media"); len(j.Targets) != 1 || j.Targets[0].Password != local {
		t.Errorf("media job after dropping offbox = %+v", j)
	}
}

func jobsEqual(a, b model.BackupJob) bool {
	return a.Org == b.Org && a.App == b.App && a.Resource == b.Resource && a.Kind == b.Kind &&
		a.Container == b.Container && a.Path == b.Path && a.User == b.User && a.Database == b.Database &&
		a.Schedule == b.Schedule && a.Off == b.Off && slices.Equal(a.Targets, b.Targets)
}

func TestDeployRefusesUnusableOffboxTarget(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	for offbox, want := range map[string]string{
		"nope": "not a configured backup target",
		"nas":  "not an off-box target",
	} {
		_, err := f.owner.Deploy(ctx, "galerie", galerieWith(t, "    backup:\n      offbox: "+offbox+"\n"), galerieImages)
		wantStatus(t, err, http.StatusBadRequest)
		if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), offbox) {
			t.Errorf("offbox %s: %v, want %q", offbox, err, want)
		}
	}
	conf := b2Conf
	conf.Targets = append([]config.TargetConf(nil), b2Conf.Targets...)
	conf.Targets[1].Offbox = true
	f2 := newBackupFixture(t, conf) // nas is off-box, but its password is not set
	_, err := f2.owner.Deploy(ctx, "galerie", galerieWith(t, "    backup:\n      offbox: nas\n"), galerieImages)
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "NAS_RESTIC_PASSWORD") {
		t.Errorf("missing password: %v", err)
	}
}

func TestBackupOffPlansOffJob(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieWith(t, "    backup:\n      off: true\n"), galerieImages); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	j, ok := jobOf(a, "media")
	if !ok || !j.Off || len(j.Targets) != 0 {
		t.Errorf("media job = %+v, want off without targets", j)
	}
	bs, err := f.owner.Backups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st := statusOf(bs, "galerie/media"); st.State != backup.StateOff {
		t.Errorf("media status = %+v", st)
	}
	_, err = f.owner.RunBackup(ctx, "galerie", "media")
	wantStatus(t, err, http.StatusConflict)
}

func statusOf(bs []BackupStatus, resource string) BackupStatus {
	for _, b := range bs {
		if b.Resource == resource {
			return b
		}
	}
	return BackupStatus{}
}

func TestBackupResultsStatusAndAudit(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieWith(t, "    backup:\n      offbox: b2\n"), galerieImages); err != nil {
		t.Fatal(err)
	}
	st, err := f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Backups) != 2 || statusOf(st.Backups, "galerie/db").State != backup.StateUnverified {
		t.Errorf("status backups before any run = %+v", st.Backups)
	}
	if st.SelfBackup != backup.NoSelfBackup || st.SelfBackupState != backup.SelfNone || st.SelfBackupTarget != "" {
		t.Errorf("self_backup = %q, state %q, target %q", st.SelfBackup, st.SelfBackupState, st.SelfBackupTarget)
	}
	if got := statusOf(st.Backups, "galerie/db").Targets; len(got) == 0 || got[0] != "local" {
		t.Errorf("galerie/db targets = %v, want local first", got)
	}

	now := time.Now().UTC()
	post := func(r BackupResult) {
		t.Helper()
		if err := f.node.BackupResult(ctx, f.nodeID, r); err != nil {
			t.Fatal(err)
		}
	}
	post(BackupResult{App: "galerie", Resource: "db", Target: "local", Kind: backup.KindBackup, OK: true, SizeBytes: 5e8, At: now})
	post(BackupResult{App: "galerie", Resource: "db", Target: "local", Kind: backup.KindCheck, OK: true, At: now})
	for _, target := range []string{"local", "b2"} {
		post(BackupResult{App: "galerie", Resource: "media", Target: target, Kind: backup.KindBackup, OK: true, SizeBytes: 3e9, At: now})
		post(BackupResult{App: "galerie", Resource: "media", Target: target, Kind: backup.KindCheck, OK: true, At: now})
	}
	bs, err := f.owner.Backups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s := statusOf(bs, "galerie/db"); s.State != backup.StateOnBoxOnly || s.SizeBytes != 5e8 {
		t.Errorf("db = %+v, want on-box-only", s)
	}
	if s := statusOf(bs, "galerie/media"); s.State != backup.StateProtectedOffbox || s.EstMonthlyCost != "0.02/month" {
		t.Errorf("media = %+v, want protected-offbox with a cost", s)
	}

	// A failure later shows, however many successes came before.
	post(BackupResult{App: "galerie", Resource: "media", Target: "b2", Kind: backup.KindBackup, OK: false,
		Error: "restic backup: exit status 1: Fatal: unable to save snapshot", At: now.Add(time.Minute)})
	bs, err = f.owner.Backups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s := statusOf(bs, "galerie/media"); s.State != backup.StateFailed || !strings.Contains(s.LastError, "unable to save") {
		t.Errorf("media after failure = %+v", s)
	}
	es := f.auditActions(t)
	if e, ok := findEntry(es, "backup.failed"); !ok || e.Target != "galerie/media" || e.Data["target"] != "b2" ||
		!strings.HasPrefix(e.Actor, "node:") {
		t.Errorf("backup.failed = %+v (found %v)", e, ok)
	}
	if _, ok := findEntry(es, "backup.ok"); !ok {
		t.Error("no backup.ok entry")
	}
	if e, ok := findEntry(es, "backup.check"); !ok || e.Data["ok"] != true {
		t.Errorf("backup.check = %+v (found %v)", e, ok)
	}
	for _, e := range es {
		if s := toJSON(t, e.Data); strings.Contains(s, b2Password) {
			t.Errorf("password in audit %+v", e)
		}
	}
}

func TestBackupResultRejectsWhatTheNodeDoesNotHold(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	for _, r := range []BackupResult{
		{App: "galerie", Resource: "nope", Target: "local", Kind: backup.KindBackup, OK: true},
		{App: "galerie", Resource: "db", Target: "b2", Kind: backup.KindBackup, OK: true},
		{App: "galerie", Resource: "db", Target: "local", Kind: "restore", OK: true},
	} {
		wantStatus(t, f.node.BackupResult(ctx, f.nodeID, r), http.StatusBadRequest)
	}
	wantStatus(t, f.owner.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
		Kind: backup.KindBackup, OK: true}), http.StatusForbidden)
}

// A result naming its job's organisation is recorded; one naming another
// organisation is refused with the text of a job the node does not hold,
// so it names nothing of the other organisation.
func TestBackupResultOrgMustMatchTheJob(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	ok := BackupResult{Org: org, App: "galerie", Resource: "db", Target: "local", Kind: backup.KindBackup, OK: true, At: time.Now().UTC()}
	if err := f.node.BackupResult(ctx, f.nodeID, ok); err != nil {
		t.Fatalf("a result of the job's organisation: %v", err)
	}
	other := ok
	other.Org = "o-elsewhere"
	err := f.node.BackupResult(ctx, f.nodeID, other)
	wantStatus(t, err, http.StatusBadRequest)
	unknown := ok
	unknown.Resource = "nope"
	uerr := f.node.BackupResult(ctx, f.nodeID, unknown)
	wantStatus(t, uerr, http.StatusBadRequest)
	if got, want := err.Error(), strings.ReplaceAll(uerr.Error(), "galerie/nope", "galerie/db"); got != want {
		t.Errorf("another organisation's result: %q, want the unknown job's text %q", got, want)
	}
	if strings.Contains(err.Error(), "o-elsewhere") {
		t.Errorf("refusal names the organisation: %q", err)
	}
}

func TestBackupRequests(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	runID, err := f.owner.RunBackup(ctx, "galerie", "db")
	if err != nil {
		t.Fatal(err)
	}
	checkID, err := f.owner.CheckBackup(ctx, "galerie", "media", true)
	if err != nil {
		t.Fatal(err)
	}
	reqs, err := f.node.BackupRequests(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	want := []BackupRequest{
		{ID: runID, Org: org, App: "galerie", Resource: "db", Kind: backup.KindBackup},
		{ID: checkID, Org: org, App: "galerie", Resource: "media", Kind: backup.KindCheckFull},
	}
	if !slices.Equal(reqs, want) {
		t.Fatalf("requests = %+v, want %+v", reqs, want)
	}
	if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{RequestID: runID, App: "galerie", Resource: "db",
		Target: "local", Kind: backup.KindBackup, OK: true, At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	reqs, err = f.node.BackupRequests(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 1 || reqs[0].ID != checkID {
		t.Errorf("requests after a result = %+v", reqs)
	}
	if e, ok := findEntry(f.auditActions(t), "backup.request"); !ok || e.Actor != "owner" {
		t.Errorf("backup.request = %+v (found %v)", e, ok)
	}
	_, err = f.owner.RunBackup(ctx, "galerie", "nope")
	wantStatus(t, err, http.StatusNotFound)
	_, err = f.node.RunBackup(ctx, "galerie", "db")
	wantStatus(t, err, http.StatusForbidden)
}

func TestSelfBackupRecordedAndShown(t *testing.T) {
	conf := b2Conf
	conf.SelfTarget = "b2"
	f := newBackupFixture(t, conf)
	ctx := context.Background()
	tgt, err := f.srv.SelfBackupTarget(ctx, org)
	if err != nil || tgt == nil || tgt.Name != "b2" || tgt.Password != b2Password || !tgt.Offbox {
		t.Fatalf("self target = %+v, %v", tgt, err)
	}
	st, err := f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.SelfBackup, "has not run yet") {
		t.Errorf("self_backup before a run = %q", st.SelfBackup)
	}
	if err := f.srv.RecordSelfBackup(ctx, org, backup.Result{App: backup.SelfApp, Resource: backup.SelfResource,
		Target: "b2", Kind: backup.KindBackup, OK: true, At: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if st, err = f.owner.Status(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.SelfBackup, "backed up off-box to b2") {
		t.Errorf("self_backup = %q", st.SelfBackup)
	}
	if len(st.Backups) != 0 {
		t.Errorf("the state backup is listed as a resource: %+v", st.Backups)
	}
	if e, ok := findEntry(f.auditActions(t), "backup.ok"); !ok || e.Target != "_platform/state" || e.Actor != "sheerglass" {
		t.Errorf("backup.ok = %+v (found %v)", e, ok)
	}

	// No password: an error naming the secret, never a value.
	conf.SelfTarget = "nas"
	conf.Targets = append([]config.TargetConf(nil), b2Conf.Targets...)
	conf.Targets[1].Offbox = true
	f2 := newBackupFixture(t, conf)
	if _, err := f2.srv.SelfBackupTarget(ctx, org); err == nil || !strings.Contains(err.Error(), "NAS_RESTIC_PASSWORD") {
		t.Errorf("self target without a password: %v", err)
	}
}

func TestPlatformSecretsSettableNotRevealable(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if err := f.owner.SetSecret(ctx, backup.PlatformApp, "NAS_RESTIC_PASSWORD", "n4s-value"); err != nil {
		t.Fatal(err)
	}
	if v, err := f.vault.Resolve(ctx, allApps(f.st, org), backup.PlatformApp, "NAS_RESTIC_PASSWORD"); err != nil || v != "n4s-value" {
		t.Errorf("stored = %q, %v", v, err)
	}
	v, err := f.owner.RevealSecret(ctx, backup.PlatformApp, "NAS_RESTIC_PASSWORD")
	wantStatus(t, err, http.StatusForbidden)
	if v != "" || strings.Contains(err.Error(), "n4s-value") {
		t.Errorf("reveal leaked %q / %v", v, err)
	}
	e, ok := findEntry(f.auditActions(t), "secret.reveal_refused")
	if !ok || e.Actor != "owner" || e.Target != backup.PlatformApp+"/NAS_RESTIC_PASSWORD" {
		t.Errorf("refusal audit = %+v (found %v)", e, ok)
	}
	if _, ok := findEntry(f.auditActions(t), "secret.reveal"); ok {
		t.Error("a platform secret reveal was audited as done")
	}
	_, err = f.owner.Env(ctx, backup.PlatformApp)
	wantStatus(t, err, http.StatusBadRequest)
}

func TestFailedCheckAuditsBackupFailed(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{backup.KindCheck, backup.KindCheckFull} {
		if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
			Kind: kind, OK: false, Error: "pg_restore exited with code 1", At: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	var kinds []any
	for _, e := range f.auditActions(t) {
		if e.Action == "backup.failed" {
			kinds = append(kinds, e.Data["kind"])
		}
		if e.Action == "backup.check" {
			t.Errorf("failed check audited as %+v", e)
		}
	}
	if !slices.Equal(kinds, []any{backup.KindCheck, backup.KindCheckFull}) {
		t.Errorf("backup.failed kinds = %v", kinds)
	}
}

func TestLocalResticPasswordNotOverwritable(t *testing.T) {
	f := newBackupFixture(t, b2Conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	before, err := f.vault.Resolve(ctx, allApps(f.st, org), backup.PlatformApp, backup.LocalPasswordSecret)
	if err != nil {
		t.Fatal(err)
	}
	err = f.owner.SetSecret(ctx, backup.PlatformApp, backup.LocalPasswordSecret, "0verwr1te-value")
	wantStatus(t, err, http.StatusConflict)
	if !strings.Contains(err.Error(), "unreadable") || strings.Contains(err.Error(), "0verwr1te-value") {
		t.Errorf("refusal = %v", err)
	}
	if after, _ := f.vault.Resolve(ctx, allApps(f.st, org), backup.PlatformApp, backup.LocalPasswordSecret); after != before {
		t.Error("local restic password changed")
	}
	e, ok := findEntry(f.auditActions(t), "secret.set_refused")
	if !ok || e.Actor != "owner" || e.Target != backup.PlatformApp+"/"+backup.LocalPasswordSecret {
		t.Errorf("refusal audit = %+v (found %v)", e, ok)
	}

	// Before it exists (no deploy yet) it may be set, e.g. to restore a box.
	f2 := newBackupFixture(t, b2Conf)
	if err := f2.owner.SetSecret(ctx, backup.PlatformApp, backup.LocalPasswordSecret, "rest0red-value"); err != nil {
		t.Errorf("setting a missing local password: %v", err)
	}
}

func TestSelfBackupFailureShown(t *testing.T) {
	conf := b2Conf
	conf.SelfTarget = "b2"
	f := newBackupFixture(t, conf)
	ctx := context.Background()
	if err := f.srv.RecordSelfBackup(ctx, org, backup.Result{App: backup.SelfApp, Resource: backup.SelfResource,
		Target: "b2", Kind: backup.KindBackup, OK: false, Error: "restic backup: exit status 1", At: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	st, err := f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.SelfBackup, "failed") {
		t.Errorf("self_backup = %q", st.SelfBackup)
	}
}

// Queuing a backup, check or import request wakes the node's long-poll at
// once (204), so the agent fetches the request now rather than at the end
// of the poll.
func TestRequestsWakeTheNodesLongPoll(t *testing.T) {
	ctx := context.Background()
	for name, queue := range map[string]func(f *fixture) error{
		"backup": func(f *fixture) error { _, err := f.owner.RunBackup(ctx, "galerie", "db"); return err },
		"check":  func(f *fixture) error { _, err := f.owner.CheckBackup(ctx, "galerie", "media", false); return err },
		"import": func(f *fixture) error { _, err := f.owner.Import(ctx, "galerie", "db", pgImportReq); return err },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureWith(t, 20*time.Second, nil)
			if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
				t.Fatal(err)
			}
			a, err := f.node.Assignment(ctx, f.nodeID, 0)
			if err != nil || a == nil {
				t.Fatalf("assignment %+v, %v", a, err)
			}
			// The long-poll's timeout runs on a fake clock never stepped:
			// an answer comes from the request.
			fk := onFakeClock(f)
			key := nodeKey(f.nodeID)
			before := wakeWaiters(f, key) // the first poll's entry lingers
			type res struct {
				a   *model.Assignment
				err error
			}
			ch := make(chan res, 1)
			go func() {
				got, err := f.node.Assignment(ctx, f.nodeID, a.Generation)
				ch <- res{got, err}
			}()
			fk.BlockUntil(1) // the long-poll is under way
			// Its timer is armed before it takes its wake channel: a notify
			// before that would be lost. Wait until it holds the channel.
			testwait.For(t, "the long-poll to hold its wake channel", func() bool { return wakeWaiters(f, key) > before })
			select {
			case r := <-ch:
				t.Fatalf("long-poll returned before a request: %+v", r)
			default:
			}
			if err := queue(f); err != nil {
				t.Fatal(err)
			}
			select {
			case r := <-ch:
				if r.err != nil || r.a != nil {
					t.Errorf("woken long-poll = %+v, want 204", r)
				}
			case <-time.After(testwait.Ceiling):
				t.Fatal("long-poll not woken by the request")
			}
		})
	}
}

// wakeWaiters is how many waits hold key's wake channel now.
func wakeWaiters(f *fixture, key string) int {
	n := f.srv.Service().wake
	n.mu.Lock()
	defer n.mu.Unlock()
	if w := n.ch[key]; w != nil {
		return w.n
	}
	return 0
}

// An s3: target stored before v0.20.0 is kept, but no backup to it can work:
// before any run, the backups it holds and the control plane's own backup show
// as failed with the plain reason, in Backups, the status and its warnings, so
// that nobody believes they have backups there.
func TestStoredS3TargetShowsAsFailed(t *testing.T) {
	conf := b2Conf
	conf.Targets = append([]config.TargetConf(nil), b2Conf.Targets...)
	conf.Targets[0].Repo = "s3:https://s3.example.com/bucket"
	conf.SelfTarget = "b2"
	f := newBackupFixture(t, conf)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieWith(t, "    backup:\n      offbox: b2\n"), galerieImages); err != nil {
		t.Fatal(err)
	}
	bs, err := f.owner.Backups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	failed := false
	for _, st := range bs {
		if slices.Contains(st.Targets, "b2") {
			failed = true
			if st.State != backup.StateFailed || !strings.Contains(st.LastError, backup.S3NotSupported) {
				t.Errorf("status = %+v", st)
			}
		}
	}
	if !failed {
		t.Errorf("no resource is backed up to b2: %+v", bs)
	}
	st, err := f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st.SelfBackup, "failed") || !strings.Contains(st.SelfBackup, backup.S3NotSupported) {
		t.Errorf("self_backup = %q", st.SelfBackup)
	}
	warned := false
	for _, w := range st.Warnings {
		warned = warned || w.Kind == WarnSelfBackup && strings.Contains(w.Message, backup.S3NotSupported)
	}
	if !warned {
		t.Errorf("no warning: %+v", st.Warnings)
	}
}
