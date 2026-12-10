package api

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// appIDOf is the id of app in org.
func appIDOf(t *testing.T, st *store.Store, org, app string) string {
	t.Helper()
	as, err := allApps(st, org).Apps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range as {
		if a.Name == app {
			return a.ID
		}
	}
	t.Fatalf("no app %s in %s", app, org)
	return ""
}

// carriesAppID fails unless the newest entry of each action names app by
// its id.
func carriesAppID(t *testing.T, f *fixture, app string, actions ...string) {
	t.Helper()
	id := appIDOf(t, f.st, org, app)
	es := f.auditActions(t)
	for _, action := range actions {
		var last *audit.Entry
		for j := range es {
			if es[j].Action == action {
				last = &es[j]
			}
		}
		if last == nil {
			t.Errorf("no %s entry", action)
			continue
		}
		if last.AppID != id || last.DigestVersion != audit.DigestV3 {
			t.Errorf("%s %s: app_id %q (v%d), want %s", action, last.Target, last.AppID, last.DigestVersion, id)
		}
	}
}

// Every app action, performed through the API, appends an entry naming its
// app by id: deploy, redeploy, rollback, env.set, env.reset, domain.set
// (override.set), domain.reset (override.reset), secret.set,
// secret.reveal, run.start (run.started), run.stop, job.run (run.started
// with a job), import (import.request), backup.run and backup.check
// (backup.request), volume.copy (volume.read). secret.fill is checked in
// TestFillInRequest (its secret.set and approval.fill).
func TestAppActionsCarryAppID(t *testing.T) {
	ctx := context.Background()
	f := newBackupFixture(t, b2Conf)
	f.deployJobs(t, hourlyJob) // galerie: spec.put, deploy.start
	carriesAppID(t, f, "galerie", "spec.put", "deploy.start")
	first, err := allApps(f.st, org).Deployments(ctx, "galerie")
	if err != nil || len(first) == 0 {
		t.Fatalf("deployments %v %v", first, err)
	}
	oldest := first[len(first)-1].ID
	if _, err := f.owner.Redeploy(ctx, "galerie", RedeployRequest{}, false); err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, f, "galerie", "deploy.start")
	if _, err := f.owner.Redeploy(ctx, "galerie", RedeployRequest{DeploymentID: oldest}, false); err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, f, "galerie", "deploy.start")
	markDone(t, f, "galerie")

	if err := f.owner.SetEnv(ctx, "galerie", "api.LOG_LEVEL", "debug"); err != nil {
		t.Fatal(err)
	}
	if err := f.owner.ResetEnv(ctx, "galerie", "api.LOG_LEVEL"); err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, f, "galerie", "env.set", "env.reset")

	if err := f.owner.SetSecret(ctx, "galerie", "EXTRA", runExtraSecret); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.RevealSecret(ctx, "galerie", "EXTRA"); err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, f, "galerie", "secret.set", "secret.reveal")

	info, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, f, "galerie", "run.started")
	if err := f.owner.StopRun(ctx, info.ID); err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, f, "galerie", "run.stop")
	if _, err := f.owner.RunJob(ctx, "galerie", "nightly"); err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, f, "galerie", "run.started")

	if _, err := f.owner.Import(ctx, "galerie", "db", pgImportReq); err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, f, "galerie", "import.request")
	if _, err := f.owner.RunBackup(ctx, "galerie", "db"); err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, f, "galerie", "backup.request")
	if _, err := f.owner.CheckBackup(ctx, "galerie", "media", false); err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, f, "galerie", "backup.request")

	// The copy is audited before the node is asked; nothing answers here.
	f.srv.Service().copyWait = 50 * time.Millisecond
	if _, _, err := f.owner.CopyOut(ctx, "galerie", "media", "a.txt", 0); err == nil {
		t.Fatal("a copy no node answered succeeded")
	}
	carriesAppID(t, f, "galerie", "volume.read")

	cf, _ := cfFixture(t)
	if _, err := cf.owner.SetDomain(ctx, "galerie", "caddy", "live.example.net", false); err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, cf, "galerie", "override.set", "deploy.start")
	if _, err := cf.owner.ResetDomain(ctx, "galerie", "caddy", false); err != nil {
		t.Fatal(err)
	}
	carriesAppID(t, cf, "galerie", "override.reset", "deploy.start")
}

// A member holding audit.read on app x alone reads x's entries: those with
// x's id, those from before app ids whose target is x, below x/, or x's
// former name (from its app.rename); never y's, xy's, or the
// organisation's. Verifying the chain needs organisation scope.
func TestAppScopedAuditSeesOnlyItsApp(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	every := allApps(f.st, org)
	for _, app := range []string{"x", "y"} {
		if _, err := every.EnsureApp(ctx, app); err != nil {
			t.Fatal(err)
		}
	}
	type entry struct {
		action, target, app string
		data                map[string]any
		seen                bool
	}
	entries := []entry{
		// Before the upgrade: no app id.
		{"spec.put", "x", "", nil, true},
		{"secret.set", "x/KEY", "", nil, true},
		{"spec.put", "y", "", nil, false},
		{"spec.put", "xy", "", nil, false},
		{"secret.set", "old/KEY", "", nil, true},
		// After it: with ids.
		{"app.rename", "x", "x", map[string]any{"from": "old", "to": "x"}, true},
		{"deploy.start", "x", "x", nil, true},
		{"env.set", "x/api.FOO", "x", nil, true},
		{"deploy.start", "y", "y", nil, false},
		{"secret.set", "y/x", "y", nil, false},
		// The organisation's.
		{"member.role", "dee", "", nil, false},
		{"settings.save", "general", "", nil, false},
		{"secret.set", "_platform/TUNNEL_TOKEN", "_platform", nil, false},
	}
	base, err := f.log.List(ctx, every, audit.Filter{Newest: true, Limit: 1})
	if err != nil || len(base) != 1 {
		t.Fatalf("fixture's head: %v %v", base, err)
	}
	var want []string
	for _, e := range entries {
		got, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "owner", Action: e.action, Target: e.target, App: e.app, Data: e.data})
		if err != nil {
			t.Fatal(err)
		}
		if e.seen {
			want = append(want, fmt.Sprint(got.Seq))
		}
	}

	dee := memberActor(t, f.st, org, "dee", RoleViewer)
	dee.Access.Bindings = []authz.Binding{{Role: RoleViewer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appIDOf(t, f.st, org, "x")}}}
	seqs := func(q AuditQuery) []string {
		t.Helper()
		es, err := svc.Audit(ctx, dee, q)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range es {
			if e.Seq > base[0].Seq {
				out = append(out, fmt.Sprint(e.Seq))
			} else {
				t.Errorf("dee sees the fixture's entry %d %s %s", e.Seq, e.Action, e.Target)
			}
		}
		return out
	}
	if got := seqs(AuditQuery{}); !slices.Equal(got, want) {
		t.Errorf("dee sees %v, want %v", got, want)
	}
	if got := seqs(AuditQuery{App: "y"}); len(got) != 0 {
		t.Errorf("dee filtering on y sees %v", got)
	}
	newest := seqs(AuditQuery{Newest: true, Limit: 2})
	if !slices.Equal(newest, []string{want[len(want)-1], want[len(want)-2]}) {
		t.Errorf("dee's newest two = %v", newest)
	}
	// The owner still reads everything.
	all, err := svc.Audit(ctx, OwnerActor(org, SourceCLI), AuditQuery{})
	if err != nil || int64(len(all)) != base[0].Seq+int64(len(entries)) {
		t.Errorf("owner reads %d entries, %v", len(all), err)
	}

	_, err = svc.VerifyAudit(ctx, dee)
	wantKind(t, "an app-scoped VerifyAudit", err, KindForbidden)
	if want := "forbidden: this needs the audit.read permission at organisation scope"; err.Error() != want {
		t.Errorf("VerifyAudit refusal = %q, want %q", err, want)
	}
	if bad, err := svc.VerifyAudit(ctx, OwnerActor(org, SourceCLI)); err != nil || bad != 0 {
		t.Errorf("owner VerifyAudit = %d, %v", bad, err)
	}
}
