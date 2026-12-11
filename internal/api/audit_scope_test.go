package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

// insertOldAudit writes a row of org's chain as a binary before v3 did
// (v1: no source, no version; v2: no app_id), with raw SQL, and returns its
// hash.
func insertOldAudit(t *testing.T, st *store.Store, org string, ver int, prev string, seq int64, action, target string) string {
	t.Helper()
	at := time.Unix(1700000000+seq, 0).UTC()
	m := map[string]any{"seq": seq, "org_id": org, "actor": "owner", "action": action,
		"target": target, "data": json.RawMessage(`{}`), "at": at.Format(time.RFC3339Nano)}
	source := ""
	if ver == audit.DigestV2 {
		source = audit.SourceCLI
		m["v"], m["source"] = ver, source
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(append([]byte(prev), b...))
	h := hex.EncodeToString(sum[:])
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		org, seq, "owner", source, ver, action, target, `{}`, at.UnixNano(), prev, h); err != nil {
		t.Fatal(err)
	}
	return h
}

// A member holding audit.read on app x alone reads x's entries: those with
// x's id, those from before app ids (v1, v2) whose target is x, below x/,
// or x's former name (from its app.rename); never y's, xy's, the
// organisation's (before the upgrade by its action, after it by its having
// no app id, whatever its target), or another organisation's x's.
// Verifying the chain needs organisation scope.
func TestAppScopedAuditSeesOnlyItsApp(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	// Two organisations whose logs began before the upgrade, each with an app x.
	var orgs [2]string
	for i, slug := range []string{"shop", "other"} {
		o, err := f.st.CreateOrg(ctx, slug, slug)
		if err != nil {
			t.Fatal(err)
		}
		orgs[i] = o.ID
		for _, app := range []string{"x", "y"} {
			if _, err := allApps(f.st, o.ID).EnsureApp(ctx, app); err != nil {
				t.Fatal(err)
			}
		}
	}
	type entry struct {
		ver                 int // 1 or 2: written raw, before the upgrade; 0: appended
		action, target, app string
		data                map[string]any
		seen                bool
	}
	write := func(org string, entries []entry) []string {
		t.Helper()
		var want []string
		h := audit.GenesisHash
		for i, e := range entries {
			seq := int64(i + 1)
			if e.ver != 0 {
				h = insertOldAudit(t, f.st, org, e.ver, h, seq, e.action, e.target)
			} else {
				got, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "owner", Action: e.action, Target: e.target, App: e.app, Data: e.data})
				if err != nil {
					t.Fatal(err)
				}
				if got.Seq != seq {
					t.Fatalf("%s: appended at %d, want %d", org, got.Seq, seq)
				}
			}
			if e.seen {
				want = append(want, fmt.Sprint(seq))
			}
		}
		return want
	}
	shop := []entry{
		// Before the upgrade: no app id.
		{1, "spec.put", "x", "", nil, true},
		{1, "ui.sign_in", "x", "", nil, false},
		{2, "secret.set", "x/KEY", "", nil, true},
		{2, "spec.put", "y", "", nil, false},
		{2, "spec.put", "xy", "", nil, false},
		{2, "secret.set", "old/KEY", "", nil, true},
		{2, "token.create", "x", "", nil, false},
		{2, "member.role", "x", "", nil, false},
		// After it: with ids.
		{0, "app.rename", "x", "x", map[string]any{"from": "old", "to": "x"}, true},
		{0, "deploy.start", "x", "x", nil, true},
		{0, "env.set", "x/api.FOO", "x", nil, true},
		{0, "deploy.start", "y", "y", nil, false},
		{0, "secret.set", "y/x", "y", nil, false},
		// The organisation's, after the upgrade: no app id, even when the
		// target is an app's name.
		{0, "member.role", "dee", "", nil, false},
		{0, "settings.save", "general", "", nil, false},
		{0, "secret.set", "_platform/TUNNEL_TOKEN", "_platform", nil, false},
		{0, "ui.sign_in", "x", "", nil, false},
		{0, "token.create", "x", "", nil, false},
		// An entry after the upgrade that names x but carries no app is
		// not matched by name, whatever its action.
		{0, "spec.put", "x", "", nil, false},
	}
	other := []entry{
		{1, "spec.put", "x", "", nil, true},
		{2, "secret.set", "x/KEY", "", nil, true},
		{2, "ui.sign_in", "x", "", nil, false},
		{0, "deploy.start", "x", "x", nil, true},
		{0, "ui.sign_in", "x", "", nil, false},
	}
	wants := [2][]string{write(orgs[0], shop), write(orgs[1], other)}

	for i, org := range orgs {
		dee := memberActor(t, f.st, org, fmt.Sprint("dee-", i), RoleViewer)
		dee.Access.Bindings = []authz.Binding{{Role: RoleViewer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appIDOf(t, f.st, org, "x")}}}
		want := wants[i]
		entries := shop
		if i == 1 {
			entries = other
		}
		seqs := func(q AuditQuery) []string {
			t.Helper()
			es, err := svc.Audit(ctx, dee, q)
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, e := range es {
				// Seqs repeat across organisations: the entry must be this
				// organisation's own at that seq.
				if e.Seq < 1 || e.Seq > int64(len(entries)) || entries[e.Seq-1].action != e.Action || entries[e.Seq-1].target != e.Target {
					t.Errorf("%s's x sees an entry not its organisation's: %d %s %s", org, e.Seq, e.Action, e.Target)
				}
				out = append(out, fmt.Sprint(e.Seq))
			}
			return out
		}
		if got := seqs(AuditQuery{}); !slices.Equal(got, want) {
			t.Errorf("%s: dee sees %v, want %v", org, got, want)
		}
		if got := seqs(AuditQuery{App: "y"}); len(got) != 0 {
			t.Errorf("%s: dee filtering on y sees %v", org, got)
		}
		if got := seqs(AuditQuery{Action: "ui.sign_in"}); len(got) != 0 {
			t.Errorf("%s: dee sees the organisation's sign-ins %v", org, got)
		}
		newest := seqs(AuditQuery{Newest: true, Limit: 2})
		if !slices.Equal(newest, []string{want[len(want)-1], want[len(want)-2]}) {
			t.Errorf("%s: dee's newest two = %v", org, newest)
		}
		// The owner still reads everything, and the chain verifies.
		owner := OwnerActor(org, SourceCLI)
		all, err := svc.Audit(ctx, owner, AuditQuery{})
		if err != nil || len(all) != len(entries) {
			t.Errorf("%s: owner reads %d entries, want %d, %v", org, len(all), len(entries), err)
		}
		_, err = svc.VerifyAudit(ctx, dee)
		wantKind(t, "an app-scoped VerifyAudit", err, KindForbidden)
		if want := "forbidden: this needs the audit.read permission at organisation scope"; err.Error() != want {
			t.Errorf("VerifyAudit refusal = %q, want %q", err, want)
		}
		if bad, err := svc.VerifyAudit(ctx, owner); err != nil || bad != 0 {
			t.Errorf("%s: owner VerifyAudit = %d, %v", org, bad, err)
		}
	}
}
