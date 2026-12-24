package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/types"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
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
		if last.AppID != id || last.DigestVersion != audit.DigestV4 {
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
	if err := storetest.Exec(context.Background(), st, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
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
	// The apps existed before app ids, as migration 0022 records them.
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE apps SET created_at=0`); err != nil {
		t.Fatal(err)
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
		{2, "secret.set", "old/KEY", "", nil, false}, // a former name is never read
		{2, "token.create", "x", "", nil, false},
		{2, "member.role", "x", "", nil, false},
		// After it: with ids.
		{0, "app.rename", "x", "x", map[string]any{"from": "old", "to": "x"}, true},
		{0, "deploy.start", "x", "x", nil, true},
		{0, "env.set", "x/api.FOO", "x", nil, true},
		{0, "deploy.start", "y", "y", nil, false},
		{0, "secret.set", "y/x", "y", nil, false},
		// An export of an app's secrets and a query of its database are
		// that app's.
		{0, "secrets.export", "x", "x", map[string]any{"names": []string{"KEY"}}, true},
		{0, "db.query", "x/db", "x", map[string]any{"sql_fp": "h1.x"}, true},
		{0, "secrets.export", "y", "y", map[string]any{"names": []string{"KEY"}}, false},
		{0, "db.query", "y/db", "y", map[string]any{"sql_fp": "h1.y"}, false},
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
		if bad, err := svc.VerifyAudit(ctx, owner); err != nil || bad.FirstBad != 0 {
			t.Errorf("%s: owner VerifyAudit = %+v, %v", org, bad, err)
		}
	}

	// shop's x is renamed to z. Its entries with ids stay its own, read by
	// its id whatever they were called; the entries from before app ids,
	// matched only by a name it held then, are forsaken. A new x, given the
	// freed name, starts clean. The other organisation's x is unchanged.
	shopOrg := orgs[0]
	err := allApps(f.st, shopOrg).Tx(ctx, func(tx *store.Scoped) error {
		if _, err := store.RehomeApp(ctx, tx, tx, "x", "z", time.Now().Add(-requestTTL), f.vault); err != nil {
			return err
		}
		_, err := f.log.With(tx).Append(ctx, audit.Entry{OrgID: shopOrg, Actor: "owner", Action: audit.RenameAction, Target: "z", App: "z",
			Data: map[string]any{"from": "x", "to": "z"}})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	newX, err := allApps(f.st, shopOrg).EnsureApp(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := allApps(f.st, shopOrg).PutSpec(ctx, "x", []byte(plainSpec("x"))); err != nil {
		t.Fatal(err)
	}
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: shopOrg, Actor: "owner", Action: "deploy.start", Target: "x", App: "x"}); err != nil {
		t.Fatal(err)
	}
	renamed := len(shop) + 1 // the rename's seq; the new x's deploy is the next
	seqsAs := func(a Actor, q AuditQuery) []string {
		t.Helper()
		es, err := svc.Audit(ctx, a, q)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, e := range es {
			out = append(out, fmt.Sprint(e.Seq))
		}
		return out
	}
	z := memberActor(t, f.st, shopOrg, "dee-z", RoleViewer)
	z.Access.Bindings = []authz.Binding{{Role: RoleViewer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appIDOf(t, f.st, shopOrg, "z")}}}
	nx := memberActor(t, f.st, shopOrg, "dee-new-x", RoleViewer)
	nx.Access.Bindings = []authz.Binding{{Role: RoleViewer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: newX.ID}}}
	owner := OwnerActor(shopOrg, SourceCLI)
	wantZ := []string{"9", "10", "11", "14", "15", fmt.Sprint(renamed)} // 14, 15: x's export and query
	wantNewX := []string{fmt.Sprint(renamed + 1)}
	for _, c := range []struct {
		name string
		a    Actor
		q    AuditQuery
		want []string
	}{
		{"z's member", z, AuditQuery{}, wantZ},
		{"z's member filtering on z", z, AuditQuery{App: "z"}, wantZ},
		{"the new x's member", nx, AuditQuery{}, wantNewX},
		{"the new x's member filtering on x", nx, AuditQuery{App: "x"}, wantNewX},
		{"the new x's member filtering on z", nx, AuditQuery{App: "z"}, []string{}},
		{"the owner filtering on z", owner, AuditQuery{App: "z"}, wantZ},
		{"the owner filtering on x", owner, AuditQuery{App: "x"}, wantNewX},
		{"the owner filtering on an unknown app", owner, AuditQuery{App: "nope"}, []string{}},
	} {
		if got := seqsAs(c.a, c.q); !slices.Equal(got, c.want) {
			t.Errorf("%s: sees %v, want %v", c.name, got, c.want)
		}
	}
	// x is z's former name to z's member, who cannot tell that a new app has it.
	if _, err := svc.Audit(ctx, z, AuditQuery{App: "x"}); !IsOldName(err) {
		t.Errorf("z's member filtering on x: %v, want its name now", err)
	}
	// The other organisation's x still sees its own, and nothing of shop's.
	ox := memberActor(t, f.st, orgs[1], "dee-ox", RoleViewer)
	ox.Access.Bindings = []authz.Binding{{Role: RoleViewer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appIDOf(t, f.st, orgs[1], "x")}}}
	if got := seqsAs(ox, AuditQuery{}); !slices.Equal(got, wants[1]) {
		t.Errorf("the other organisation's x sees %v after shop's rename, want %v", got, wants[1])
	}
	if got := seqsAs(OwnerActor(orgs[1], SourceCLI), AuditQuery{App: "x"}); !slices.Equal(got, wants[1]) {
		t.Errorf("the other organisation's owner filtering on x sees %v, want %v", got, wants[1])
	}
	if bad, err := svc.VerifyAudit(ctx, owner); err != nil || bad.FirstBad != 0 {
		t.Errorf("shop's chain after the rename: VerifyAudit = %+v, %v", bad, err)
	}
}

// An app's app.legacy_unchecked entry is found by its id: after the app is
// renamed, Status still warns of it (under its new name), and recording
// the same fragment again writes nothing. A new app given the freed name
// reads none of it.
func TestLegacyStateByAppID(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	svc := f.srv.service
	asPre011(t, f)
	f.keyNode(t)
	fail := func() error { return errors.New("the database is failing") }
	svc.beforeBackfillWrite.Store(&fail)
	if err := svc.ResealAll(ctx); err == nil {
		t.Fatal("ResealAll: no error for a write that failed")
	}
	svc.beforeBackfillWrite.Store(nil)
	var entry audit.Entry
	for _, e := range f.auditActions(t) {
		if e.Action == legacyUncheckedAction {
			entry = e
		}
	}
	id := appIDOf(t, f.st, org, "galerie")
	if entry.AppID != id {
		t.Fatalf("fixture: %s carries app id %q, want galerie's %s", legacyUncheckedAction, entry.AppID, id)
	}
	dep, _ := entry.Data["deployment"].(string)
	node, _ := entry.Data["node"].(string)
	// What this process noted in memory goes, as at a restart: the warning
	// is then the audit log's alone.
	svc.unchecked.clearOrg(org)

	err := allApps(f.st, org).Tx(ctx, func(tx *store.Scoped) error {
		if _, err := store.RehomeApp(ctx, tx, tx, "galerie", "perline", time.Now().Add(-requestTTL), f.vault); err != nil {
			return err
		}
		_, err := f.log.With(tx).Append(ctx, audit.Entry{OrgID: org, Actor: "owner", Action: audit.RenameAction, Target: "perline", App: "perline",
			Data: map[string]any{"from": "galerie", "to": "perline"}})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if msg := warningOf(t, f, WarnLegacyUnchecked); !strings.Contains(msg, "App perline ") || strings.Contains(msg, "galerie") {
		t.Errorf("warning after the rename = %q, want one naming perline", msg)
	}
	if err := svc.recordUnchecked(ctx, org, legacyRow{app: "perline", node: node, deployment: dep}); err != nil {
		t.Fatal(err)
	}
	if n := countAction(f.auditActions(t), legacyUncheckedAction); n != 1 {
		t.Errorf("%d %s entries after recording perline's fragment again, want 1", n, legacyUncheckedAction)
	}
	// A new galerie has no such entry: the same fragment recorded for it
	// is a new entry, of its own id.
	g, err := allApps(f.st, org).EnsureApp(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.recordUnchecked(ctx, org, legacyRow{app: "galerie", node: node, deployment: dep}); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, e := range f.auditActions(t) {
		if e.Action == legacyUncheckedAction {
			ids = append(ids, e.AppID)
		}
	}
	if !slices.Equal(ids, []string{id, g.ID}) {
		t.Errorf("%s entries carry %v, want [%s %s]", legacyUncheckedAction, ids, id, g.ID)
	}
}

// The hashes are of the organisation's whole chain: an entry's says
// something of every entry before it, and its digest lets a guess of data
// be tested. A reader limited to some apps gets none, and one of the whole
// organisation only those of salted digests (above version 3): a reason from
// before v0.18.0 is hidden from them too.
func TestAppScopedAuditHasNoHashes(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	id, err := allApps(f.st, org).AppIDByName(ctx, "blog")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		scope  authz.BindingScope
		salted bool // whether it gets a salted digest's
	}{
		{"organisation", authz.BindingScope{Kind: authz.ScopeOrg}, true},
		{"app", authz.BindingScope{Kind: authz.ScopeApp, App: id}, false},
	} {
		a := memberActor(t, f.st, org, "vera-"+c.name, RoleViewer)
		a.Access.Bindings = []authz.Binding{{Role: RoleViewer, Scope: c.scope}}
		es, err := f.srv.Service().Audit(ctx, a, AuditQuery{App: "blog"})
		if err != nil || len(es) == 0 {
			t.Fatalf("%s: %d entries, %v", c.name, len(es), err)
		}
		want := c.salted && audit.DigestV3 < newestDigest(t, f)
		for _, e := range es {
			if (e.Hash != "") != want || !want && e.PrevHash != "" {
				t.Errorf("%s: entry %d has hash %v and prev_hash %v, want %v", c.name, e.Seq, e.Hash != "", e.PrevHash != "", want)
			}
		}
	}
}

// newestDigest is the digest version of the entries written now.
func newestDigest(t *testing.T, f *fixture) int {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, org), audit.Filter{Newest: true, Limit: 1})
	if err != nil || len(es) != 1 {
		t.Fatalf("the newest entry: %v, %v", es, err)
	}
	return es[0].DigestVersion
}

// A damaged entry stops none of the reads that look in the log for
// themselves.
func TestDamagedAuditEntryStopsNothing(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.Version = "v9.9.9" })
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "blog")
	svc := f.srv.Service()
	for _, e := range []audit.Entry{
		{OrgID: org, Action: "upgrade.completed"}, {OrgID: platformOrg, Action: "node.key_rotate", Target: f.nodeID},
		{OrgID: org, Action: legacySealedAction, Target: "blog", App: "blog"}, {OrgID: org, Action: legacyUncheckedAction, Target: "blog", App: "blog"},
		{OrgID: org, Action: "app.names", Target: "blog", App: "blog"},
	} {
		e.Actor = ActorSystem
		if _, err := f.log.Append(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE audit SET data_enc=old_hashes_enc`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Status(ctx); err != nil {
		t.Errorf("status: %v", err)
	}
	if ok, err := svc.renameGate(ctx); err != nil || ok {
		t.Errorf("the rename gate = %v, %v; want closed", ok, err)
	}
	if err := svc.auditNamesState(ctx, allApps(f.st, org), "blog", "waiting", []string{"a"}); err != nil {
		t.Errorf("app.names: %v", err)
	}
	if err := svc.recordUnchecked(ctx, org, legacyRow{app: "blog", node: f.nodeID, deployment: "d"}); err != nil {
		t.Errorf("record an unchecked fragment: %v", err)
	}
	n := countAction(f.auditActions(t), legacySealedAction)
	if _, err := svc.RenameApp(ctx, adminOf(org), "blog", RenameRequest{Name: "journal"}); err != nil {
		t.Errorf("rename: %v", err)
	}
	if got := countAction(f.auditActions(t), legacySealedAction); got != n {
		t.Errorf("the rename wrote a damaged entry again, with no data (%d, then %d)", n, got)
	}
}

// The digest of a spec in spec.put is shown only while the app is in the
// organisation (sweep re-review N1): after a move, a member of the source
// who could never read the moved app's specs gets no hash to test a guess
// of a value in them against. The rest of the entry stays.
func TestMovedAwayAppsSpecDigestHidden(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	digests := func() (n, without int) {
		t.Helper()
		es, err := r.svc.Audit(ctx, r.op, AuditQuery{Action: "spec.put"})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			n++
			if _, ok := e.Data["digest"]; !ok {
				without++
			}
		}
		return n, without
	}
	if n, without := digests(); n == 0 || without != 0 {
		t.Fatalf("before the move: %d spec.put entries, %d without a digest", n, without)
	}
	r.move(t, "perline")
	if n, without := digests(); n == 0 || without != n {
		t.Errorf("after the move: %d spec.put entries, %d without a digest; want none shown", n, without)
	}
}

// A proof with the entries passes the list's read filter: a spec.put entry
// whose digest the list holds back is sent without its text or its salt, only
// with the hash that the chain needs, and the chain still checks out.
func TestProofHoldsBackWhatTheListHides(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	r.move(t, "perline")
	p, err := r.svc.AuditProof(ctx, r.op, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	withheld := 0
	var links []audit.Link
	for _, k := range p.Links {
		links = append(links, audit.Link{Seq: k.Seq, Content: k.Content})
		if k.Withheld {
			withheld++
			if k.Entry != "" || k.Salt != "" || k.Content == "" {
				t.Errorf("withheld link %d: entry %q salt %q content %q", k.Seq, k.Entry, k.Salt, k.Content)
			}
			continue
		}
		if k.Entry == "" {
			continue
		}
		e, err := audit.ReadEntryText(k.Entry)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := e.Data["digest"]; ok && e.Action == "spec.put" {
			t.Errorf("entry %d: the proof sends the digest that the list holds back: %s", k.Seq, k.Entry)
		}
	}
	if withheld == 0 {
		t.Fatal("no entry withheld: the moved app's spec.put entries are sent whole")
	}
	start := audit.Head{LogID: p.LogID, Org: p.Org, Seq: p.After, Hash: p.Start}
	h, err := audit.Continues(start, links)
	if err != nil || h.Seq != p.Seq || h.Hash != p.Hash {
		t.Errorf("the chain with withheld entries: %+v %v, want entry %d with %s", h, err, p.Seq, p.Hash)
	}
}

// From digest v4 on the answers have the hashes again: those have a salt. An
// entry from before has none, and its hash is in no answer: not as its own, nor
// as the prev_hash of the entry after it.
func TestNoHashWithoutASaltInTheAnswers(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if err := storetest.Exec(ctx, f.st, `DELETE FROM audit`); err != nil {
		t.Fatal(err)
	}
	old := ""
	{ // an entry as v0.18.0 wrote it
		at := time.Now().UTC()
		b, err := json.Marshal(map[string]any{"seq": 1, "org_id": org, "actor": "owner", "action": "a.old", "target": "", "data": json.RawMessage(`{}`),
			"at": at.Format(time.RFC3339Nano), "v": audit.DigestV3, "source": audit.SourceCLI, "app_id": ""})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(append([]byte(audit.GenesisHash), b...))
		old = hex.EncodeToString(sum[:])
		if err := storetest.Exec(ctx, f.st, `INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash)
			VALUES (?,1,'owner','cli',3,'a.old','','{}',?,?,?)`, org, at.UnixNano(), audit.GenesisHash, old); err != nil {
			t.Fatal(err)
		}
	}
	var new [2]audit.Entry
	for i := range new {
		e, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "owner", Action: "a.new"})
		if err != nil {
			t.Fatal(err)
		}
		new[i] = e
	}
	if new[0].PrevHash != old {
		t.Fatalf("the fixture's old hash is not the one the log continues")
	}
	if r, err := f.owner.VerifyAudit(ctx); err != nil || !r.Verified {
		t.Fatalf("verify: %+v, %v", r, err)
	}
	res, err := f.owner.AuditList(ctx, AuditQuery{Action: ""})
	if err != nil || len(res.Entries) < 3 {
		t.Fatalf("%d entries, %v", len(res.Entries), err)
	}
	for i, want := range [][2]string{{"", ""}, {"", new[0].Hash}, {new[0].Hash, new[1].Hash}} {
		if e := res.Entries[i]; e.PrevHash != want[0] || e.Hash != want[1] {
			t.Errorf("entry %d: prev_hash %q, hash %q; want %q", e.Seq, e.PrevHash, e.Hash, want)
		}
	}
	if _, body := rawGet(t, f, "/v1/audit"); strings.Contains(body, old) {
		t.Error("the answer holds the old hash")
	}
}

// Every function of the package that reads audit entries (Log.List,
// Log.ListPage, Log.Proof, by whatever *audit.Log it reaches them: s.log,
// s.log.In(st), s.log.With(sc), a parameter, a method value) either applies
// the one read filter (entryReadFilter) to what it shows, or is listed here
// with why it shows no entry's text to anybody. A new reader fails until it
// is one or the other.
func TestEveryEntryTextReaderFilters(t *testing.T) {
	internalUse := map[string]string{
		"legacySealEntries": "reads its own marker entries to decide a move; shows none",
		"lastWriter":        "reads which app and deployment last wrote a DNS record; shows no entry",
		"readEnvSeenOf":     "reads which env names a person saw; shows no entry",
		"recordUnchecked":   "reads its own marker entries before writing one",
		"legacyWarnings":    "reads its own marker entries to word a warning naming the app",
		"uncheckedByAudit":  "reads its own marker entries; shows none",
		"renameNotice":      "counts deploys since a rename; shows no entry",
		"renameGate":        "reads whether an upgrade completed; shows no entry",
		"auditNamesState":   "reads its own app.names entries before writing one",
		"keyRotations":      "reads node key changes for a warning naming the node; shows no entry",
		"signInTokenIDs":    "reads the token.create entries of sign-ins, for their ids; shows none",
		"madeOnPurpose":     "reads a refused deploy's deploy.failed marker; shows no entry",
		"nameChanges":       "reads the former names in app.move and app.rename entries; shows no digest",
		"movedAway":         "reads where moved apps went, from app.move and app.rename entries, for a reader of the whole log; shows no digest",
	}
	const planted = `package api
import (
	"context"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)
func plantedWith(ctx context.Context, s *Service, sc *store.Scoped) { s.log.With(sc).List(ctx, sc, audit.Filter{}) }
func plantedParam(ctx context.Context, l *audit.Log, sc *store.Scoped) { l.ListPage(ctx, sc, audit.Filter{}) }
func plantedValue(s *Service) any { return s.log.Proof }
func plantedFiltered(ctx context.Context, s *Service, sc *store.Scoped) {
	es, _ := s.log.With(sc).List(ctx, sc, audit.Filter{})
	_, _ = entryReadFilter(ctx, sc, es)
}
`
	readers, unfiltered := entryTextReaders(t, mustCheckAPI(t, planted))
	for _, name := range []string{"plantedWith", "plantedParam", "plantedValue"} {
		if !slices.Contains(unfiltered, name) {
			t.Errorf("the planted %s reads entries unfiltered and the guard does not see it", name)
		}
	}
	if !readers["plantedFiltered"] || slices.Contains(unfiltered, "plantedFiltered") {
		t.Error("the planted plantedFiltered reads entries and filters them: the guard should see it as a filtered reader")
	}
	for _, name := range unfiltered {
		if strings.HasPrefix(name, "planted") {
			continue
		}
		if _, ok := internalUse[name]; !ok {
			t.Errorf("%s reads audit entries and applies no entryReadFilter: apply it to what it shows, or list it here with why it shows nothing", name)
		}
	}
	for name := range internalUse {
		if !readers[name] {
			t.Errorf("%s is listed as a reader of audit entries and reads none: take it off the list", name)
		}
	}
	if !readers["auditList"] {
		t.Error("auditList, the list of entries, reads no entries: the guard looks in the wrong place")
	}
}

// entryTextReaders names the functions of p that reach a method of
// *audit.Log that returns entries, and of those the ones that never name
// entryReadFilter.
func entryTextReaders(t *testing.T, p *typedAPI) (readers map[string]bool, unfiltered []string) {
	t.Helper()
	var auditPkg *types.Package
	for _, imp := range p.pkg.Imports() {
		if imp.Path() == "github.com/TheSphynxoid/sheerglass/internal/audit" {
			auditPkg = imp
		}
	}
	if auditPkg == nil {
		t.Fatal("the package does not import internal/audit")
	}
	logType := types.NewPointer(auditPkg.Scope().Lookup("Log").Type())
	read := map[types.Object]bool{}
	for _, name := range []string{"List", "ListPage", "Proof"} {
		obj, _, _ := types.LookupFieldOrMethod(logType, true, auditPkg, name)
		if obj == nil {
			t.Fatalf("audit.Log has no method %s: the guard looks for the wrong ones", name)
		}
		read[obj] = true
	}
	filter := p.pkg.Scope().Lookup("entryReadFilter")
	if filter == nil {
		t.Fatal("entryReadFilter is gone: the guard looks for the wrong filter")
	}
	readers = map[string]bool{}
	for _, fd := range p.funcs {
		reads, filters := false, false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				switch obj := p.info.Uses[id]; {
				case read[obj]:
					reads = true
				case obj == filter:
					filters = true
				}
			}
			return true
		})
		if !reads {
			continue
		}
		readers[fd.Name.Name] = true
		if !filters {
			unfiltered = append(unfiltered, fd.Name.Name)
		}
	}
	slices.Sort(unfiltered)
	return readers, unfiltered
}
