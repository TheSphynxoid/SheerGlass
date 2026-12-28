package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// usesShop is an app whose web lists API_KEY and reads it as TOKEN_URL too,
// and whose job has JOB_KEY of its own; IDLE is named by nothing.
const usesShop = `name: shop
services:
  web:
    image: nginx:1.27
    env:
      TOKEN_URL: https://api.example.net/${secrets.API_KEY}
    secrets: [API_KEY]
  worker:
    image: nginx:1.27
jobs:
  nightly:
    service: worker
    command: [report]
    schedule: "0 3 * * *"
    secrets: [JOB_KEY]
`

const deletedValue = "d3l3ted-v4lue-5150"

func setSecrets(t *testing.T, f *fixture, app string, names ...string) {
	t.Helper()
	for _, n := range names {
		if err := f.vault.Set(context.Background(), allApps(f.st, org), app, n, deletedValue+n, "owner"); err != nil {
			t.Fatal(err)
		}
	}
}

// usedShop is usesShop, deployed and done.
func usedShop(t *testing.T, f *fixture) {
	t.Helper()
	setSecrets(t, f, "shop", "API_KEY", "JOB_KEY", "IDLE")
	if _, err := f.owner.Deploy(context.Background(), "shop", usesShop, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "shop")
}

func deletePlan(t *testing.T, f *fixture, app, name string) *SecretDeletePlan {
	t.Helper()
	p, err := f.owner.PlanDeleteSecret(context.Background(), app, name)
	if err != nil {
		t.Fatalf("the plan of %s/%s: %v", app, name, err)
	}
	return p
}

func useTexts(p *SecretDeletePlan) []string {
	out := []string{}
	for _, u := range p.Uses {
		out = append(out, u.Text)
	}
	return out
}

func hasSecret(t *testing.T, f *fixture, app, name string) bool {
	t.Helper()
	ms, err := f.vault.List(context.Background(), allApps(f.st, org), app)
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(ms, func(m secrets.Masked) bool { return m.Name == name })
}

// A secret nothing uses is deleted, and what it names stays: audited once,
// by name, and no output has its value.
func TestDeleteSecret(t *testing.T) {
	var logged bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logged)
	f := newFixture(t, time.Second)
	ctx := context.Background()
	usedShop(t, f)
	setSecrets(t, f, "blog", "IDLE")
	p := deletePlan(t, f, "shop", "IDLE")
	if p.App != "shop" || p.Name != "IDLE" || p.UpdatedAt.IsZero() || len(p.Uses) != 0 || len(p.After) != 0 || !strings.HasPrefix(p.Digest, "sha256:") {
		t.Errorf("plan = %+v", p)
	}
	// Without its plan, or with another, nothing is deleted.
	for plan, status := range map[string]int{"": http.StatusBadRequest, "sha256:0": http.StatusConflict, deletePlan(t, f, "blog", "IDLE").Digest: http.StatusConflict} {
		if err := f.owner.DeleteSecret(ctx, "shop", "IDLE", plan); kindOfHTTP(err) != status {
			t.Errorf("plan %q: %v, want %d", plan, err, status)
		}
	}
	if err := f.owner.DeleteSecret(ctx, "shop", "IDLE", p.Digest); err != nil {
		t.Fatal(err)
	}
	if hasSecret(t, f, "shop", "IDLE") || !hasSecret(t, f, "shop", "API_KEY") || !hasSecret(t, f, "blog", "IDLE") {
		t.Error("not exactly shop's IDLE was deleted")
	}
	es := auditActions(t, f, "secret.delete")
	if len(es) != 1 || es[0].Target != "shop/IDLE" {
		t.Errorf("audit: %+v", es)
	}
	if err := f.owner.DeleteSecret(ctx, "shop", "IDLE", p.Digest); kindOfHTTP(err) != http.StatusNotFound {
		t.Errorf("again: %v, want 404", err)
	}
	raw, _ := json.Marshal([]any{p, es})
	if strings.Contains(string(raw)+logged.String(), deletedValue) {
		t.Error("a value reached output")
	}
}

// Every use is said, with the variables; and what is said to follow is what
// happens.
func TestDeleteUsedSecret(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	usedShop(t, f)
	if err := f.owner.SetEnv(ctx, "shop", "web.EXTRA", "x-${secrets.API_KEY}"); err != nil {
		t.Fatal(err)
	}
	if got := useTexts(deletePlan(t, f, "shop", "JOB_KEY")); !slices.Equal(got, []string{"job `nightly`, as `JOB_KEY`"}) {
		t.Errorf("uses of JOB_KEY = %q", got)
	}
	if after := deletePlan(t, f, "shop", "JOB_KEY").After; len(after) != 1 || !strings.Contains(after[0], "scheduled jobs") {
		t.Errorf("what follows for a job alone: %q; a deploy doesn't need its secret", after)
	}
	run, err := f.owner.StartRun(ctx, "shop", RunRequest{Service: "web", Command: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	p := deletePlan(t, f, "shop", "API_KEY")
	want := []string{"service `web`, as `API_KEY`, `EXTRA` and `TOKEN_URL`", "run `" + run.ID + "` in `web`, which waits to start"}
	if got := useTexts(p); !slices.Equal(got, want) {
		t.Errorf("uses of API_KEY = %q, want %q", got, want)
	}
	if len(p.After) != 2 || !strings.Contains(p.After[0], "keeps the value it has. The next deploy fails until the secret is set again") {
		t.Errorf("what follows: %q", p.After)
	}

	before := rawFragments(t, f, "shop")
	if err := f.owner.DeleteSecret(ctx, "shop", "API_KEY", p.Digest); err != nil {
		t.Fatal(err)
	}
	// What runs keeps its value.
	for node, fr := range rawFragments(t, f, "shop") {
		if fr != before[node] || !strings.Contains(fr, deletedValue+"API_KEY") {
			t.Error("the running containers' env changed")
		}
	}
	// The next deploy fails and says why; so does a run, and the one that
	// waited. None is an internal error.
	_, deploy := f.owner.Redeploy(ctx, "shop", RedeployRequest{}, false)
	_, started := f.owner.StartRun(ctx, "shop", RunRequest{Service: "web", Command: []string{"true"}})
	_, env := f.owner.Env(ctx, "shop")
	for what, err := range map[string]error{"deploy": deploy, "run": started, "env": env} {
		if s := kindOfHTTP(err); s < 400 || s >= 500 || !strings.Contains(err.Error(), "API_KEY") || strings.Contains(err.Error(), deletedValue) {
			t.Errorf("%s without the secret: %v", what, err)
		}
	}
	if _, err := f.srv.Service().nodeRuns(ctx, f.st.ForNode(f.nodeID), -1); err != nil {
		t.Fatal(err)
	}
	if r, err := f.srv.Service().RunInfo(ctx, OwnerActor(org, SourceCLI), run.ID); err != nil || r.State != store.RunFailed || !strings.Contains(r.Error, "API_KEY") || strings.Contains(r.Error, "internal") {
		t.Errorf("the run that waited = %+v, %v", r, err)
	}
	// Set again, it deploys.
	setSecrets(t, f, "shop", "API_KEY")
	if _, err := f.owner.Redeploy(ctx, "shop", RedeployRequest{}, false); err != nil {
		t.Errorf("after setting it again: %v", err)
	}
}

// A newest deployment that failed leaves the one before it running, which
// may still have a secret the newest spec dropped.
func TestDeletePlanKnowsWhatStillRuns(t *testing.T) {
	f := newFixture(t, time.Second)
	usedShop(t, f)
	if _, err := f.owner.Deploy(context.Background(), "shop", "name: shop\nservices:\n  web:\n    image: nginx:1.28\n", nil); err != nil {
		t.Fatal(err)
	}
	got := useTexts(deletePlan(t, f, "shop", "API_KEY"))
	if len(got) != 1 || !strings.HasPrefix(got[0], "service `web`, as `API_KEY` and `TOKEN_URL`, in the deployment that last finished") {
		t.Errorf("uses = %q", got)
	}
	if after := deletePlan(t, f, "shop", "API_KEY").After; len(after) != 1 || after[0] != "What runs now keeps the value it has. The next deploy doesn't need it." {
		t.Errorf("what follows: %q", after)
	}
	markDone(t, f, "shop")
	if got := useTexts(deletePlan(t, f, "shop", "API_KEY")); len(got) != 0 {
		t.Errorf("once the newest is done: %q", got)
	}
}

// Requests that wait for approval and name the secret are said, an app the
// person doesn't reach is not, and none ends in an internal error.
func TestDeletePlanNamesApprovals(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	usedShop(t, h.fixture)
	setSecrets(t, h.fixture, "blog", "B")
	if _, err := allApps(h.st, org).EnsureApp(ctx, "blog"); err != nil {
		t.Fatal(err)
	}
	copyID := h.heldID(t, "PUT", "/v1/apps/blog/secrets/COPY", `{"from":"shop/IDLE"}`)
	h.heldID(t, "POST", "/v1/apps/shop/runs", `{"service":"worker","command":["env"],"secrets":["IDLE"]}`)
	h.heldID(t, "POST", "/v1/apps/shop/secrets/IDLE/fill", "")
	h.heldID(t, "PUT", "/v1/apps/blog/secrets/OTHER", `{"from":"blog/B"}`)
	p := deletePlan(t, h.fixture, "shop", "IDLE")
	const waits = "3 agents' requests that wait for approval: one that copies the secret%s, and fails; one that runs a command with the secret, and fails; one that asks for a value of the secret"
	if got, want := useTexts(p), []string{fmt.Sprintf(waits, " into `blog`")}; !slices.Equal(got, want) || p.Uses[0].Count != 3 {
		t.Errorf("uses = %q, want %q", got, want)
	}
	// Somebody who reaches shop alone isn't told of blog.
	scoped, err := h.srv.Service().PlanDeleteSecret(ctx, scopedAdmin(t, h.fixture, "shop"), "shop", "IDLE")
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(scoped); strings.Contains(string(raw), "blog") || !slices.Equal(useTexts(&scoped), []string{fmt.Sprintf(waits, "")}) {
		t.Errorf("for shop's admin: %s", raw)
	}
	h.approve(t, copyID)
	if u := deletePlan(t, h.fixture, "shop", "IDLE").Uses; len(u) != 1 || u[0].Count != 3 {
		t.Errorf("an approved request that wasn't used yet: %+v, want it counted", u)
	}
	if err := h.owner.DeleteSecret(ctx, "shop", "IDLE", deletePlan(t, h.fixture, "shop", "IDLE").Digest); err != nil {
		t.Fatal(err)
	}
	code, _, out := h.call(t, h.agent.Token, "PUT", "/v1/apps/blog/secrets/COPY", `{"from":"shop/IDLE"}`, map[string]string{"Approval": copyID})
	if code != http.StatusNotFound || !strings.Contains(out, "shop/IDLE not found") {
		t.Errorf("the approved copy of a deleted secret = %d %s", code, out)
	}
}

// scopedAdmin is ann, admin on app alone, a member.
func scopedAdmin(t *testing.T, f *fixture, app string) Actor {
	t.Helper()
	acc := putMember(t, f.st, org, "ann-"+app, RoleViewer, false)
	id := appIDOf(t, f.st, org, app)
	if err := allApps(f.st, org).SetBindings(context.Background(), acc.ID, []store.RoleBinding{{RoleID: string(RoleAdmin), ScopeKind: store.ScopeKindApp, ScopeID: id}}); err != nil {
		t.Fatal(err)
	}
	a := appActor(org, acc.Name, RoleAdmin, id)
	a.Account, a.Access.Account = acc.ID, acc.ID
	return a
}

// Who is limited to one app deletes there alone; another app answers as
// one that doesn't exist. A deployer deletes nothing.
func TestDeleteSecretScoped(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	for _, app := range []string{"shop", "blog"} {
		if _, err := allApps(f.st, org).EnsureApp(ctx, app); err != nil {
			t.Fatal(err)
		}
		setSecrets(t, f, app, "IDLE")
	}
	a := scopedAdmin(t, f, "shop")
	text := func(err error, app string) string {
		if err == nil {
			return "no error"
		}
		return strings.ReplaceAll(err.Error(), app, "APP")
	}
	for what, call := range map[string]func(app string) error{
		"plan":   func(app string) error { _, err := svc.PlanDeleteSecret(ctx, a, app, "IDLE"); return err },
		"delete": func(app string) error { _, err := svc.DeleteSecret(ctx, a, app, "IDLE", "sha256:0"); return err },
	} {
		other, unknown := call("blog"), call("nosuch")
		if kindOf(other) != KindNotFound || text(other, "blog") != text(unknown, "nosuch") {
			t.Errorf("%s: another app answers %v, an unknown one %v", what, other, unknown)
		}
	}
	p, err := svc.PlanDeleteSecret(ctx, a, "shop", "IDLE")
	if err != nil {
		t.Fatal(err)
	}
	dee := appActor(org, "dee", RoleDeployer, appIDOf(t, f.st, org, "shop"))
	if _, err := svc.DeleteSecret(ctx, dee, "shop", "IDLE", p.Digest); kindOf(err) != KindForbidden {
		t.Errorf("a deployer: %v", err)
	}
	if _, err := svc.DeleteSecret(ctx, a, "shop", "IDLE", p.Digest); err != nil {
		t.Errorf("their own: %v", err)
	}
	if hasSecret(t, f, "shop", "IDLE") || !hasSecret(t, f, "blog", "IDLE") {
		t.Error("not exactly shop's was deleted")
	}
}

// What changes between the look and the deletion refuses it: a deploy that
// names the secret, a new value, a waiting request, and an app renamed,
// with another made under its name.
func TestDeleteSecretSeesWhatChangedMeanwhile(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(t *testing.T, f *fixture){
		"deploy": func(t *testing.T, f *fixture) {
			if _, err := f.owner.Deploy(ctx, "shop", strings.Replace(usesShop, "secrets: [API_KEY]", "secrets: [API_KEY, IDLE]", 1), nil); err != nil {
				t.Fatal(err)
			}
		},
		"set": func(t *testing.T, f *fixture) { setSecrets(t, f, "shop", "IDLE") },
		"env": func(t *testing.T, f *fixture) {
			if err := f.owner.SetEnv(ctx, "shop", "web.IDLE_URL", "${secrets.IDLE}"); err != nil {
				t.Fatal(err)
			}
		},
		"run": func(t *testing.T, f *fixture) {
			if _, err := f.owner.StartRun(ctx, "shop", RunRequest{Service: "worker", Command: []string{"env"}, Secrets: []string{"IDLE"}}); err != nil {
				t.Fatal(err)
			}
		},
		"rename": func(t *testing.T, f *fixture) {
			if _, err := store.Unscoped(f.st, "test: a rename commits meanwhile").ExecContext(ctx, `UPDATE apps SET name='old-shop' WHERE name='shop'`); err != nil {
				t.Fatal(err)
			}
			if _, err := allApps(f.st, org).EnsureApp(ctx, "shop"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, time.Second)
			usedShop(t, f)
			p := deletePlan(t, f, "shop", "IDLE")
			// Right before the deletion's transaction; the change itself may
			// pass the same hook.
			done := false
			svc := f.srv.Service()
			hook := func(stage, _ string) {
				if stage == heldTx && !done {
					done = true
					change(t, f)
				}
			}
			svc.beforeHeldTx.Store(&hook)
			defer svc.beforeHeldTx.Store(nil)
			err := f.owner.DeleteSecret(ctx, "shop", "IDLE", p.Digest)
			if CodeOf(err) != CodePlanChanged || !done {
				t.Errorf("the deletion = %v (changed %v), want %s", err, done, CodePlanChanged)
			}
			if !hasSecret(t, f, "shop", "IDLE") {
				t.Error("the secret is gone")
			}
		})
	}
}

// The other way round: a deploy that has read the secret doesn't go live
// with it once it is deleted.
func TestDeployWithASecretDeletedMeanwhile(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	setSecrets(t, f, "shop", "API_KEY", "JOB_KEY")
	if _, err := allApps(f.st, org).EnsureApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	p := deletePlan(t, f, "shop", "API_KEY")
	if len(p.Uses) != 0 {
		t.Fatalf("uses before the first deploy: %q", useTexts(p))
	}
	onHeld(t, f, heldTx, 1, func() {
		f.srv.Service().beforeHeldTx.Store(nil)
		if err := f.owner.DeleteSecret(ctx, "shop", "API_KEY", p.Digest); err != nil {
			t.Fatal(err)
		}
	})
	_, err := f.owner.Deploy(ctx, "shop", usesShop, nil)
	if kindOfHTTP(err) != http.StatusConflict || !strings.Contains(err.Error(), "API_KEY") {
		t.Errorf("the deploy = %v, want a conflict naming the secret", err)
	}
	if _, _, err := allApps(f.st, org).LatestSpec(ctx, "shop"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a spec was stored: %v", err)
	}
}

// A managed database's password is never deleted: the next deploy would
// make another, which doesn't open the data. Not while the spec has the
// database, not when the spec dropped it (its volume stays), and not while
// the first deploy is on its way.
func TestDatabasePasswordIsNotDeleted(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Data = postgres.New(o.Vault.Orgs(func(org string) *store.Scoped { return allApps(o.Store, org) }), postgres.Options{})
	})
	ctx := context.Background()
	const name = "DB_PASSWORD"
	says := "can't be opened without it"
	refused := func(when string) {
		t.Helper()
		_, err := f.owner.PlanDeleteSecret(ctx, "shop", name)
		del := f.owner.DeleteSecret(ctx, "shop", name, "sha256:0")
		for _, err := range []error{err, del} {
			if kindOfHTTP(err) != http.StatusConflict || !strings.Contains(err.Error(), says) {
				t.Errorf("%s: %v, want a refusal", when, err)
			}
		}
	}
	const db = "name: shop\nservices:\n  web:\n    image: nginx:1.27\n    env:\n      DB: ${resources.db.url}\n"
	onHeld(t, f, heldTx, 1, func() {
		f.srv.Service().beforeHeldTx.Store(nil)
		says = "may be making right now"
		refused("during the first deploy")
		says = "can't be opened without it"
	})
	if _, err := f.owner.Deploy(ctx, "shop", db+"resources:\n  db:\n    postgres: \"17\"\n", nil); err != nil {
		t.Fatal(err)
	}
	// One of one's own is no less the database's password.
	setSecrets(t, f, "shop", name)
	refused("while the spec has it")
	markDone(t, f, "shop")
	if _, err := f.owner.Deploy(ctx, "shop", "name: shop\nservices:\n  web:\n    image: nginx:1.27\n", nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "shop")
	refused("once the spec dropped it")
	// The recorded volume alone tells, whatever became of the old spec.
	db1, err := allApps(f.st, org).Spec(ctx, "shop", 1)
	if err != nil {
		t.Fatal(err)
	}
	setSpec := func(raw []byte) {
		t.Helper()
		if err := storetest.Exec(ctx, f.st, `UPDATE specs SET raw=? WHERE app='shop' AND version=1`, raw); err != nil {
			t.Fatal(err)
		}
	}
	setSpec([]byte("{"))
	refused("with its volume recorded and a spec that can't be read")
	setSpec(db1)
	// Without the volume's record, as for a database dropped before v0.16.0,
	// the older specs tell.
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DELETE FROM objects WHERE kind='volume'`); err != nil {
		t.Fatal(err)
	}
	refused("dropped before its volume was recorded")
	// With an older spec that can't be read it isn't known, and said so.
	setSpec([]byte("{"))
	p := deletePlan(t, f, "shop", name)
	if len(p.Uses) != 1 || p.Uses[0].Kind != UseUnknown || !strings.Contains(p.Uses[0].Text, "a database, perhaps") {
		t.Errorf("with a spec that can't be read: %+v", p.Uses)
	}
	// One that SheerGlass made is a database's, so it stays then.
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE secrets SET source='generated' WHERE app='shop'`); err != nil {
		t.Fatal(err)
	}
	says = "it isn't known whether the database is there"
	refused("made by SheerGlass, with a spec that can't be read")
	if !hasSecret(t, f, "shop", name) {
		t.Error("the password is gone")
	}
}

// A secret that can't be decrypted any more is planned and deleted like any
// other.
func TestDeleteDamagedSecret(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	usedShop(t, f)
	for _, name := range []string{"IDLE", "API_KEY"} {
		damageCell(t, f, "secrets", "value_enc", "app='shop' AND name=?", name)
	}
	for _, name := range []string{"IDLE", "API_KEY"} {
		if err := f.owner.DeleteSecret(ctx, "shop", name, deletePlan(t, f, "shop", name).Digest); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The organisation's own secrets and the box's.
func TestDeleteOwnSecrets(t *testing.T) {
	f := newBackupFixture(t, selfConf)
	ctx := context.Background()
	own := func(names ...string) {
		t.Helper()
		setSecrets(t, f, backup.PlatformApp, names...)
	}
	own("TUNNEL_TOKEN", "OFFSITE_PW", "OLD_PW", backup.LocalPasswordSecret, settings.SMTPPasswordVault)
	admin := testClient(t, f.http.URL, adminToken(t, f, org, "ann"))

	// What can't go, on the organisation's route and the box's.
	for _, tc := range []struct {
		name, says string
		status     int
		box        bool
	}{
		{"B2_RESTIC_PASSWORD", "backup target b2", http.StatusConflict, false},
		{backup.LocalPasswordSecret, "can't be read without it", http.StatusConflict, false},
		{settings.SMTPPasswordVault, "belongs to the setting", http.StatusBadRequest, false},
		{"OFFSITE_PW", "backup target offsite", http.StatusConflict, true},
		{"TUNNEL_TOKEN", "an operator deletes it", http.StatusForbidden, false},
		{"OLD_PW", "sheerglass backup secret delete", http.StatusBadRequest, true},
		{"NOSUCH", "not found", http.StatusNotFound, false},
	} {
		plan, del := f.owner.PlanDeleteBackupSecret, f.owner.DeleteBackupSecret
		if tc.box {
			plan, del = f.owner.PlanDeletePlatformSecret, f.owner.DeletePlatformSecret
		}
		_, err := plan(ctx, tc.name)
		for _, err := range []error{err, del(ctx, tc.name, "sha256:0")} {
			if kindOfHTTP(err) != tc.status || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("%s (box %v): %v, want %d with %q", tc.name, tc.box, err, tc.status, tc.says)
			}
		}
	}
	// The box's need an operator, whatever the route.
	if _, err := admin.PlanDeletePlatformSecret(ctx, "TUNNEL_TOKEN"); kindOfHTTP(err) != http.StatusForbidden {
		t.Errorf("an admin's plan of a box secret: %v", err)
	}
	if err := admin.DeletePlatformSecret(ctx, "TUNNEL_TOKEN", "x"); kindOfHTTP(err) != http.StatusForbidden {
		t.Errorf("an admin's deletion of a box secret: %v", err)
	}
	if err := admin.DeleteSecret(ctx, backup.PlatformApp, "TUNNEL_TOKEN", "x"); kindOfHTTP(err) != http.StatusBadRequest {
		t.Errorf("a box secret as an app's: %v", err)
	}

	// The service checks it itself, whatever the route.
	ann := appActor(org, "ann", RoleAdmin, "")
	ann.Access = testAccess(org, "ann", RoleAdmin)
	if err := f.srv.Service().DeletePlatformSecret(ctx, ann, "TUNNEL_TOKEN", "x"); kindOf(err) != KindForbidden {
		t.Errorf("an admin's deletion of a box secret: %v", err)
	}
	p, err := admin.PlanDeleteBackupSecret(ctx, "OLD_PW")
	if err != nil || len(p.Uses) != 0 || len(p.Lost) != 2 || !strings.Contains(p.Lost[1], "can't be opened without it") {
		t.Fatalf("the plan of an unused one = %+v, %v", p, err)
	}
	if err := admin.DeleteBackupSecret(ctx, "OLD_PW", p.Digest); err != nil {
		t.Error(err)
	}
	if _, err := f.srv.Service().PlanDeletePlatformSecret(WithPublic(ctx), OwnerActor(org, SourceCLI), "TUNNEL_TOKEN"); kindOf(err) != KindForbidden {
		t.Errorf("a box secret on the public listener: %v", err)
	}
	if p, err = f.owner.PlanDeletePlatformSecret(ctx, "TUNNEL_TOKEN"); err != nil || len(p.Uses) != 1 || p.Uses[0].Kind != UseTunnel {
		t.Fatalf("the plan of the tunnel token = %+v, %v", p, err)
	}
	if err := f.owner.DeletePlatformSecret(ctx, "TUNNEL_TOKEN", p.Digest); err != nil {
		t.Error(err)
	}
	for name, want := range map[string]bool{"OLD_PW": false, "TUNNEL_TOKEN": false, "OFFSITE_PW": true, "B2_RESTIC_PASSWORD": true, backup.LocalPasswordSecret: true, settings.SMTPPasswordVault: true} {
		if vaultHas(t, f, org, name) != want {
			t.Errorf("%s is there = %v, want %v", name, !want, want)
		}
	}
}

// A target saved at the same moment is seen: its password stays.
func TestTargetPasswordTakenIntoUseMeanwhile(t *testing.T) {
	f := newBackupFixture(t, selfConf)
	ctx := context.Background()
	setSecrets(t, f, backup.PlatformApp, "NEW_PW")
	p, err := f.owner.PlanDeleteBackupSecret(ctx, "NEW_PW")
	if err != nil {
		t.Fatal(err)
	}
	onHeld(t, f, heldTx, 1, func() {
		targets := append(slices.Clone(selfConf.Targets), config.TargetConf{Name: "new", Repo: "rest:https://backup.example.net/new", PasswordSecret: "NEW_PW", Offbox: true})
		mustSaveSettings(t, f, map[string]any{"backup.targets": targets}, false)
	})
	if err := f.owner.DeleteBackupSecret(ctx, "NEW_PW", p.Digest); kindOfHTTP(err) != http.StatusConflict || !vaultHas(t, f, org, "NEW_PW") {
		t.Errorf("the deletion = %v, want a refusal", err)
	}
}

// An agent's deletion is always held. The approval names what still uses
// the secret, and is void once that changed.
func TestDeleteSecretHeldForAgents(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	usedShop(t, h.fixture)
	setSecrets(t, h.fixture, backup.PlatformApp, "OLD_PW")
	path := func(p *SecretDeletePlan) string {
		return "/v1/apps/shop/secrets/" + p.Name + "?" + url.Values{"plan": {p.Digest}}.Encode()
	}
	del := func(path, approval string) (int, string) {
		code, _, out := h.call(t, h.agent.Token, "DELETE", path, "", map[string]string{"Approval": approval})
		return code, out
	}
	// Unused: held all the same.
	id := h.heldID(t, "DELETE", path(deletePlan(t, h.fixture, "shop", "IDLE")), "")
	if hold, err := h.st.Hold(ctx, id); err != nil || hold.Summary != "delete the secret `IDLE` of `shop` for good\nThe value can't be brought back." {
		t.Errorf("hold = %+v, %v", hold, err)
	}
	used := path(deletePlan(t, h.fixture, "shop", "API_KEY"))
	id = h.heldID(t, "DELETE", used, "")
	hold, err := h.st.Hold(ctx, id)
	if err != nil || hold.Summary != "delete the secret `API_KEY` of `shop` for good\n"+
		"The value can't be brought back.\n"+
		"Still used by service `web`, as `API_KEY` and `TOKEN_URL`.\n"+
		"What runs now keeps the value it has. The next deploy fails until the secret is set again or the spec no longer names it.\n"+
		"Runs and scheduled jobs that need it fail from now on, until it is set again." {
		t.Errorf("hold = %+v, %v", hold, err)
	}
	h.approve(t, id)
	// A job starts using it: the approval no longer fits, and the secret stays.
	spec := strings.Replace(usesShop, "secrets: [JOB_KEY]", "secrets: [JOB_KEY, API_KEY]", 1)
	if _, err := h.owner.Deploy(ctx, "shop", spec, nil); err != nil {
		t.Fatal(err)
	}
	if code, out := del(used, id); code != http.StatusForbidden || !strings.Contains(out, CodeApprovalRefused) || !hasSecret(t, h.fixture, "shop", "API_KEY") {
		t.Errorf("with a changed use = %d %s", code, out)
	}
	// A plan that is out of date is held too, and says so.
	id = h.heldID(t, "DELETE", used, "")
	if hold, _ := h.st.Hold(ctx, id); !strings.Contains(hold.Summary, "something changed since the agent looked") {
		t.Errorf("summary = %q", hold.Summary)
	}
	h.approve(t, id)
	if code, out := del(used, id); code != http.StatusConflict || !hasSecret(t, h.fixture, "shop", "API_KEY") {
		t.Errorf("an outdated plan, approved = %d %s", code, out)
	}
	// So is one that would be refused as things are, since they can change.
	id = h.heldID(t, "DELETE", "/v1/apps/shop/secrets/NOSUCH?plan=sha256:x", "")
	if hold, _ := h.st.Hold(ctx, id); !strings.Contains(hold.Summary, "as things are, this is refused") {
		t.Errorf("summary = %q", hold.Summary)
	}
	// The right plan, approved, runs once.
	now := path(deletePlan(t, h.fixture, "shop", "API_KEY"))
	id = h.heldID(t, "DELETE", now, "")
	h.approve(t, id)
	if code, out := del(now, id); code != http.StatusNoContent || hasSecret(t, h.fixture, "shop", "API_KEY") {
		t.Errorf("approved = %d %s", code, out)
	}
	// Without a plan it is refused at once: there is nothing to approve.
	if code, out := del("/v1/apps/shop/secrets/IDLE", ""); code != http.StatusBadRequest || !strings.Contains(out, "digest of its plan") {
		t.Errorf("without a plan = %d %s", code, out)
	}
	// The organisation's own is held like an app's.
	p, err := h.owner.PlanDeleteBackupSecret(ctx, "OLD_PW")
	if err != nil {
		t.Fatal(err)
	}
	id = h.heldID(t, "DELETE", "/v1/backups/secrets/OLD_PW?"+url.Values{"plan": {p.Digest}}.Encode(), "")
	if hold, _ := h.st.Hold(ctx, id); hold.Summary != "delete the organisation's own secret `OLD_PW` for good\nThe value can't be brought back.\nIf a backup target used it before, the backups there can't be opened without it." {
		t.Errorf("the approval = %q", hold.Summary)
	}
	if !vaultHas(t, h.fixture, org, "OLD_PW") {
		t.Error("deleted before its approval")
	}
}

// The same for a password somebody set by hand: deleted while the first
// deploy is on its way, the database doesn't go live with it, and so does a
// job with its secret.
func TestFirstDeployWithWhatWasDeletedMeanwhile(t *testing.T) {
	ctx := context.Background()
	for name, spec := range map[string]string{
		"DB_PASSWORD": shopV1 + "resources:\n  db:\n    postgres: \"17\"\n",
		"JOB_KEY":     strings.Replace(strings.Replace(usesShop, "    secrets: [API_KEY]\n", "", 1), "    env:\n      TOKEN_URL: https://api.example.net/${secrets.API_KEY}\n", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
				o.Data = postgres.New(o.Vault.Orgs(func(org string) *store.Scoped { return allApps(o.Store, org) }), postgres.Options{})
			})
			if err := f.owner.SetSecret(ctx, "shop", name, deletedValue); err != nil {
				t.Fatal(err)
			}
			p := deletePlan(t, f, "shop", name)
			if len(p.Uses) != 0 {
				t.Fatalf("uses before the first deploy: %q", useTexts(p))
			}
			onHeld(t, f, heldTx, 1, func() {
				f.srv.Service().beforeHeldTx.Store(nil)
				if err := f.owner.DeleteSecret(ctx, "shop", name, p.Digest); err != nil {
					t.Fatal(err)
				}
			})
			if _, err := f.owner.Deploy(ctx, "shop", spec, nil); kindOfHTTP(err) != http.StatusConflict || !strings.Contains(err.Error(), name) {
				t.Errorf("the deploy = %v, want a conflict naming %s", err, name)
			}
			if len(rawFragments(t, f, "shop")) != 0 {
				t.Error("something went live")
			}
		})
	}
}

// A request whose time is over is no use any more, and another request that
// does the same is another plan.
func TestDeletePlanApprovalsThatCount(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	usedShop(t, f)
	put := func(id, state string, expires, ticket time.Duration) {
		t.Helper()
		if err := allApps(f.st, org).PutHold(ctx, store.ApprovalHold{ID: id, OrgID: org, GrantID: "g", AccountID: "a", Method: "RevealSecret", RequestHash: "h",
			State: state, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(expires), TicketUntil: time.Now().Add(ticket),
			MaskedRequest: json.RawMessage(`{"path":{"app":"shop","name":"IDLE"}}`)}); err != nil {
			t.Fatal(err)
		}
	}
	put("late", "pending", -time.Hour, 0)
	put("spent", "approved", time.Hour, -time.Hour)
	if p := deletePlan(t, f, "shop", "IDLE"); len(p.Uses) != 0 {
		t.Errorf("uses = %q, want none: both are over", useTexts(p))
	}
	put("one", "pending", time.Hour, 0)
	was := deletePlan(t, f, "shop", "IDLE")
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DELETE FROM approval_holds WHERE id='one'`); err != nil {
		t.Fatal(err)
	}
	put("two", "pending", time.Hour, 0)
	if now := deletePlan(t, f, "shop", "IDLE"); len(now.Uses) != 1 || now.Digest == was.Digest {
		t.Errorf("another request with the same words: %+v has the digest of the one before", now)
	}
}

// What an agent asks for again and again is one line, the last: what can't
// be brought back, and what stops working, stay before it.
func TestDeletionSaysTheCostliestFirst(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	usedShop(t, h.fixture)
	setSecrets(t, h.fixture, backup.PlatformApp, "OLD_PW")
	for i := range 7 {
		for _, path := range []string{"/v1/backups/secrets/OLD_PW", "/v1/apps/shop/secrets/API_KEY"} {
			h.heldID(t, "PUT", path, fmt.Sprintf(`{"value":"x%d"}`, i))
		}
	}
	if _, err := allApps(h.st, org).EnsureApp(ctx, "blog"); err != nil {
		t.Fatal(err)
	}
	h.heldID(t, "PUT", "/v1/apps/blog/secrets/COPY", `{"from":"shop/API_KEY"}`)
	for range 5 {
		if _, err := h.owner.StartRun(ctx, "shop", RunRequest{Service: "web", Command: []string{"true"}}); err != nil {
			t.Fatal(err)
		}
	}
	lines := func(path string) []string {
		hold, err := h.st.Hold(ctx, h.heldID(t, "DELETE", path, ""))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(hold.Summary, "\n")[1:]
	}
	own, err := h.owner.PlanDeleteBackupSecret(ctx, "OLD_PW")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"The value can't be brought back.", "If a backup target used it before, the backups there can't be opened without it.",
		"Still used by 7 agents' requests that wait for approval: each sets a new value for the secret."}
	if got := lines("/v1/backups/secrets/OLD_PW?" + url.Values{"plan": {own.Digest}}.Encode()); !slices.Equal(got, want) {
		t.Errorf("the backup password's approval:\n%s", strings.Join(got, "\n"))
	}
	p := deletePlan(t, h.fixture, "shop", "API_KEY")
	got := lines("/v1/apps/shop/secrets/API_KEY?" + url.Values{"plan": {p.Digest}}.Encode())
	if len(got) != 6 || got[0] != valueLost || !strings.HasPrefix(got[1], "Still used by service `web`") ||
		!strings.HasPrefix(got[2], "Still used by 5 runs that wait to start: `") || !strings.HasSuffix(got[2], " and 2 more.") ||
		!strings.HasPrefix(got[3], "What runs now keeps") || !strings.HasPrefix(got[4], "Runs and scheduled jobs") ||
		got[5] != "Still used by 8 agents' requests that wait for approval: one that copies the secret into `blog`, and fails; one that sets a new value for the secret; and 6 more." {
		t.Errorf("the used secret's approval:\n%s", strings.Join(got, "\n"))
	}
}

// A refused deploy that takes its app back has the lock on the deploys and
// then wants the database's. A deletion never wants the two the other way
// round: in its transaction it gets on while somebody else has the first.
func TestDeletionTakesNoLockInItsTransaction(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	if _, err := allApps(f.st, org).EnsureApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.vault.Generate(ctx, allApps(f.st, org), "shop", "DB_PASSWORD", 32); err != nil {
		t.Fatal(err)
	}
	gets := func(what string, fn func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- fn() }()
		defer svc.deploying.mu.Unlock() // also when it waits for it: it then ends
		testwait.For(t, what+" while a refused deploy has the lock", func() bool { return len(done) == 1 })
		if err := <-done; err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	var p SecretDeletePlan
	svc.deploying.mu.Lock()
	gets("the plan", func() error {
		return allApps(f.st, org).Tx(ctx, func(tx *store.Scoped) (err error) {
			p, err = svc.planDeleteSecret(ctx, tx, "shop", "DB_PASSWORD", false)
			return err
		})
	})
	// The lock is taken right before the deletion's transaction, by the hook.
	locked := make(chan struct{})
	onHeld(t, f, heldTx, 1, func() {
		svc.deploying.mu.Lock()
		close(locked)
	})
	deleted := make(chan error, 1)
	go func() {
		_, err := svc.DeleteSecret(ctx, OwnerActor(org, SourceCLI), "shop", "DB_PASSWORD", p.Digest)
		deleted <- err
	}()
	<-locked
	gets("the deletion", func() error { return <-deleted })
}

// The digest is of these runs and requests, though the plan only counts them.
func TestDeletePlanDigestHasWhatIsCounted(t *testing.T) {
	seen := map[string]bool{}
	for _, u := range []secretUses{{}, {runs: []string{"a"}}, {runs: []string{"b"}}, {holds: []string{"a"}}, {holds: []string{"b"}}} {
		p, err := newDeletePlan("shop", "id", secrets.Masked{Name: "API_KEY"}, u)
		if err != nil || seen[p.Digest] {
			t.Errorf("runs %q and requests %q have the digest of others (%v)", u.runs, u.holds, err)
		}
		seen[p.Digest] = true
	}
}

// What follows for the tunnel: with Cloudflare on, the next deploy of a
// domain gets the token again, and SheerGlass's own address may use it.
func TestTunnelAfter(t *testing.T) {
	var snap settings.Snapshot
	say := func() string { return strings.Join(tunnelAfter(&snap), " ") }
	if s := say(); !strings.Contains(s, "until the token is set again") || strings.Contains(s, "gets the token") || strings.Contains(s, "own public address") {
		t.Errorf("Cloudflare off: %s", s)
	}
	snap.Cloudflare.Enabled = true
	if s := say(); !strings.Contains(s, "The next deploy of an app with a domain gets the token from Cloudflare again") || strings.Contains(s, "until") {
		t.Errorf("Cloudflare on: %s", s)
	}
	snap.Public.Mode, snap.Public.Hostname = settings.PublicTunnel, "sg.example.net"
	if s := say(); !strings.Contains(s, "nor SheerGlass's own public address, `sg.example.net`,") {
		t.Errorf("with the public entry: %s", s)
	}
}
