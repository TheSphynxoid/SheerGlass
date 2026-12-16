package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

func removePlan(t *testing.T, f *fixture, app string) *AppRemovePlan {
	t.Helper()
	p, err := f.owner.PlanRemoveApp(context.Background(), app)
	if err != nil {
		t.Fatalf("the plan of removing %s: %v", app, err)
	}
	return p
}

func appThere(t *testing.T, f *fixture, app string) bool {
	t.Helper()
	_, err := allApps(f.st, org).AppIDByName(context.Background(), app)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

// Everything that goes with the app is said before, and goes; blog, beside
// it, keeps all of its own. The audit log stays, and a new app of the name
// has nothing of the old one.
func TestRemoveApp(t *testing.T) {
	var logged bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logged)
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc, owner := f.srv.Service(), OwnerActor(org, SourceCLI)
	for _, app := range []string{"shop", "blog"} {
		undeployed(t, f, app)
		setSecrets(t, f, app, "SECOND")
		if err := f.owner.SetEnv(ctx, app, "web.MODE", "x"); err != nil {
			t.Fatal(err)
		}
	}
	all := allApps(f.st, org)
	shop, blog := appIDOf(t, f.st, org, "shop"), appIDOf(t, f.st, org, "blog")
	// vera has a role on shop alone, dee on both.
	on := func(role Role, id string) store.RoleBinding {
		return store.RoleBinding{RoleID: string(role), ScopeKind: store.ScopeKindApp, ScopeID: id}
	}
	vera, dee := putMember(t, f.st, org, "vera", RoleViewer, false), putMember(t, f.st, org, "dee", RoleViewer, false)
	for acc, bs := range map[string][]store.RoleBinding{vera.ID: {on(RoleViewer, shop)}, dee.ID: {on(RoleDeployer, shop), on(RoleDeployer, blog)}} {
		if err := all.SetBindings(ctx, acc, bs); err != nil {
			t.Fatal(err)
		}
	}
	tokens := map[string][]string{"ci-shop": {shop}, "ci-both": {shop, blog}, "ci-blog": {blog}}
	for name, apps := range tokens {
		if _, err := all.PutAPIToken(ctx, store.APIToken{Hash: "h-" + name, ID: name, OrgID: org, AccountID: dee.ID, Kind: kindIntegration, Name: name,
			Scopes: []string{"read"}, Apps: apps}); err != nil {
			t.Fatal(err)
		}
	}
	for name, apps := range map[string][]string{"only-shop": {"shop"}, "both": {"shop", "blog"}} {
		if _, err := svc.SaveRule(ctx, owner, name, RuleRequest{Apps: apps, Roles: []string{string(RoleOwner)}}); err != nil {
			t.Fatal(err)
		}
	}

	p := removePlan(t, f, "shop")
	want := AppRemovePlan{App: "shop", Secrets: []string{"API_KEY", "SECOND"}, Overrides: []string{"web.env.MODE"},
		Dropped: []string{"dee: deployer on shop", "token ci-both", "token ci-shop", "vera: removed from " + org, "vera: viewer on shop"},
		Rules:   []string{"only-shop is deleted: it is for this app alone", "both stays, for its other apps"}, Digest: p.Digest}
	if jsonBody(p) != jsonBody(want) || p.Digest == "" {
		t.Errorf("plan = %s\nwant   %s", jsonBody(p), jsonBody(want))
	}
	if !appThere(t, f, "shop") {
		t.Fatal("the plan removed the app")
	}
	for plan, status := range map[string]int{"": http.StatusBadRequest, "sha256:0": http.StatusConflict, removePlan(t, f, "blog").Digest: http.StatusConflict} {
		if _, err := f.owner.RemoveApp(ctx, "shop", plan); kindOfHTTP(err) != status {
			t.Errorf("plan %q: %v, want %d", plan, err, status)
		}
	}
	blogPlan := jsonBody(removePlan(t, f, "blog"))
	gone, err := f.owner.RemoveApp(ctx, "shop", p.Digest)
	if err != nil || jsonBody(gone) != jsonBody(p) {
		t.Fatalf("removed %s, %v; want what the plan said", jsonBody(gone), err)
	}
	apps, err := f.owner.Apps(ctx)
	if err != nil || slices.ContainsFunc(apps, func(a AppSummary) bool { return a.Name == "shop" }) {
		t.Errorf("apps = %v, %v", apps, err)
	}
	// Access that was limited to shop is gone, never every app's.
	for name := range tokens {
		tok, err := all.APITokenByID(ctx, name)
		if name == "ci-blog" {
			if err != nil || !slices.Equal(tok.Apps, []string{blog}) {
				t.Errorf("ci-blog = %+v, %v", tok, err)
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s is still there: %+v, %v", name, tok, err)
		}
	}
	if bs, err := all.Bindings(ctx, dee.ID); err != nil || len(bs) != 1 || bs[0].ScopeID != blog {
		t.Errorf("dee's roles = %+v, %v", bs, err)
	}
	if _, err := all.Member(ctx, vera.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("vera, without a role, is still a member: %v", err)
	}
	// The token on both apps is gone, and the rule names blog alone now:
	// beside that blog has all it had.
	var b AppRemovePlan
	if err := json.Unmarshal([]byte(blogPlan), &b); err != nil {
		t.Fatal(err)
	}
	b.Dropped = slices.DeleteFunc(b.Dropped, func(l string) bool { return l == "token ci-both" })
	b.Dropped = append(b.Dropped, "dee: removed from "+org)
	slices.Sort(b.Dropped)
	b.Rules = []string{"both is deleted: it is for this app alone"}
	after := removePlan(t, f, "blog")
	b.Digest = after.Digest
	if jsonBody(after) != jsonBody(b) {
		t.Errorf("blog = %s\nwant   %s", jsonBody(after), jsonBody(b))
	}
	// The log tells who removed what, by name, and stays.
	es := auditActions(t, f, "app.remove")
	if len(es) != 1 || es[0].Target != "shop" || !strings.Contains(jsonBody(es[0].Data), "SECOND") {
		t.Errorf("app.remove: %s", jsonBody(es))
	}
	if n := len(auditActions(t, f, "secret.delete")); n != 2 {
		t.Errorf("%d secret.delete entries, want 2", n)
	}
	if es := auditActions(t, f, "secret.set"); !slices.ContainsFunc(es, func(e AuditEntry) bool { return e.Target == "shop/API_KEY" }) {
		t.Error("the log lost the app's older entries")
	}
	if s := jsonBody(es) + jsonBody(p) + logged.String(); strings.Contains(s, "v4lue") || strings.Contains(s, deletedValue) {
		t.Error("a value reached output")
	}

	// Who comes next starts with nothing.
	if err := f.owner.MakeApp(ctx, "shop", "OTHER", "v4lue-new"); err != nil {
		t.Fatal(err)
	}
	if id := appIDOf(t, f.st, org, "shop"); id == shop {
		t.Error("the new shop has the old one's id")
	}
	if p := removePlan(t, f, "shop"); !slices.Equal(p.Secrets, []string{"OTHER"}) || len(p.Overrides)+len(p.Dropped)+len(p.Rules)+p.Mutes+p.Approvals != 0 {
		t.Errorf("the new shop has %s", jsonBody(p))
	}
}

// An app that was deployed is refused, whatever became of the deployment.
// One that never was is refused while it is renamed.
func TestRemoveAppRefusals(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	usedShop(t, f)
	refused := func(app, says string) {
		t.Helper()
		_, err := f.owner.PlanRemoveApp(ctx, app)
		_, del := f.owner.RemoveApp(ctx, app, "sha256:0")
		for _, err := range []error{err, del} {
			if kindOfHTTP(err) != http.StatusConflict || !strings.Contains(err.Error(), says) {
				t.Errorf("%s: %v, want a conflict with %q", app, err, says)
			}
		}
	}
	refused("shop", "was deployed")
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE deployments SET state='failed'`); err != nil {
		t.Fatal(err)
	}
	refused("shop", "was deployed")
	undeployed(t, f, "blog")
	setState(t, f.st, "blog", store.AppRenaming)
	refused("blog", "being renamed")
	for _, app := range []string{"nosuch", "_platform"} {
		if _, err := f.owner.RemoveApp(ctx, app, "sha256:0"); kindOfHTTP(err) != http.StatusNotFound && kindOfHTTP(err) != http.StatusBadRequest {
			t.Errorf("%s: %v", app, err)
		}
	}
}

// It needs both app.manage and secrets.write on the organisation: an admin
// of the app alone, and a token with one of the two, are refused, and whether
// the app is there makes no difference.
func TestRemoveAppNeedsBothRights(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	undeployed(t, f, "shop")
	p := removePlan(t, f, "shop")
	limited := func(scopes ...string) Actor {
		a := appActor(org, "ann", RoleAdmin, "")
		a.Access = testAccess(org, "ann", RoleAdmin, scopes...)
		return a
	}
	for what, a := range map[string]Actor{"shop's admin": scopedAdmin(t, f, "shop"), "a token without secrets": limited("write"),
		"a token without write": limited("secrets"), "a deployer": appActor(org, "dee", RoleDeployer, "")} {
		_, there := svc.RemoveApp(ctx, a, "shop", p.Digest)
		_, unknown := svc.RemoveApp(ctx, a, "nosuch", p.Digest)
		if kindOf(there) != KindForbidden || there.Error() != unknown.Error() {
			t.Errorf("%s: %v, and for an unknown app %v", what, there, unknown)
		}
	}
	if !appThere(t, f, "shop") {
		t.Fatal("removed")
	}
	if _, err := svc.RemoveApp(ctx, limited("write", "secrets"), "shop", removePlan(t, f, "shop").Digest); err != nil {
		t.Errorf("with both: %v", err)
	}
}

// What happens between the look and the removal refuses it: a first deploy,
// another secret or a new value, somebody given a role, and a rename with
// another app made under the name.
func TestRemoveAppSeesWhatChangedMeanwhile(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(t *testing.T, f *fixture){
		"deploy": func(t *testing.T, f *fixture) {
			if _, err := f.owner.Deploy(ctx, "shop", shopV1, nil); err != nil {
				t.Fatal(err)
			}
		},
		"secret": func(t *testing.T, f *fixture) { setSecrets(t, f, "shop", "LATE") },
		"value":  func(t *testing.T, f *fixture) { setSecrets(t, f, "shop", "API_KEY") },
		"role":   func(t *testing.T, f *fixture) { scopedAdmin(t, f, "shop") },
		"rename": func(t *testing.T, f *fixture) {
			if _, err := f.owner.RenameApp(ctx, "shop", "store"); err != nil {
				t.Fatal(err)
			}
			undeployed(t, f, "shop")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, time.Second)
			undeployed(t, f, "shop")
			p := removePlan(t, f, "shop")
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
			if _, err := f.owner.RemoveApp(ctx, "shop", p.Digest); kindOfHTTP(err) != http.StatusConflict || !done {
				t.Errorf("the removal = %v (changed %v), want a conflict", err, done)
			}
			if !appThere(t, f, "shop") || !hasSecret(t, f, "shop", "API_KEY") {
				t.Error("something was removed")
			}
		})
	}
}

// The other way round: what began before the removal and ends after it
// doesn't bring the app back, nor leave anything under its name: a deploy,
// also one that makes a database's password, a secret and an env value.
func TestWorkAfterTheAppWasRemoved(t *testing.T) {
	ctx := context.Background()
	const withDB = shopV1 + "resources:\n  db:\n    postgres: \"17\"\n"
	for _, stage := range []string{heldRead, heldTx} {
		for name, work := range map[string]func(f *fixture) error{
			"deploy": func(f *fixture) error { _, err := f.owner.Deploy(ctx, "shop", withDB, nil); return err },
			"secret": func(f *fixture) error { return f.owner.SetSecret(ctx, "shop", "LATE", "v4lue") },
			"env":    func(f *fixture) error { return f.owner.SetEnv(ctx, "shop", "web.MODE", "x") },
			"rename": func(f *fixture) error { _, err := f.owner.RenameApp(ctx, "shop", "store"); return err },
		} {
			if stage == heldRead && name != "deploy" || stage == heldTx && name == "rename" {
				continue // no such point in it
			}
			t.Run(stage+"/"+name, func(t *testing.T) {
				f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
					o.Data = postgres.New(o.Vault.Orgs(func(org string) *store.Scoped { return allApps(o.Store, org) }), postgres.Options{})
				})
				undeployed(t, f, "shop")
				p := removePlan(t, f, "shop")
				onHeld(t, f, stage, 1, func() {
					f.srv.Service().beforeHeldTx.Store(nil)
					// The deploy has made a password by now, at heldTx: the plan
					// is of what is there.
					if stage == heldTx && name == "deploy" {
						p = removePlan(t, f, "shop")
					}
					if _, err := f.owner.RemoveApp(ctx, "shop", p.Digest); err != nil {
						t.Fatal(err)
					}
				})
				if err := work(f); kindOfHTTP(err) < 400 || kindOfHTTP(err) >= 500 {
					t.Errorf("%s = %v, want a refusal", name, err)
				}
				if appThere(t, f, "shop") {
					t.Error("shop is there again")
				}
				q := store.Unscoped(f.st, "test: what is left under the name")
				for _, table := range []string{"specs", "deployments", "app_fragments", "overrides", "secrets"} {
					var n int
					if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE org_id=? AND app='shop'`, org).Scan(&n); err != nil || n != 0 {
						t.Errorf("%s: %d rows left, %v", table, n, err)
					}
				}
			})
		}
	}
}

// An agent's removal is always held. The approval says what goes, waits
// among the app's own approvals without voiding itself, and is void once
// more would go.
func TestRemoveAppHeldForAgents(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	undeployed(t, h.fixture, "shop")
	const path = "/v1/apps/shop/remove"
	body := func() string { return `{"plan":"` + removePlan(t, h.fixture, "shop").Digest + `"}` }
	first := body()
	id := h.heldID(t, "POST", path, first)
	hold, err := h.st.Hold(ctx, id)
	if err != nil || hold.Summary != "remove the app shop, which was never deployed, for good, with 1 secret (API_KEY)" {
		t.Errorf("hold = %+v, %v", hold, err)
	}
	h.approve(t, id)
	setSecrets(t, h.fixture, "shop", "LATE")
	if code, _, out := h.call(t, h.agent.Token, "POST", path, first, map[string]string{"Approval": id}); code != http.StatusForbidden || !appThere(t, h.fixture, "shop") {
		t.Errorf("with more to remove = %d %s", code, out)
	}
	now := body()
	id = h.heldID(t, "POST", path, now)
	h.approve(t, id)
	if p := removePlan(t, h.fixture, "shop"); p.Approvals != 2 {
		t.Errorf("%d approvals, want the two", p.Approvals)
	}
	if code, _, out := h.call(t, h.agent.Token, "POST", path, now, map[string]string{"Approval": id}); code != http.StatusOK || appThere(t, h.fixture, "shop") {
		t.Errorf("approved = %d %s", code, out)
	}
	if code, _, out := h.call(t, h.agent.Token, "POST", path, `{}`, nil); code != http.StatusBadRequest {
		t.Errorf("without a plan = %d %s", code, out)
	}
}

// An app stays listed after its last secret, so that it can be removed and
// nobody takes its name with the access that is left.
func TestAppWithoutSecretsStaysListed(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	undeployed(t, f, "shop")
	if err := f.owner.DeleteSecret(ctx, "shop", "API_KEY", deletePlan(t, f, "shop", "API_KEY").Digest); err != nil {
		t.Fatal(err)
	}
	apps, err := f.owner.Apps(ctx)
	if err != nil || len(apps) != 1 || apps[0].Name != "shop" || apps[0].Status != StatusNone {
		t.Errorf("apps = %+v, %v", apps, err)
	}
	if ss, err := f.owner.Secrets(ctx, "shop"); err != nil || len(ss) != 0 {
		t.Errorf("its secrets = %v, %v; want none and no error", ss, err)
	}
	if _, err := f.owner.Env(ctx, "shop"); kindOfHTTP(err) != http.StatusConflict || !strings.Contains(err.Error(), `app "shop" was never deployed: deploy it first`) {
		t.Errorf("its env: %v", err)
	}
	if _, err := f.owner.RemoveApp(ctx, "shop", removePlan(t, f, "shop").Digest); err != nil {
		t.Error(err)
	}
}

// refusedSpec is an app with a database, refused only once its password is
// made: its domain is another app's.
const refusedSpec = "name: fresh\nservices:\n  web:\n    image: nginx:1.27\n    expose:\n      port: 80\n      domain: shop.example.com\nresources:\n  db:\n    postgres: \"17\"\n"

// A first deploy that is refused leaves no app and no password behind, and
// the audit log says that it failed. Who deploys may be allowed no more than
// that.
func TestRefusedFirstDeployLeavesNothing(t *testing.T) {
	ctx := context.Background()
	start := func(t *testing.T) *fixture {
		f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
			o.Data = postgres.New(o.Vault.Orgs(func(org string) *store.Scoped { return allApps(o.Store, org) }), postgres.Options{})
		})
		if _, err := f.owner.Deploy(ctx, "shop", "name: shop\nservices:\n  web:\n    image: nginx:1.27\n    expose:\n      port: 80\n      domain: shop.example.com\n", nil); err != nil {
			t.Fatal(err)
		}
		return f
	}
	refuse := func(t *testing.T, f *fixture) {
		t.Helper()
		dee := appActor(org, "dee", RoleDeployer, "")
		dee.Access = testAccess(org, "dee", RoleDeployer)
		_, err := f.srv.Service().Deploy(ctx, dee, "fresh", DeployRequest{Spec: refusedSpec})
		if err == nil || !strings.Contains(err.Error(), "already exposed") {
			t.Fatalf("the deploy = %v, want a refusal for its domain", err)
		}
	}
	t.Run("alone", func(t *testing.T) {
		f := start(t)
		refuse(t, f)
		if appThere(t, f, "fresh") || hasSecret(t, f, "fresh", "DB_PASSWORD") {
			t.Error("the refused deploy left an app or its password")
		}
		if n := len(auditActions(t, f, "secret.delete")); n != 1 {
			t.Errorf("%d passwords were taken back, want 1: the test proves nothing", n)
		}
		if es := auditActions(t, f, "deploy.failed"); len(es) != 1 || es[0].Target != "fresh" {
			t.Errorf("deploy.failed: %+v", es)
		}
	})
	// What somebody else put there meanwhile keeps the app, whole.
	for name, put := range map[string]func(t *testing.T, f *fixture){
		"secret": func(t *testing.T, f *fixture) { setSecrets(t, f, "fresh", "API_KEY") },
		"env": func(t *testing.T, f *fixture) {
			if err := f.owner.SetEnv(ctx, "fresh", "web.MODE", "x"); err != nil {
				t.Fatal(err)
			}
		},
		"role":   func(t *testing.T, f *fixture) { scopedAdmin(t, f, "fresh") },
		"deploy": func(t *testing.T, f *fixture) { t.Cleanup(f.srv.Service().deploying.begin(org, "fresh")) },
	} {
		t.Run(name, func(t *testing.T) {
			f := start(t)
			svc := f.srv.Service()
			hook := func(stage, app string) {
				if stage == heldRead && app == "fresh" {
					svc.beforeHeldTx.Store(nil)
					if _, err := allApps(f.st, org).EnsureApp(ctx, "fresh"); err != nil {
						t.Fatal(err)
					}
					put(t, f)
				}
			}
			svc.beforeHeldTx.Store(&hook)
			refuse(t, f)
			if !appThere(t, f, "fresh") || !hasSecret(t, f, "fresh", "DB_PASSWORD") {
				t.Error("the app was taken away")
			}
			// It can be removed by hand.
			if _, err := f.owner.RemoveApp(ctx, "fresh", removePlan(t, f, "fresh").Digest); err != nil {
				t.Error(err)
			}
		})
	}
}
