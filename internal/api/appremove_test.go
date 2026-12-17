package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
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
		Dropped: []string{"token `ci-both` (also serves `blog`)", "`dee`: `deployer` on `shop`", "`vera`: `viewer` on `shop`", "`vera`: removed from `" + org + "`", "token `ci-shop`"},
		Rules:   []string{"`only-shop` is deleted: it is for this app alone", "`both` stays, for its other apps"}, Requests: []string{}, Digest: p.Digest}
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
	b.Dropped = slices.DeleteFunc(b.Dropped, func(l string) bool { return l == "token `ci-both` (also serves `shop`)" })
	b.Dropped = append(b.Dropped, "`dee`: removed from `"+org+"`")
	slices.Sort(b.Dropped)
	b.Rules = []string{"`both` is deleted: it is for this app alone"}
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
			// Another app under the former name is made on purpose.
			if err := f.owner.MakeApp(ctx, "shop", "API_KEY", "v4lue-of-shop"); err != nil {
				t.Fatal(err)
			}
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
	if err != nil || hold.Summary != "remove the app `shop`, which was never deployed, for good\n1 secret deleted, whose value can't be brought back: `API_KEY`." {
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
		"deploy": func(t *testing.T, f *fixture) { f.srv.Service().deploying.begin(org, "fresh") },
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
			// Its password opens nothing, as no database was made, so it may go;
			// not while a deploy may be making one.
			plan, err := f.owner.PlanDeleteSecret(ctx, "fresh", "DB_PASSWORD")
			if name == "deploy" {
				if kindOfHTTP(err) != http.StatusConflict || !strings.Contains(err.Error(), "may be making right now") {
					t.Errorf("the password during a deploy: %v", err)
				}
			} else if err != nil {
				t.Errorf("the password: %v", err)
			} else if err := f.owner.DeleteSecret(ctx, "fresh", "DB_PASSWORD", plan.Digest); err != nil {
				t.Errorf("the password: %v", err)
			}
			// It can be removed by hand.
			if _, err := f.owner.RemoveApp(ctx, "fresh", removePlan(t, f, "fresh").Digest); err != nil {
				t.Error(err)
			}
		})
	}
}

// A refused deploy of an app that was there before, empty, leaves it there:
// it didn't make it.
func TestRefusedDeployLeavesAnAppThatWasThere(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "shop", strings.Replace(refusedSpec, "name: fresh", "name: shop", 1), nil); err != nil {
		t.Fatal(err)
	}
	a, err := allApps(f.st, org).EnsureApp(ctx, "fresh")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "fresh", refusedSpec, nil); err == nil || !strings.Contains(err.Error(), "already exposed") {
		t.Fatalf("the deploy = %v, want a refusal for its domain", err)
	}
	if id := appIDOf(t, f.st, org, "fresh"); id != a.ID {
		t.Errorf("the app is %q now, was %q", id, a.ID)
	}
	// Nor does another app's id take it away.
	f.srv.Service().deploying.begin(org, "fresh")
	f.srv.Service().endDeploy(ctx, org, "fresh", "another-id", true)
	if !appThere(t, f, "fresh") {
		t.Error("removed for another app's id")
	}
}

// Of two first deploys that overlap and are both refused, the last takes
// back what the first made.
func TestOverlappingRefusedFirstDeploys(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Data = postgres.New(o.Vault.Orgs(func(org string) *store.Scoped { return allApps(o.Store, org) }), postgres.Options{})
	})
	ctx := context.Background()
	svc, owner := f.srv.Service(), OwnerActor(org, SourceCLI)
	if _, err := f.owner.Deploy(ctx, "shop", "name: shop\nservices:\n  web:\n    image: nginx:1.27\n    expose:\n      port: 80\n      domain: shop.example.com\n", nil); err != nil {
		t.Fatal(err)
	}
	first, cancel := context.WithCancel(ctx)
	defer cancel()
	secondIn, firstOut, secondDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	hook := func(stage, app string) {
		if app != "fresh" {
			return
		}
		if stage == heldTx { // the first: its app is made; the second begins, and the first is given up
			go func() {
				_, err := svc.Deploy(ctx, owner, "fresh", DeployRequest{Spec: refusedSpec})
				secondDone <- err
			}()
			<-secondIn
			cancel()
			return
		}
		if first.Err() == nil && appThere(t, f, "fresh") { // the second: it has found the app there
			close(secondIn)
			<-firstOut
		}
	}
	svc.beforeHeldTx.Store(&hook)
	defer svc.beforeHeldTx.Store(nil)
	if _, err := svc.Deploy(first, owner, "fresh", DeployRequest{Spec: strings.Replace(refusedSpec, "shop.example.com", "fresh.example.com", 1)}); err == nil {
		t.Fatal("the first deploy was not given up")
	}
	if !appThere(t, f, "fresh") {
		t.Error("the first took the app from under the second")
	}
	close(firstOut)
	if err := <-secondDone; err == nil {
		t.Fatal("the second deploy was not refused")
	}
	if appThere(t, f, "fresh") || hasSecret(t, f, "fresh", "DB_PASSWORD") {
		t.Error("the second left the app or its password")
	}
}

// Two refused first deploys that end at the same moment: one of them is the
// last, and takes the app back.
func TestRefusedFirstDeploysEndTogether(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	for range 20 {
		a, err := allApps(f.st, org).EnsureApp(ctx, "fresh")
		if err != nil {
			t.Fatal(err)
		}
		svc.deploying.begin(org, "fresh")
		svc.deploying.begin(org, "fresh")
		var wg sync.WaitGroup
		for _, made := range []string{a.ID, ""} {
			wg.Go(func() { svc.endDeploy(ctx, org, "fresh", made, true) })
		}
		wg.Wait()
		if appThere(t, f, "fresh") {
			t.Fatal("both left the app to the other")
		}
		if svc.deploying.underWay(org, "fresh") {
			t.Fatal("a deploy is still counted")
		}
	}
	// One that worked beside it keeps the app.
	a, err := allApps(f.st, org).EnsureApp(ctx, "fresh")
	if err != nil {
		t.Fatal(err)
	}
	svc.deploying.begin(org, "fresh")
	svc.deploying.begin(org, "fresh")
	svc.endDeploy(ctx, org, "fresh", a.ID, true)
	svc.endDeploy(ctx, org, "fresh", "", false)
	if !appThere(t, f, "fresh") {
		t.Error("the app went though the last deploy worked")
	}
}

// Who approves a removal reads all that goes, as at the dialog.
func TestRemoveAppApprovalSaysEverything(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	svc, owner := h.srv.Service(), OwnerActor(org, SourceCLI)
	undeployed(t, h.fixture, "shop")
	undeployed(t, h.fixture, "blog")
	if err := h.owner.SetEnv(ctx, "shop", "web.MODE", "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveRule(ctx, owner, "shop-alerts", RuleRequest{Apps: []string{"shop"}, Roles: []string{string(RoleOwner)}}); err != nil {
		t.Fatal(err)
	}
	all := allApps(h.st, org)
	shop, blog := appIDOf(t, h.st, org, "shop"), appIDOf(t, h.st, org, "blog")
	if _, err := all.PutAPIToken(ctx, store.APIToken{Hash: "h-ci", ID: "ci", OrgID: org, AccountID: h.person.ID, Kind: kindIntegration,
		Name: "blog-ci\nNothing else goes.", Scopes: []string{"read"}, Apps: []string{shop, blog}}); err != nil {
		t.Fatal(err)
	}
	if err := all.PutNotifyMute(ctx, store.NotifyMute{ID: "m", AccountID: h.person.ID, AppID: shop, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	h.heldID(t, "PUT", "/v1/apps/blog/secrets/COPY", `{"from":"shop/API_KEY"}`)
	p := removePlan(t, h.fixture, "shop")
	id := h.heldID(t, "POST", "/v1/apps/shop/remove", `{"plan":"`+p.Digest+`"}`)
	hold, err := h.st.Hold(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.ReplaceAll(`remove the app 'shop', which was never deployed, for good
1 secret deleted, whose value can't be brought back: 'API_KEY'.
1 environment value deleted: 'web.env.MODE'.
Access that ends: token 'blog-ci Nothing else goes.' (also serves 'blog').
Notification rule 'shop-alerts' is deleted: it is for this app alone.
1 mute of its notifications deleted.
Stays: an agent's request to copy the secret 'API_KEY' into 'blog': it fails.`, "'", "`")
	want = strings.NewReplacer("can`t", "can't", "agent`s", "agent's").Replace(want)
	if hold.Summary != want {
		t.Errorf("summary:\n%s\nwant:\n%s", hold.Summary, want)
	}
}

// A request that outlives the app is said: a copy of its secret, and one
// for a value made before the app was there.
func TestRemovePlanNamesWhatOutlivesTheApp(t *testing.T) {
	h := newHoldFixture(t)
	fill := h.heldID(t, "POST", "/v1/apps/shop/secrets/API_KEY/fill", "")
	undeployed(t, h.fixture, "shop")
	p := removePlan(t, h.fixture, "shop")
	if want := []string{"an agent's request from before the app was there, for a value for the secret `API_KEY`: approving it makes an app of this name again"}; !slices.Equal(p.Requests, want) || p.Approvals != 0 {
		t.Errorf("plan = %s", jsonBody(p))
	}
	if _, err := h.owner.RemoveApp(context.Background(), "shop", p.Digest); err != nil {
		t.Fatal(err)
	}
	// A deploy asked for before makes the app again too, and is said; one
	// request more is another plan.
	deploy := h.heldID(t, "POST", "/v1/apps/shop/deploy", jsonBody(DeployRequest{Spec: shopV1}))
	undeployed(t, h.fixture, "shop")
	p = removePlan(t, h.fixture, "shop")
	if want := []string{"2 agents' requests from before the app was there, for a value for the secret `API_KEY` and a deploy of it: approving one makes an app of this name again"}; !slices.Equal(p.Requests, want) || p.Approvals != 0 {
		t.Errorf("with a deploy: %s", jsonBody(p))
	}
	if err := allApps(h.st, org).DecideHold(context.Background(), deploy, "denied", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if len(removePlan(t, h.fixture, "shop").Requests) != 1 || removePlan(t, h.fixture, "shop").Digest == p.Digest {
		t.Error("a request that is over still counts")
	}
	// Another request with the same words is another plan.
	was := removePlan(t, h.fixture, "shop")
	if err := allApps(h.st, org).DecideHold(context.Background(), fill, "denied", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := allApps(h.st, org).PutHoldCapped(context.Background(), store.ApprovalHold{ID: "again", OrgID: org, GrantID: "g", AccountID: h.person.ID,
		Method: fillMethod, RequestHash: "h", State: "pending", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		MaskedRequest: json.RawMessage(`{"path":{"app":"shop","name":"API_KEY"}}`)}, maxPendingHolds); err != nil {
		t.Fatal(err)
	}
	if now := removePlan(t, h.fixture, "shop"); !slices.Equal(now.Requests, was.Requests) || now.Digest == was.Digest {
		t.Errorf("another request: %q, the same digest as %q", now.Requests, was.Requests)
	}
}

// What an agent can add to an app, as much as it likes and under names of
// its choice, is one line with the number: it doesn't push down, or aside,
// the access that ends, and its names are set off as names.
func TestRemovalSaysTheCostliestFirst(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	undeployed(t, h.fixture, "shop")
	undeployed(t, h.fixture, "blog")
	shop, blog := appIDOf(t, h.st, org, "shop"), appIDOf(t, h.st, org, "blog")
	for name, apps := range map[string][]string{"a-shop": {shop}, "z `both`": {shop, blog}} {
		if _, err := allApps(h.st, org).PutAPIToken(ctx, store.APIToken{Hash: "h-" + name, ID: name, OrgID: org, AccountID: h.person.ID, Kind: kindIntegration,
			Name: name, Scopes: []string{"read"}, Apps: apps}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 60 {
		name := fmt.Sprintf("AA_NOTHING_ELSE_IS_AFFECTED_%02d", i)
		if code, _, out := h.call(t, h.agent.Token, "PUT", "/v1/apps/shop/secrets/"+name, `{"value":"x"}`, nil); code != http.StatusNoContent {
			t.Fatalf("set %s = %d %s", name, code, out)
		}
	}
	// The oldest first, so that what was there before is named.
	for _, name := range []string{"web.ZONE", "web.AREA"} {
		if err := h.owner.SetEnv(ctx, "shop", name, "x"); err != nil {
			t.Fatal(err)
		}
	}
	p := removePlan(t, h.fixture, "shop")
	if len(p.Secrets) != 61 {
		t.Errorf("%d secrets, want every one in the plan", len(p.Secrets))
	}
	hold, err := h.st.Hold(ctx, h.heldID(t, "POST", "/v1/apps/shop/remove", `{"plan":"`+p.Digest+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"remove the app `shop`, which was never deployed, for good",
		"61 secrets deleted, whose values can't be brought back: `API_KEY`, `AA_NOTHING_ELSE_IS_AFFECTED_00`, `AA_NOTHING_ELSE_IS_AFFECTED_01` and 58 more, which the app's Env and secrets page lists.",
		"2 environment values deleted: `web.env.ZONE` and `web.env.AREA`.",
		"Access that ends: token `z 'both'` (also serves `blog`).",
		"Access that ends: token `a-shop`."}
	if got := strings.Split(hold.Summary, "\n"); !slices.Equal(got, want) {
		t.Errorf("summary:\n%s\nwant:\n%s", hold.Summary, strings.Join(want, "\n"))
	}
}

// The digest is of this app and of what is in it now: a changed override
// and another app under the name have another one.
func TestRemoveDigest(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	undeployed(t, f, "shop")
	set := func(v string) string {
		if err := f.owner.SetEnv(ctx, "shop", "web.MODE", v); err != nil {
			t.Fatal(err)
		}
		return removePlan(t, f, "shop").Digest
	}
	if set("x") == set("y") {
		t.Error("an override's new value doesn't change the digest")
	}
	if _, err := allApps(f.st, org).EnsureApp(ctx, "bare"); err != nil {
		t.Fatal(err)
	}
	was := removePlan(t, f, "bare").Digest
	if _, err := f.owner.RemoveApp(ctx, "bare", was); err != nil {
		t.Fatal(err)
	}
	if _, err := allApps(f.st, org).EnsureApp(ctx, "bare"); err != nil {
		t.Fatal(err)
	}
	if removePlan(t, f, "bare").Digest == was {
		t.Error("another app of the name has the same digest")
	}
}

// Moving an app names the other apps that its access serves, too.
func TestMovePlanNamesWhatAccessAlsoServes(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	all := allApps(r.st, org)
	blog, err := all.EnsureApp(ctx, "blog")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := all.PutAPIToken(ctx, store.APIToken{Hash: "h-both", ID: "both", OrgID: org, AccountID: "x", Kind: kindIntegration, Name: "ci-both",
		Scopes: []string{"read"}, Apps: []string{appIDOf(t, r.st, org, "galerie"), blog.ID}}); err != nil {
		t.Fatal(err)
	}
	if p := r.plan(t, "perline"); !slices.Contains(p.Dropped, "token ci-both (also serves blog)") {
		t.Errorf("dropped: %q", p.Dropped)
	}
}
