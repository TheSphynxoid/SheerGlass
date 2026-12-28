package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An app's former names (oldnames.go): storefront, renamed to shop.

// plainSpec is an app called name with one service.
func plainSpec(name string) string {
	return "name: " + name + "\nservices:\n  web:\n    image: nginx:1.27\n"
}

// oldNameRig is a fixture with storefront deployed and done.
func oldNameRig(t *testing.T) (*fixture, *Service, Actor) {
	t.Helper()
	f := newFixtureWith(t, time.Second, nil)
	deployPlain(t, f, "storefront")
	return f, f.srv.Service(), OwnerActor(org, SourceCLI)
}

func deployPlain(t *testing.T, f *fixture, app string) {
	t.Helper()
	if _, err := f.owner.Deploy(context.Background(), app, plainSpec(app), nil); err != nil {
		t.Fatalf("deploy %s: %v", app, err)
	}
	markDone(t, f, app)
}

func renameTo(t *testing.T, f *fixture, app, to string) {
	t.Helper()
	if _, err := f.owner.RenameApp(context.Background(), app, to); err != nil {
		t.Fatalf("rename %s to %s: %v", app, to, err)
	}
}

// today is the day the tests' renames are made on, as a refusal says it.
func today() string { return time.Now().UTC().Format(time.DateOnly) }

// renamed checks that err refuses a former name of the app now called to
// ("" for none that can be told), and returns its text.
func renamed(t *testing.T, what string, err error, to string) string {
	t.Helper()
	var se *ServiceError
	if !errors.As(err, &se) || !se.OldName || se.Code != "" || se.Kind != KindNotFound || se.RenamedTo != to {
		t.Fatalf("%s: %+v (%v); want a former name of %q", what, se, err, to)
	}
	return se.Message
}

// appNamesOf are the names of every app row of the default organisation.
func appNamesOf(t *testing.T, f *fixture) string {
	t.Helper()
	as, err := allApps(f.st, org).Apps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range as {
		out = append(out, a.Name)
	}
	return strings.Join(out, " ")
}

// TestOldNameOnEveryRoute: every route that names an app in its path, and
// those that name one in the query or the body, answer its former name with
// not_found and the name now, and change nothing. A new route with {app}
// is covered as it is.
func TestOldNameOnEveryRoute(t *testing.T) {
	f, _, _ := oldNameRig(t)
	renameTo(t, f, "storefront", "shop")
	olga := putMember(t, f.st, org, "olga", RoleOwner, true)
	token := putToken(t, f.st, org, olga.ID, kindPersonal, "laptop", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	bodies := map[string]string{
		"POST /v1/apps/{app}/deploy":         jsonBody(DeployRequest{Spec: plainSpec("storefront")}),
		"POST /v1/apps/{app}/remove":         `{"plan":"sha256:0"}`,
		"PUT /v1/apps/{app}/secrets/{name}":  `{"value":"v"}`,
		"PUT /v1/apps/{app}/env/{name}":      `{"value":"v"}`,
		"POST /v1/apps/{app}/rename":         `{"name":"other"}`,
		"POST /v1/apps/{app}/move":           `{"to":"acme","plan":"x"}`,
		"POST /v1/apps/{app}/runs":           `{"service":"web","command":["true"]}`,
		"PUT /v1/apps/{app}/domain/{domain}": `{"domain":"x.example.net"}`,
	}
	type call struct{ method, path, body string }
	var calls []call
	for _, rt := range routeTable {
		method, _, _ := strings.Cut(rt.pattern, " ")
		if strings.Contains(rt.pattern, "{app}") {
			calls = append(calls, call{method, scopePath(rt.pattern, routeScopeCase{}, "storefront"), bodies[rt.pattern]})
		}
	}
	if len(calls) < 20 {
		t.Fatalf("only %d routes with {app}", len(calls))
	}
	calls = append(calls,
		call{"GET", "/v1/ps?app=storefront", ""},
		call{"GET", "/v1/audit?app=storefront", ""},
		call{"GET", "/v1/notifications?app=storefront", ""},
		call{"POST", "/v1/notify/mutes", `{"app":"storefront"}`},
		call{"DELETE", "/v1/org/members/olga/access?app=storefront", ""},
		call{"PUT", "/v1/notify/rules/down", `{"apps":["storefront"],"roles":["owner"]}`},
		call{"POST", "/v1/backups/run", `{"app":"storefront","resource":"db"}`},
		call{"POST", "/v1/backups/check", `{"app":"storefront","resource":"db"}`},
		call{"POST", "/v1/org/invites", `{"role":"viewer","apps":["storefront"]}`},
		call{"POST", "/v1/tokens", `{"name":"ci","scopes":["read"],"apps":["storefront"]}`},
		call{"PUT", "/v1/org/members/olga", `{"role":"viewer","apps":["storefront"]}`},
		call{"PUT", "/v1/apps/shop/secrets/KEY", `{"from":"storefront/KEY"}`},
	)
	before := len(f.auditActions(t))
	for _, c := range calls {
		code, _, body := f.call(t, token, c.method, c.path, c.body, nil)
		var eb ErrorBody
		if err := json.Unmarshal([]byte(body), &eb); err != nil {
			t.Errorf("%s %s = %d %s", c.method, c.path, code, body)
			continue
		}
		if code != http.StatusNotFound || eb.Code != CodeNotFound || eb.RenamedTo == nil || *eb.RenamedTo != "shop" ||
			!strings.HasPrefix(eb.Error, `"storefront" was renamed to "shop" on `+today()+". Nothing was ") {
			t.Errorf("%s %s = %d %s", c.method, c.path, code, body)
		}
	}
	if got := appNamesOf(t, f); got != "shop" {
		t.Errorf("the apps are %s, want shop alone", got)
	}
	if after := len(f.auditActions(t)); after != before {
		t.Errorf("%d audit entries written by refusals of a former name", after-before)
	}
}

// TestEveryFormerNameCounts: two renames one after the other, a rename back,
// and a new app on a former name.
func TestEveryFormerNameCounts(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	read := func(name string) error {
		_, err := svc.Env(ctx, owner, name)
		return svc.orOldName(ctx, owner, name, err)
	}
	renameTo(t, f, "storefront", "boutique")
	renameTo(t, f, "boutique", "shop")
	for _, old := range []string{"storefront", "boutique"} {
		renamed(t, old, read(old), "shop")
	}
	// Back to its first name: that is the app again, and shop is a former one.
	renameTo(t, f, "shop", "storefront")
	if err := read("storefront"); err != nil {
		t.Errorf("storefront, renamed back: %v", err)
	}
	for _, old := range []string{"shop", "boutique"} {
		renamed(t, old, read(old), "storefront")
	}
	// A new app on a former name is the one meant.
	if _, err := svc.Deploy(ctx, owner, "shop", DeployRequest{Spec: plainSpec("shop"), NewApp: true}); err != nil {
		t.Fatal(err)
	}
	if err := read("shop"); err != nil {
		t.Errorf("the new shop: %v", err)
	}
	if _, err := svc.Deploy(ctx, owner, "shop", DeployRequest{Spec: plainSpec("shop")}); err != nil {
		t.Errorf("the new shop's next deploy: %v", err)
	}
	// A name nobody ever had stays what it was.
	if err := read("nosuch"); CodeOf(err) != CodeNotFound {
		t.Errorf("an unknown name: %v", err)
	}
}

// TestFormerNameOfSeveralApps: with more than one app the name may mean,
// each is named and none is chosen.
func TestFormerNameOfSeveralApps(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	renameTo(t, f, "storefront", "shop")
	if _, err := svc.Deploy(ctx, owner, "storefront", DeployRequest{Spec: plainSpec("storefront"), NewApp: true}); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "storefront")
	renameTo(t, f, "storefront", "gallery")
	_, err := svc.Deploy(ctx, owner, "storefront", DeployRequest{Spec: plainSpec("storefront")})
	msg := renamed(t, "storefront", err, "")
	want := fmt.Sprintf(`"storefront" is a former name of more than one app: "gallery" (renamed on %s), "shop" (renamed on %s). Nothing was deployed. `+
		`Find out which app is meant, and use its name now. Only if a second, empty app called "storefront" is wanted, deploy with --new-app (in the API: "new_app": true)`, today(), today())
	if msg != want {
		t.Errorf("got  %s\nwant %s", msg, want)
	}
}

// TestDeployUnderAnOldName: it is refused with both ways on, whatever the
// deployment was to change, and makes nothing. new_app makes a new app on
// purpose, once.
func TestDeployUnderAnOldName(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	renameTo(t, f, "storefront", "shop")
	_, err := svc.Deploy(ctx, owner, "storefront", DeployRequest{Spec: plainSpec("storefront")})
	want := `"storefront" was renamed to "shop" on ` + today() + `. Nothing was deployed. To deploy to that app, change the name in sheerglass.yaml to "shop" (name: shop; ask first if the project isn't yours), then deploy again. ` +
		`Only if a second, empty app called "storefront" is wanted, deploy with --new-app (in the API: "new_app": true)`
	if got := renamed(t, "deploy", err, "shop"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := appNamesOf(t, f); got != "shop" {
		t.Fatalf("the apps after the refused deploy: %s", got)
	}
	_, err = svc.Deploy(ctx, owner, "shop", DeployRequest{Spec: plainSpec("shop"), NewApp: true})
	if CodeOf(err) != CodeConflict || !strings.Contains(err.Error(), "there is an app called shop already") {
		t.Errorf("new_app for an app that exists: %v", err)
	}
	res, err := svc.Deploy(ctx, owner, "storefront", DeployRequest{Spec: plainSpec("storefront"), NewApp: true})
	if err != nil || !res.NewApp {
		t.Fatalf("new_app: %+v, %v", res, err)
	}
	if res, err = svc.Deploy(ctx, owner, "shop", DeployRequest{Spec: plainSpec("shop")}); err != nil || res.NewApp {
		t.Errorf("a deploy of an app that exists: %+v, %v", res, err)
	}
	if res, err = svc.Deploy(ctx, owner, "fresh", DeployRequest{Spec: plainSpec("fresh")}); err != nil || !res.NewApp {
		t.Errorf("a first deploy under a name nobody had: %+v, %v", res, err)
	}
}

// TestRefusedFirstDeployTakesNoName: a first deploy that was refused leaves a
// row and the passwords made for it. That is no app: under a former name it
// changes no answer, unless it was asked for (new_app), which then lets its
// secrets be set.
func TestRefusedFirstDeployTakesNoName(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	renameTo(t, f, "storefront", "shop")
	needsKey := plainSpec("storefront") + "    secrets: [KEY]\n"
	// As a release before this one left it.
	if _, err := allApps(f.st, org).EnsureApp(ctx, "storefront"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Admit(ctx, owner, Check{Kind: CheckApp, Perm: authz.AppRead}, "storefront"); err == nil {
		t.Error("a row with nothing in it hides the former name")
	}
	_, err := svc.Deploy(ctx, owner, "storefront", DeployRequest{Spec: needsKey})
	renamed(t, "a deploy over the row", err, "shop")
	_, err = svc.SetSecret(ctx, owner, "storefront", "KEY", "v")
	renamed(t, "a secret over the row", err, "shop")
	renamed(t, "an override over the row", svc.SetEnv(ctx, owner, "storefront", "web.A", "v"), "shop")

	if _, err := svc.Deploy(ctx, owner, "storefront", DeployRequest{Spec: needsKey, NewApp: true}); CodeOf(err) != CodeInvalid {
		t.Fatalf("new_app without its secret: %v", err)
	}
	if _, err := svc.SetSecret(ctx, owner, "storefront", "KEY", "v"); err != nil {
		t.Fatalf("the secret of the app asked for: %v", err)
	}
	if _, err := svc.Deploy(ctx, owner, "storefront", DeployRequest{Spec: needsKey}); err != nil {
		t.Errorf("its deploy: %v", err)
	}
}

// TestAgentNeverMarksALeftoverRow: a row left under a former name by a deploy
// that v0.18.0 refused is made an app by no request of an agent's that
// nobody approved, and an approval says whose name it was, also once the row
// holds something.
func TestAgentNeverMarksALeftoverRow(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	deployPlain(t, h.fixture, "storefront")
	renameTo(t, h.fixture, "storefront", "shop")
	if _, err := allApps(h.st, org).EnsureApp(ctx, "storefront"); err != nil {
		t.Fatal(err)
	}
	const path = "/v1/apps/storefront/deploy"
	refused := func(when string) {
		t.Helper()
		for _, c := range [][3]string{{"POST", path, jsonBody(DeployRequest{Spec: plainSpec("storefront")})},
			{"PUT", "/v1/apps/storefront/env/web.A", `{"value":"v"}`}, {"PUT", "/v1/apps/storefront/secrets/KEY", `{"value":"v"}`}} {
			if code, _, body := h.call(t, h.agent.Token, c[0], c[1], c[2], nil); code != http.StatusNotFound || !strings.Contains(body, `"renamed_to":"shop"`) {
				t.Errorf("%s: %s %s = %d %s", when, c[0], c[1], code, body)
			}
		}
	}
	refused("the row alone")
	svc, owner := h.srv.Service(), OwnerActor(org, SourceCLI)
	for _, bad := range []string{"garbage: [", plainSpec("other"), "name: storefront\nservices:\n  web: {}\n"} {
		req := DeployRequest{Spec: bad, NewApp: true}
		if code, _, body := h.call(t, h.agent.Token, "POST", path, jsonBody(req), nil); code == http.StatusOK {
			t.Errorf("new_app with %q = %d %s", bad, code, body)
		}
		// A person's mistake marks nothing either.
		if _, err := svc.Deploy(ctx, owner, "storefront", req); CodeOf(err) != CodeInvalid {
			t.Errorf("a person's new_app with %q: %v", bad, err)
		}
		refused(fmt.Sprintf("after new_app with %q", bad))
	}
	// Asked for by a person: an agent's deploy of it is held, and says whose
	// name it was, before the app holds anything and after.
	if _, err := svc.Deploy(ctx, owner, "storefront", DeployRequest{Spec: plainSpec("storefront") + "    secrets: [KEY]\n", NewApp: true}); CodeOf(err) != CodeInvalid {
		t.Fatalf("new_app without its secret: %v", err)
	}
	for _, when := range []string{"empty", "with a secret"} {
		var hb heldBody
		_, _, answer := h.call(t, h.agent.Token, "POST", path, jsonBody(DeployRequest{Spec: plainSpec("storefront")}), nil)
		if err := json.Unmarshal([]byte(answer), &hb); err != nil {
			t.Fatal(err)
		}
		hold, err := h.st.Hold(ctx, hb.ApprovalID)
		if want := "deploy `storefront`: this makes a new app; its name was another app's before: `shop` (renamed on "; err != nil || !strings.HasPrefix(hold.Summary, want) {
			t.Errorf("%s: summary %q, %v", when, hold.Summary, err)
		}
		if _, err := svc.SetSecret(ctx, owner, "storefront", "KEY", "v"); err != nil {
			t.Fatal(err)
		}
	}
}

// TestNewAppAlwaysHeld: new_app waits for a person even when the deploy
// would change nothing that is held by itself (here: no image is named).
func TestNewAppAlwaysHeld(t *testing.T) {
	h := newHoldFixture(t)
	spec := "name: fresh\nservices:\n  web:\n    build: {context: .}\n"
	risk := func(newApp bool) Risk {
		r, err := h.srv.Service().assessRisk(context.Background(), OwnerActor(org, SourceCLI), "Deploy",
			HeldRequest{Path: map[string]string{"app": "fresh"}, Body: []byte(jsonBody(DeployRequest{Spec: spec, NewApp: newApp}))})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if risk(false).Risky {
		t.Fatal("the deploy is held by itself: this test shows nothing")
	}
	if r := risk(true); !r.Risky || !strings.HasPrefix(r.Summary, "deploy `fresh`: this makes a new app") {
		t.Errorf("new_app: %+v", r)
	}
	// Nor does one with a spec that can't be read go by as harmless.
	if _, err := h.srv.Service().assessRisk(context.Background(), OwnerActor(org, SourceCLI), "Deploy",
		HeldRequest{Path: map[string]string{"app": "fresh"}, Body: []byte(jsonBody(DeployRequest{Spec: "garbage: [", NewApp: true}))}); CodeOf(err) != CodeInvalid {
		t.Errorf("new_app with garbage: %v", err)
	}
}

// TestNewAppMadeMeanwhile: an app that somebody else made while a new_app
// deploy ran is not taken for the new one.
func TestNewAppMadeMeanwhile(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	hook := func(string, string) { svc.beforeHeldTx.Store(nil); deployPlain(t, f, "fresh") }
	svc.beforeHeldTx.Store(&hook)
	_, err := svc.Deploy(ctx, owner, "fresh", DeployRequest{Spec: plainSpec("fresh"), NewApp: true})
	if CodeOf(err) != CodeConflict || !strings.Contains(err.Error(), "there is an app called fresh already") {
		t.Errorf("new_app over an app made meanwhile: %v", err)
	}
}

// TestFillUnderAnOldName: a fill-in request made before the app was renamed
// stores nothing under the name it had.
func TestFillUnderAnOldName(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	id := h.heldID(t, http.MethodPost, "/v1/apps/storefront/secrets/KEY/fill", "")
	person := Actor{Org: org, Name: "dana", Account: h.person.ID, Source: "ui", SessionHash: "sh", Access: testAccess(org, h.person.ID, RoleAdmin, "read", "secrets")}
	if _, err := store.Unscoped(h.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, "sh", 1, 1, h.person.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.st.SetReauth(ctx, "sh", time.Now()); err != nil {
		t.Fatal(err)
	}
	deployPlain(t, h.fixture, "blog")
	renameTo(t, h.fixture, "blog", "storefront")
	renameTo(t, h.fixture, "storefront", "shop")
	_, err := h.srv.Service().FillSecret(ctx, person, "sh", id, "v")
	renamed(t, "fill", err, "shop")
	if got := appNamesOf(t, h.fixture); got != "shop" {
		t.Errorf("the apps are %s, want shop alone", got)
	}
}

// TestOverrideCountsAsAnApp: a row under a former name that holds an
// override is somebody's app, and the name leads to it.
func TestOverrideCountsAsAnApp(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	renameTo(t, f, "storefront", "shop")
	all := allApps(f.st, org)
	if err := all.PutOverride(ctx, "storefront", "web.env.A", "v", "olga"); err != nil {
		t.Fatal(err)
	}
	if err := svc.oldName(ctx, f.st, owner, "storefront"); err != nil {
		t.Errorf("storefront with an override: %v", err)
	}
	if err := all.DeleteOverride(ctx, "storefront", "web.env.A"); err != nil {
		t.Fatal(err)
	}
	renamed(t, "without it", svc.oldName(ctx, f.st, owner, "storefront"), "shop")
}

// TestRenameBackOverALeftoverRow: the row that a refused deploy left, with
// the passwords made for it, does not keep its former name from the app. A
// row that is an app does, and loses nothing.
func TestRenameBackOverALeftoverRow(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	renameTo(t, f, "storefront", "shop")
	all := allApps(f.st, org)
	id := appIDOf(t, f.st, org, "shop")
	if _, err := all.EnsureApp(ctx, "storefront"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.vault.Generate(ctx, all, "storefront", "DB_PASSWORD", 16); err != nil {
		t.Fatal(err)
	}
	renameTo(t, f, "shop", "storefront")
	if got := appNamesOf(t, f); got != "storefront" || appIDOf(t, f.st, org, "storefront") != id {
		t.Errorf("the apps are %s", got)
	}
	if ms, err := svc.vault.List(ctx, all, "storefront"); err != nil || len(ms) != 0 {
		t.Errorf("the row's passwords: %+v, %v", ms, err)
	}
	deployPlain(t, f, "storefront")

	// A secret that somebody set is all that keeps this row.
	renameTo(t, f, "storefront", "shop")
	if _, err := all.EnsureApp(ctx, "storefront"); err != nil {
		t.Fatal(err)
	}
	if err := svc.vault.Set(ctx, all, "storefront", "KEY", "v", "olga"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RenameApp(ctx, owner, "shop", RenameRequest{Name: "storefront"}); CodeOf(err) != CodeConflict {
		t.Errorf("a rename over an app: %v", err)
	}
	if got, err := svc.vault.Resolve(ctx, all, "storefront", "KEY"); err != nil || got != "v" {
		t.Errorf("its secret: %q, %v", got, err)
	}
}

// TestNoNewAccessOnALeftoverRow: a role, a token, an invite or an agent's
// consent can't be limited to the row that a refused first deploy left under
// a former name. It is refused as if the row weren't there.
func TestNoNewAccessOnALeftoverRow(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	renameTo(t, f, "storefront", "shop")
	if _, err := allApps(f.st, org).EnsureApp(ctx, "storefront"); err != nil {
		t.Fatal(err)
	}
	memberActor(t, f.st, org, "eve", RoleViewer)
	apps := []string{"storefront"}
	_, err := svc.SetMemberAccess(ctx, owner, "eve", AccessRequest{Role: RoleDeployer, Apps: apps})
	renamed(t, "role", err, "shop")
	_, err = svc.CreateInvite(ctx, owner, InviteRequest{Role: RoleDeployer, Apps: apps})
	renamed(t, "invite", err, "shop")
	_, err = svc.CreateToken(ctx, memberActor(t, f.st, org, "ada", RoleAdmin), TokenRequest{Name: "ci", Scopes: []Scope{ScopeDeploy}, Apps: apps})
	renamed(t, "token", err, "shop")
	for app, reached := range map[string]bool{"storefront": false, "shop": true} {
		if id, err := svc.consentAppID(ctx, owner.Access, org, app); err != nil || (id != "") != reached {
			t.Errorf("consent on %s: %q, %v", app, id, err)
		}
	}
}

// TestRenameBackOverGivenAccess: access given on a left-over row before that
// was refused is never left tied to a deleted row, and never widened. A role,
// a token and an agent's access refuse the rename until somebody who may has
// taken them away; an invite, which nobody can take away, goes with the row.
func TestRenameBackOverGivenAccess(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	renameTo(t, f, "storefront", "shop")
	all := allApps(f.st, org)
	row, err := all.EnsureApp(ctx, "storefront")
	if err != nil {
		t.Fatal(err)
	}
	shop, far := appIDOf(t, f.st, org, "shop"), time.Now().Add(time.Hour)
	eve := memberActor(t, f.st, org, "eve", RoleViewer)
	ada := memberActor(t, f.st, org, "ada", RoleViewer) // eve's own tokens go with her role
	if err := errors.Join(
		all.SetBindings(ctx, eve.Account, []store.RoleBinding{{RoleID: string(RoleViewer), ScopeKind: store.ScopeKindOrg},
			{RoleID: string(RoleDeployer), ScopeKind: store.ScopeKindApp, ScopeID: row.ID}}),
		all.PutGrant(ctx, store.AgentGrant{ID: "g1", OrgID: org, AccountID: ada.Account, ClientID: "c1", Scopes: []string{"read"}, Apps: []string{row.ID}, ExpiresAt: far}),
		all.PutInvite(ctx, store.Invite{Hash: "only", OrgID: org, Role: string(RoleViewer), Apps: []string{row.ID}, ExpiresAt: far}),
		all.PutInvite(ctx, store.Invite{Hash: "other", OrgID: org, Role: string(RoleViewer), Apps: []string{shop}, ExpiresAt: far}),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := all.PutAPIToken(ctx, store.APIToken{ID: "t1", Hash: "h1", AccountID: ada.Account, Kind: "personal", Name: "ci", Scopes: []string{"read"}, Apps: []string{row.ID, shop}}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		tied string
		take func() error
	}{
		{"1 role, 1 token, 1 agent's access", func() error { _, err := svc.RemoveMemberAccess(ctx, owner, "eve", "storefront"); return err }},
		{"1 token, 1 agent's access", func() error { return svc.RevokeToken(ctx, owner, "t1") }},
		{"1 agent's access", func() error { return svc.RevokeGrant(ctx, owner, "g1") }},
	} {
		_, err := svc.RenameApp(ctx, owner, "shop", RenameRequest{Name: "storefront"})
		if CodeOf(err) != CodeConflict || !strings.Contains(err.Error(), "("+step.tied+")") {
			t.Errorf("with %s: %v", step.tied, err)
		}
		if got := appNamesOf(t, f); got != "shop storefront" {
			t.Errorf("a refused rename changed the apps: %s", got)
		}
		if err := step.take(); err != nil {
			t.Fatalf("taking away from %s: %v", step.tied, err)
		}
	}
	renameTo(t, f, "shop", "storefront")
	if _, err := f.st.TakeInvite(ctx, "only", time.Now()); !errors.Is(err, store.ErrInviteInvalid) {
		t.Errorf("the invite limited to the row: %v", err)
	}
	if inv, err := f.st.TakeInvite(ctx, "other", time.Now()); err != nil || !slices.Equal(inv.Apps, []string{shop}) {
		t.Errorf("the other invite: %+v, %v", inv, err)
	}
	if bs, err := all.Bindings(ctx, eve.Account); err != nil || len(bs) != 1 || bs[0].ScopeKind != store.ScopeKindOrg {
		t.Errorf("eve's roles: %+v, %v", bs, err)
	}
}

// TestRenamedWhileDeploying: the deploy that loses to a rename says the new
// name, and makes nothing.
func TestRenamedWhileDeploying(t *testing.T) {
	for _, stage := range []string{heldRead, heldTx} {
		t.Run(stage, func(t *testing.T) {
			f, svc, owner := oldNameRig(t)
			ctx := context.Background()
			done := false
			hook := func(at, app string) {
				if at == stage && app == "storefront" && !done {
					done = true
					renameTo(t, f, "storefront", "shop")
				}
			}
			svc.beforeHeldTx.Store(&hook)
			t.Cleanup(func() { svc.beforeHeldTx.Store(nil) })
			_, err := svc.Deploy(ctx, owner, "storefront", DeployRequest{Spec: plainSpec("storefront")})
			renamed(t, "deploy", err, "shop")
			if got := appNamesOf(t, f); got != "shop" {
				t.Errorf("the apps: %s", got)
			}
		})
	}
	// A write that would make the app again does not.
	for name, write := range map[string]func(*Service, Actor) error{
		"secret": func(s *Service, a Actor) error {
			_, err := s.SetSecret(context.Background(), a, "storefront", "KEY", "v")
			return err
		},
		"env": func(s *Service, a Actor) error { return s.SetEnv(context.Background(), a, "storefront", "web.A", "v") },
	} {
		t.Run(name, func(t *testing.T) {
			f, svc, owner := oldNameRig(t)
			hook := func(string, string) { svc.beforeHeldTx.Store(nil); renameTo(t, f, "storefront", "shop") }
			svc.beforeHeldTx.Store(&hook)
			if err := write(svc, owner); err == nil {
				t.Error("written under the freed name")
			}
			if got := appNamesOf(t, f); got != "shop" {
				t.Errorf("the apps: %s", got)
			}
		})
	}
}

// TestOldNameTellsOnlyWhoSeesTheApp: a member of shop alone is told its new
// name; a member of another app alone gets, byte for byte, the answer of an
// unknown name. Another app that took the name, out of a member's reach,
// changes neither answer.
func TestOldNameTellsOnlyWhoSeesTheApp(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	deployPlain(t, f, "blog")
	renameTo(t, f, "storefront", "shop")
	member := func(name, app string) string {
		m := putMember(t, f.st, org, name, RoleDeployer, false)
		if err := allApps(f.st, org).SetBindings(ctx, m.ID, []store.RoleBinding{{RoleID: string(RoleDeployer),
			ScopeKind: store.ScopeKindApp, ScopeID: appIDOf(t, f.st, org, app)}}); err != nil {
			t.Fatal(err)
		}
		return putToken(t, f.st, org, m.ID, kindPersonal, "laptop", []string{"read", "deploy"}, time.Time{})
	}
	sam, bo := member("sam", "shop"), member("bo", "blog")
	calls := [][3]string{{"GET", "/v1/apps/%s", ""}, {"GET", "/v1/apps/%s/env", ""}, {"GET", "/v1/ps?app=%s", ""}, {"GET", "/v1/audit?app=%s", ""},
		{"POST", "/v1/apps/%s/deploy", `{"spec":"name: %s","images":{}}`}, {"PUT", "/v1/apps/%s/env/web.A", `{"value":"v"}`},
		{"POST", "/v1/backups/run", `{"app":"%s","resource":"db"}`}}
	ask := func(token string, c [3]string, name string) string {
		in := func(s string) string { return strings.ReplaceAll(s, "%s", name) }
		code, _, body := f.call(t, token, c[0], in(c[1]), in(c[2]), nil)
		return fmt.Sprint(code, " ", strings.ReplaceAll(body, name, "NAME"))
	}
	check := func(when string) {
		for _, c := range calls {
			if got := ask(sam, c, "storefront"); !strings.Contains(got, `"renamed_to":"shop"`) {
				t.Errorf("%s: shop's member, %s %s: %s", when, c[0], c[1], got)
			}
			if got, unknown := ask(bo, c, "storefront"), ask(bo, c, "nosuch"); got != unknown {
				t.Errorf("%s: blog's member, %s %s:\n%s\nan unknown name:\n%s", when, c[0], c[1], got, unknown)
			}
		}
	}
	check("the name is free")
	was := ask(sam, calls[0], "storefront")
	if _, err := svc.Deploy(ctx, owner, "storefront", DeployRequest{Spec: plainSpec("storefront"), NewApp: true}); err != nil {
		t.Fatal(err)
	}
	check("another app has the name")
	if now := ask(sam, calls[0], "storefront"); now != was {
		t.Errorf("a member of shop alone can tell that storefront was taken:\n%s\nbefore:\n%s", now, was)
	}
}

// TestAgentDeployUnderAnOldName: an agent's deploy under the former name is
// refused at once, not held: nobody is asked to approve what makes a second
// app by accident. With new_app it is held, and the approval says what it
// makes and whose name that was.
func TestAgentDeployUnderAnOldName(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	deployPlain(t, h.fixture, "storefront")
	renameTo(t, h.fixture, "storefront", "shop")
	const path = "/v1/apps/storefront/deploy"
	for _, c := range [][3]string{{"POST", path, jsonBody(DeployRequest{Spec: plainSpec("storefront")})},
		{"PUT", "/v1/apps/storefront/secrets/KEY", `{"value":"v"}`}, {"PUT", "/v1/apps/storefront/secrets/KEY", `{"from":"shop/KEY"}`},
		{"POST", "/v1/apps/storefront/secrets/KEY/fill", ""}, {"POST", "/v1/apps/storefront/rename", `{"name":"x"}`}} {
		if code, _, body := h.call(t, h.agent.Token, c[0], c[1], c[2], nil); code != http.StatusNotFound || !strings.Contains(body, `"renamed_to":"shop"`) {
			t.Errorf("%s %s = %d %s", c[0], c[1], code, body)
		}
	}
	if hs, err := allApps(h.st, org).Holds(ctx, ""); err != nil || len(hs) != 0 {
		t.Fatalf("held: %+v, %v", hs, err)
	}
	body := jsonBody(DeployRequest{Spec: plainSpec("storefront"), NewApp: true})
	code, _, answer := h.call(t, h.agent.Token, "POST", path, body, nil)
	var hb heldBody
	if code != http.StatusForbidden || json.Unmarshal([]byte(answer), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("new_app = %d %s, want held", code, answer)
	}
	hold, err := h.st.Hold(ctx, hb.ApprovalID)
	want := fmt.Sprintf("deploy `storefront`: this makes a new app; its name was another app's before: `shop` (renamed on %s)\nservice `web` is added with the image `nginx:1.27`", today())
	if err != nil || hold.Summary != want {
		t.Errorf("summary %q, %v\nwant    %q", hold.Summary, err, want)
	}
	h.approve(t, hb.ApprovalID)
	if code, _, answer = h.call(t, h.agent.Token, "POST", path, body, map[string]string{"Approval": hb.ApprovalID}); code != http.StatusOK {
		t.Errorf("approved = %d %s", code, answer)
	}
	// A first deploy under a name nobody had says so too.
	_, _, answer = h.call(t, h.agent.Token, "POST", "/v1/apps/fresh/deploy", jsonBody(DeployRequest{Spec: plainSpec("fresh")}), nil)
	if err := json.Unmarshal([]byte(answer), &hb); err != nil {
		t.Fatal(err)
	}
	if hold, err := h.st.Hold(ctx, hb.ApprovalID); err != nil || !strings.HasPrefix(hold.Summary, "deploy `fresh`: this makes a new app") {
		t.Errorf("summary %q, %v", hold.Summary, err)
	}
}

// moveApp is olga's move of app into acme as name.
func (r *moveRig) moveApp(t *testing.T, app, name string) {
	t.Helper()
	ctx := context.Background()
	p, err := r.svc.PlanMove(ctx, r.op, app, MoveRequest{To: "acme", Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.MoveApp(ctx, r.op, app, MoveRequest{To: "acme", Name: name, Plan: p.Digest}); err != nil {
		t.Fatal(err)
	}
}

// TestOldNameAfterAMove: storefront, renamed to boutique and moved to acme as
// shop. In acme every former name leads to it, those from before the move
// too. In the organisation it left, who may read the audit log is told what
// that says; a member of one app is told nothing.
func TestOldNameAfterAMove(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	deployPlain(t, r.fixture, "storefront")
	deployPlain(t, r.fixture, "blog")
	renameTo(t, r.fixture, "storefront", "boutique")
	r.moveApp(t, "boutique", "shop")
	inAcme := r.actor(t, r.acme.ID, r.olga.ID, "olga", true)
	for _, old := range []string{"storefront", "boutique"} {
		_, err := r.svc.Deploy(ctx, inAcme, old, DeployRequest{Spec: plainSpec(old)})
		renamed(t, old+" in acme", err, "shop")

		_, err = r.svc.Deploy(ctx, r.op, old, DeployRequest{Spec: plainSpec(old)})
		msg := renamed(t, old+" in the organisation it left", err, "")
		if want := fmt.Sprintf(`%q was moved to organisation acme as "shop" on %s. Nothing was deployed. To work with that app, sign in to that organisation. Only if`, old, today()); !strings.HasPrefix(msg, want) {
			t.Errorf("got  %s\nwant %s", msg, want)
		}
	}
	one := memberActor(t, r.st, org, "bo", RoleDeployer)
	one.Access.Bindings = []authz.Binding{{Role: RoleDeployer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appIDOf(t, r.st, org, "blog")}}}
	_, err := r.svc.PS(ctx, one, PSFilter{App: "boutique"})
	if CodeOf(err) != CodeNotFound || err.Error() != `app "boutique" not found` {
		t.Errorf("a member of blog alone: %v", err)
	}
	// acme's own log says nothing of storefront: the source's rename is read
	// for shop's id alone, and no entry is written.
	es, err := r.log.List(ctx, allApps(r.st, r.acme.ID), audit.Filter{})
	if err != nil || slices.ContainsFunc(es, func(e audit.Entry) bool { return strings.Contains(fmt.Sprint(e.Target, e.Data), "storefront") }) {
		t.Errorf("acme's log names storefront, %v", err)
	}
	// A new app in the freed name, moved too: each is found by its own names.
	if _, err := r.svc.Deploy(ctx, r.op, "boutique", DeployRequest{Spec: plainSpec("boutique"), NewApp: true}); err != nil {
		t.Fatal(err)
	}
	markDone(t, r.fixture, "boutique")
	r.moveApp(t, "boutique", "kiosk")
	_, err = r.svc.PS(ctx, r.op, PSFilter{App: "storefront"})
	if msg := renamed(t, "storefront after the second move", err, ""); !strings.Contains(msg, `as "shop"`) || strings.Contains(msg, "kiosk") {
		t.Errorf("storefront after the second move: %s", msg)
	}
	_, err = r.svc.PS(ctx, inAcme, PSFilter{App: "boutique"})
	if msg := renamed(t, "boutique in acme", err, ""); !strings.Contains(msg, `"shop"`) || !strings.Contains(msg, `"kiosk"`) {
		t.Errorf("boutique in acme: %s", msg)
	}
}

// TestRemoveUnderAnOldName: removing an app by its former name removes
// nothing and names the app now; the row that a refused first deploy left
// under that name can be removed, and the app it was once stays.
func TestRemoveUnderAnOldName(t *testing.T) {
	h := newHoldFixture(t)
	f, ctx := h.fixture, context.Background()
	svc, owner := f.srv.Service(), OwnerActor(org, SourceCLI)
	deployPlain(t, f, "storefront")
	renameTo(t, f, "storefront", "shop")
	_, err := svc.PlanRemoveApp(ctx, owner, "storefront")
	renamed(t, "the plan", err, "shop")
	_, err = svc.RemoveApp(ctx, owner, "storefront", "sha256:0")
	renamed(t, "the removal", err, "shop")
	for _, c := range [][2]string{{"GET", ""}, {"POST", `{"plan":"sha256:0"}`}} {
		path := "/v1/apps/storefront/remove"
		if code, _, body := h.call(t, h.own, c[0], path, c[1], nil); code != http.StatusNotFound || !strings.Contains(body, `"renamed_to":"shop"`) {
			t.Errorf("%s %s = %d %s", c[0], path, code, body)
		}
	}
	if got := appNamesOf(t, f); got != "shop" {
		t.Fatalf("the apps are %s, want shop alone", got)
	}

	if _, err := allApps(f.st, org).EnsureApp(ctx, "storefront"); err != nil {
		t.Fatal(err)
	}
	p, err := f.owner.PlanRemoveApp(ctx, "storefront")
	if err != nil {
		t.Fatalf("the plan for a row left over: %v", err)
	}
	if _, err := f.owner.RemoveApp(ctx, "storefront", p.Digest); err != nil {
		t.Fatalf("a row left over: %v", err)
	}
	if got := appNamesOf(t, f); got != "shop" {
		t.Errorf("the apps are %s, want shop alone", got)
	}
}

// TestNewAppSecretUnderAnOldName: a secret with new_app makes the second app
// that a secret alone is refused, also over a row left under the name, and
// not over an app. An agent's waits for a person, who reads whose name it was.
func TestNewAppSecretUnderAnOldName(t *testing.T) {
	for _, left := range []bool{false, true} {
		h := newHoldFixture(t)
		f, ctx := h.fixture, context.Background()
		deployPlain(t, f, "storefront")
		renameTo(t, f, "storefront", "shop")
		if left {
			if _, err := allApps(f.st, org).EnsureApp(ctx, "storefront"); err != nil {
				t.Fatal(err)
			}
		}
		renamed(t, "a secret alone", secretErr(f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "storefront", "KEY", "v")), "shop")
		var hb heldBody
		_, _, answer := h.call(t, h.agent.Token, "PUT", "/v1/apps/storefront/secrets/KEY", `{"value":"v4lue","new_app":true}`, nil)
		if err := json.Unmarshal([]byte(answer), &hb); err != nil || hb.ApprovalID == "" {
			t.Fatalf("an agent's new_app is not held: %s", answer)
		}
		hold, err := f.st.Hold(ctx, hb.ApprovalID)
		if want := "set the secret `KEY` of `storefront`: this makes a new app; its name was another app's before: `shop` (renamed on "; err != nil || !strings.HasPrefix(hold.Summary, want) {
			t.Errorf("summary %q, %v", hold.Summary, err)
		}
		if err := f.owner.MakeApp(ctx, "storefront", "KEY", "v"); err != nil {
			t.Fatalf("left %t: secret set --new-app: %v", left, err)
		}
		if err := f.owner.MakeApp(ctx, "storefront", "KEY", "v2"); kindOfHTTP(err) != http.StatusConflict {
			t.Errorf("a second time: %v", err)
		}
	}
}

// TestMoveTargetNameRefusedAtSource: after a move as shop, a deploy under
// shop in the organisation it left is refused as a former name, unless it
// asks for a new app: a project whose file was changed before its person
// signed in to the target makes no second app.
func TestMoveTargetNameRefusedAtSource(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	deployPlain(t, r.fixture, "storefront")
	r.moveApp(t, "storefront", "shop")
	_, err := r.svc.Deploy(ctx, r.op, "shop", DeployRequest{Spec: plainSpec("shop")})
	msg := renamed(t, "shop in the organisation it left", err, "")
	if want := fmt.Sprintf(`"storefront" was moved to organisation acme as "shop" on %s. Nothing was deployed. To work with that app, sign in to that organisation. Only if a second, empty app called "shop" is wanted`, today()); !strings.HasPrefix(msg, want) {
		t.Errorf("got  %s\nwant %s", msg, want)
	}
	if got := appNamesOf(t, r.fixture); strings.Contains(" "+got+" ", " shop ") {
		t.Errorf("the apps: %s", got)
	}
	if _, err := r.svc.Deploy(ctx, r.op, "shop", DeployRequest{Spec: plainSpec("shop"), NewApp: true}); err != nil {
		t.Errorf("a new app: %v", err)
	}
}

// TestMovePlanWarnsOfAFormerName: a move onto a name that another app of the
// target had says so in the plan, before anybody confirms it.
func TestMovePlanWarnsOfAFormerName(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	deployPlain(t, r.fixture, "storefront")
	if _, err := allApps(r.st, r.acme.ID).PutSpec(ctx, "shop", []byte(plainSpec("shop"))); err != nil {
		t.Fatal(err)
	}
	inAcme := r.actor(t, r.acme.ID, r.olga.ID, "olga", true)
	if _, err := r.svc.RenameApp(ctx, inAcme, "shop", RenameRequest{Name: "kiosk"}); err != nil {
		t.Fatal(err)
	}
	want := `"shop" was another app's name in acme before: "kiosk" (renamed on ` + today() + `). A project that still has that name will deploy to this app once it is moved`
	for name, warns := range map[string]bool{"shop": true, "boutique": false} {
		p, err := r.svc.PlanMove(ctx, r.op, "storefront", MoveRequest{To: "acme", Name: name})
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(p.Warnings, want) != warns || !warns && slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.Contains(w, "another app's name") }) {
			t.Errorf("as %s: %q", name, p.Warnings)
		}
	}
}

// TestProjectMayHaveTheOldName: the answer of a rename says what is left to
// do, and the app says its former name for 30 days, or until a spec is
// deployed under the new one; a redeploy, which sends none, changes nothing.
func TestProjectMayHaveTheOldName(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	from := func() string {
		t.Helper()
		d, err := svc.App(ctx, owner, "shop")
		if err != nil || (d.RenamedFrom == "") != (d.RenamedAt == nil) {
			t.Fatalf("%q %v, %v", d.RenamedFrom, d.RenamedAt, err)
		}
		return d.RenamedFrom
	}
	res, err := svc.RenameApp(ctx, owner, "storefront", RenameRequest{Name: "shop"})
	want := `change the name in the project's sheerglass.yaml to "shop" (name: shop) and commit it; a deploy under "storefront" does not reach this app, and may reach another one`
	if err != nil || res.Next != want {
		t.Errorf("next %q, %v", res.Next, err)
	}
	if got := from(); got != "storefront" {
		t.Errorf("after the rename: %q", got)
	}
	if _, err := svc.Redeploy(ctx, owner, "shop", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	if got := from(); got != "storefront" {
		t.Errorf("after a redeploy: %q", got)
	}
	svc.clock = func() time.Time { return time.Now().Add(staleNameFor + time.Hour) }
	if got := from(); got != "" {
		t.Errorf("after 30 days: %q", got)
	}
	svc.clock = nil
	markDone(t, f, "shop")
	deployPlain(t, f, "shop")
	if got := from(); got != "" {
		t.Errorf("after a deploy under the new name: %q", got)
	}
	// Renamed back: now the project may say shop.
	if _, err := svc.RenameApp(ctx, owner, "shop", RenameRequest{Name: "storefront"}); err != nil {
		t.Fatal(err)
	}
	if d, err := svc.App(ctx, owner, "storefront"); err != nil || d.RenamedFrom != "shop" || d.RenamedAt == nil {
		t.Errorf("renamed back: %q %v, %v", d.RenamedFrom, d.RenamedAt, err)
	}
}

// TestRenameOntoAFormerName: who takes another app's former name is warned
// that its project may still deploy under it, in the rename's answer and, for
// 30 days, in the app's own, if they may read that other app.
func TestRenameOntoAFormerName(t *testing.T) {
	f, svc, owner := oldNameRig(t)
	ctx := context.Background()
	deployPlain(t, f, "blog")
	if res, err := svc.RenameApp(ctx, owner, "storefront", RenameRequest{Name: "shop"}); err != nil || res.Warning != "" {
		t.Errorf("onto a name nobody had: %q, %v", res.Warning, err)
	}
	want := `"storefront" was another app's name before: "shop" (renamed on ` + today() + `). A project that still has that name now deploys to this app`
	res, err := svc.RenameApp(ctx, owner, "blog", RenameRequest{Name: "storefront"})
	if err != nil || res.Warning != want {
		t.Errorf("warning %q, %v\nwant    %q", res.Warning, err, want)
	}
	warned := func(a Actor) string {
		t.Helper()
		d, err := svc.App(ctx, a, "storefront")
		if err != nil {
			t.Fatal(err)
		}
		return d.RenameWarning
	}
	one := memberActor(t, f.st, org, "bo", RoleDeployer)
	one.Access.Bindings = []authz.Binding{{Role: RoleDeployer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appIDOf(t, f.st, org, "storefront")}}}
	if got := warned(one); got != "" {
		t.Errorf("a member of this app alone is told of the other: %q", got)
	}
	// The other project may still deploy here after this one has.
	deployPlain(t, f, "storefront")
	if got := warned(owner); got != want {
		t.Errorf("the app says %q", got)
	}
	svc.clock = func() time.Time { return time.Now().Add(staleNameFor + time.Hour) }
	if got := warned(owner); got != "" {
		t.Errorf("after 30 days: %q", got)
	}
}

// secretErr is SetSecret's error, without its notice.
func secretErr(_ string, err error) error { return err }
