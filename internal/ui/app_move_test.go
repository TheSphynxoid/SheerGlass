package ui

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Renaming and moving an app from its page (Task 13 of A2c): the app's
// Actions menu offers Rename to a person with app.manage at organisation
// scope and Move to an operator with app.move here and in another
// organisation; the routes and the service refuse anyone else.

// moveUI is the secrets fixture with shop (one nginx service, its
// deployment done) beside galerie, the node box renaming (so it may serve
// a second organisation), and acme, which dana (an operator and the
// default organisation's owner) owns too. dee is a deployer bound on shop
// alone: a move drops that binding and removes dee.
type moveUI struct {
	*secretsFixture
	acme store.Org
	dee  *testAccount
}

func newMoveUI(t *testing.T) *moveUI {
	t.Helper()
	f := newSecretsFixture(t)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceUI)
	if _, err := f.svc.Deploy(ctx, owner, "shop", api.DeployRequest{Spec: "name: shop\nservices:\n  site:\n    image: nginx:1.27\n"}); err != nil {
		t.Fatal(err)
	}
	deployDone(t, f, fixtureOrg, "shop")
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, acme.ID).SetMember(ctx, f.dana.ID, string(api.RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SetNodeRenames(ctx, f.nodeID, true); err != nil {
		t.Fatal(err)
	}
	all := allApps(f.st, fixtureOrg)
	shop := appID(t, f, "shop")
	dee := f.account(t, "dee", api.RoleDeployer)
	if err := all.SetBindings(ctx, dee.ID, []store.RoleBinding{{RoleID: string(api.RoleDeployer), ScopeKind: store.ScopeKindApp, ScopeID: shop}}); err != nil {
		t.Fatal(err)
	}
	return &moveUI{secretsFixture: f, acme: acme, dee: dee}
}

// signInHere signs dana in, in the default organisation (a sign-in may
// land in acme).
func (f *moveUI) signInHere(t *testing.T) {
	t.Helper()
	f.signIn(t)
	f.switchHere(t)
}

// switchHere moves the signed-in session to the default organisation.
func (f *moveUI) switchHere(t *testing.T) {
	t.Helper()
	o, err := f.st.Org(context.Background(), fixtureOrg)
	if err != nil {
		t.Fatal(err)
	}
	if res := f.post(t, "/org/switch", url.Values{"org": {o.Slug}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("switch to %s = %d", o.Slug, res.StatusCode)
	}
}

// deployDone marks the latest deployment of app in org done.
func deployDone(t *testing.T, f *secretsFixture, org, app string) {
	t.Helper()
	ctx := context.Background()
	deps, err := allApps(f.st, org).Deployments(ctx, app)
	if err != nil || len(deps) == 0 {
		t.Fatalf("deployments of %s: %v %v", app, deps, err)
	}
	d := deps[0]
	d.State, d.FinishedAt = api.DeployDone, time.Now()
	if err := allApps(f.st, org).PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
}

// appID is the id of app in the fixture's organisation.
func appID(t *testing.T, f *secretsFixture, app string) string {
	t.Helper()
	apps, err := allApps(f.st, fixtureOrg).Apps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.Name == app {
			return a.ID
		}
	}
	t.Fatalf("no app %s", app)
	return ""
}

// hxGet fetches path as htmx does, with the signed-in client.
func (f *uiFixture) hxGet(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	res := f.get(t, f.client, path, map[string]string{"HX-Request": "true"})
	return res, body(t, res)
}

// appExists reports whether org has app.
func appExists(t *testing.T, f *secretsFixture, org, app string) bool {
	t.Helper()
	apps, err := allApps(f.st, org).Apps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.Name == app {
			return true
		}
	}
	return false
}

// An organisation admin sees Rename (not Move: no operator) on the app
// page; the rename lands on the app's page under its new name, by a plain
// post and by htmx alike. A deployer of the whole organisation, and a
// member bound on the app alone, see no Actions menu, and their post is
// refused at organisation scope with nothing renamed.
func TestAppPageRenameAction(t *testing.T) {
	f := newMoveUI(t)
	deployDone(t, f.secretsFixture, fixtureOrg, "galerie")
	ada := f.account(t, "ada", api.RoleAdmin)
	f.signInAs(t, ada)
	b := getPage(t, f.secretsFixture, "/apps/shop")
	for _, want := range []string{`id="app-actions-menu"`, `id="app-rename-open"`, `<dialog id="app-rename"`, `action="/apps/shop/rename"`, `name="name"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the admin's app page lacks %q", want)
		}
	}
	if strings.Contains(b, `id="app-move"`) {
		t.Error("the admin (no operator) is offered Move")
	}
	// Every section carries the menu.
	if b := getPage(t, f.secretsFixture, "/apps/shop/settings"); !strings.Contains(b, `id="app-rename-open"`) {
		t.Error("the settings section lacks Rename")
	}

	res := f.post(t, "/apps/shop/rename", url.Values{"name": {"perline"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/apps/perline" {
		t.Fatalf("rename = %d to %q, want 303 to /apps/perline", res.StatusCode, res.Header.Get("Location"))
	}
	if !appExists(t, f.secretsFixture, fixtureOrg, "perline") || appExists(t, f.secretsFixture, fixtureOrg, "shop") {
		t.Fatal("shop was not renamed perline")
	}
	if b := getPage(t, f.secretsFixture, "/apps/perline"); !strings.Contains(b, "perline") {
		t.Error("the renamed app's page")
	}
	// htmx: the browser is sent to the new name.
	res, hb := f.hxPost(t, "/apps/perline/rename", url.Values{"name": {"shop"}})
	if res.StatusCode != http.StatusOK || res.Header.Get("HX-Redirect") != "/apps/shop" {
		t.Fatalf("htmx rename = %d %q %s", res.StatusCode, res.Header.Get("HX-Redirect"), hb)
	}
	// A refusal goes into the dialog (htmx), or under the title.
	res, hb = f.hxPost(t, "/apps/shop/rename", url.Values{"name": {"galerie"}})
	if res.StatusCode != http.StatusConflict || res.Header.Get("HX-Retarget") != "#app-rename-notice" ||
		!strings.Contains(hb, html.EscapeString(`app "galerie" already exists in this organisation`)) {
		t.Errorf("htmx refusal = %d %q %s", res.StatusCode, res.Header.Get("HX-Retarget"), hb)
	}
	res = f.post(t, "/apps/shop/rename", url.Values{"name": {"galerie"}})
	if pb := body(t, res); res.StatusCode != http.StatusConflict || !strings.Contains(pb, `id="app-notice"`) || !strings.Contains(pb, "banner-err") {
		t.Errorf("plain refusal = %d", res.StatusCode)
	}

	// A deployer of the organisation: its menu deploys and runs, it does
	// not rename; a rename is refused.
	dan := f.account(t, "dan", api.RoleDeployer)
	f.signInAs(t, dan)
	if b := getPage(t, f.secretsFixture, "/apps/shop"); strings.Contains(b, `id="app-rename"`) || strings.Contains(b, `id="app-move"`) ||
		!strings.Contains(b, `id="app-run"`) {
		t.Error("a deployer is offered Rename or Move, or not Run a command")
	}
	if res := f.post(t, "/apps/shop/rename", url.Values{"name": {"perline"}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("the deployer's rename = %d, want 403", res.StatusCode)
	}
	// dee, bound deployer on shop alone: deploys and runs there, is
	// offered no rename or move, and is refused one.
	f.signInAs(t, f.dee)
	if b := getPage(t, f.secretsFixture, "/apps/shop"); strings.Contains(b, `id="app-rename"`) || strings.Contains(b, `id="app-move"`) ||
		!strings.Contains(b, `id="deploy-spec"`) {
		t.Error("an app-scoped deployer is offered the organisation's app actions, or not its own")
	}
	if res := f.post(t, "/apps/shop/rename", url.Values{"name": {"perline"}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("the app-scoped member's rename = %d, want 403", res.StatusCode)
	}
	if !appExists(t, f.secretsFixture, fixtureOrg, "shop") {
		t.Error("a refused rename renamed shop")
	}
}

// digestRE is the digest the confirmation form carries.
var digestRE = regexp.MustCompile(`<input type="hidden" name="plan" value="(sha256:[0-9a-f]+)"`)

// dana, an operator and the owner of both organisations, opens Move: the
// plan shows every line of PlanMove (the node granted, dee's binding
// dropped and dee removed, the warnings, the backups pointer), and its
// confirmation carries that plan's digest. Without the "I understand" box
// (the plan warns) the move is refused and nothing moves; with it, the
// move is made and the answer is its result with the way to acme, never
// the app read through the default organisation.
func TestAppPageMovePlan(t *testing.T) {
	f := newMoveUI(t)
	ctx := context.Background()
	f.signInHere(t)
	b := getPage(t, f.secretsFixture, "/apps/shop")
	for _, want := range []string{`id="app-move-open"`, `<dialog id="app-move"`, `<option value="acme">Acme (acme)</option>`} {
		if !strings.Contains(b, want) {
			t.Errorf("the operator's app page lacks %q", want)
		}
	}
	dana, err := f.svc.SessionActor(ctx, f.dana.ID, fixtureOrg)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.svc.PlanMove(ctx, dana, "shop", api.MoveRequest{To: "acme", Name: "perline"})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Warnings) == 0 || len(plan.Dropped) == 0 || len(plan.GrantNodes) == 0 {
		t.Fatalf("the plan has no warnings, drops or grants to show: %+v", plan)
	}

	res, pb := f.hxGet(t, "/apps/shop/move?to=acme&name=perline")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("plan = %d %s", res.StatusCode, pb)
	}
	var lines []string
	lines = append(lines, plan.GrantNodes...)
	lines = append(lines, plan.Dropped...)
	lines = append(lines, plan.Secrets...)
	lines = append(lines, plan.Warnings...)
	for _, h := range plan.Hosts {
		lines = append(lines, h.Host)
	}
	lines = append(lines, "perline", "Restoring a backup from before a move", `href="/docs/install.md"`, `name="understand"`)
	for _, l := range lines {
		if !strings.Contains(pb, html.EscapeString(l)) && !strings.Contains(pb, l) {
			t.Errorf("the plan lacks %q", l)
		}
	}
	m := digestRE.FindStringSubmatch(pb)
	if m == nil || m[1] != plan.Digest {
		t.Fatalf("the confirmation carries %v, want the plan's digest %s", m, plan.Digest)
	}
	if strings.Contains(pb, "checked") {
		t.Error("the plan's confirmation is ticked for the person")
	}
	// Without scripts the app page answers with the dialog open on the plan.
	res = f.get(t, f.client, "/apps/shop/move?to=acme&name=perline", nil)
	if b := body(t, res); res.StatusCode != http.StatusOK || !regexp.MustCompile(`<dialog id="app-move"[^>]* open`).MatchString(b) || !strings.Contains(b, plan.Digest) {
		t.Errorf("plain plan page = %d", res.StatusCode)
	}
	// A refused plan answers in the dialog.
	res, rb := f.hxGet(t, "/apps/shop/move?to=nosuch")
	if res.StatusCode != http.StatusNotFound || res.Header.Get("HX-Retarget") != "#app-move-plan" || !strings.Contains(rb, "nosuch") {
		t.Errorf("unknown target = %d %q %s", res.StatusCode, res.Header.Get("HX-Retarget"), rb)
	}

	// No "I understand": refused, nothing moved.
	before := len(f.auditOf(t, "app.move"))
	form := url.Values{"to": {"acme"}, "name": {"perline"}, "plan": {m[1]}}
	res, nb := f.hxPost(t, "/apps/shop/move", form)
	if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != "#app-move-notice" || !strings.Contains(nb, "I understand") {
		t.Errorf("unticked = %d %q %s", res.StatusCode, res.Header.Get("HX-Retarget"), nb)
	}
	if !appExists(t, f.secretsFixture, fixtureOrg, "shop") || len(f.auditOf(t, "app.move")) != before {
		t.Fatal("an unticked confirmation moved the app")
	}
	// Unticked, on a digest of another plan: refused as changed (the box
	// is judged on the plan shown), nothing moved.
	stale := url.Values{"to": {"acme"}, "name": {"perline"}, "plan": {"sha256:" + strings.Repeat("0", 64)}}
	if res, sb := f.hxPost(t, "/apps/shop/move", stale); res.StatusCode != http.StatusConflict || !strings.Contains(sb, "changed since it was planned") {
		t.Errorf("unticked, another digest = %d %s", res.StatusCode, sb)
	}
	if !appExists(t, f.secretsFixture, fixtureOrg, "shop") || len(f.auditOf(t, "app.move")) != before {
		t.Fatal("an unticked confirmation of another plan moved the app")
	}
	// A digest of another plan: refused by the service, nothing moved. The
	// switch to this organisation ended the proof: the code goes with it.
	bad := url.Values{"to": {"acme"}, "name": {"perline"}, "plan": {"sha256:" + strings.Repeat("0", 64)}, "understand": {"yes"},
		"code": {totpAt(f.dana.Secret, f.clock.next())}}
	if res, bb := f.hxPost(t, "/apps/shop/move", bad); res.StatusCode != http.StatusConflict || !strings.Contains(bb, "changed since it was planned") {
		t.Errorf("another digest = %d %s", res.StatusCode, bb)
	}

	form.Set("understand", "yes")
	res, db := f.hxPost(t, "/apps/shop/move", form)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("move = %d %s", res.StatusCode, db)
	}
	for _, want := range []string{"shop moved to Acme", "<b>perline</b>", `action="/org/switch"`, `name="org" value="acme"`, "Switch to Acme"} {
		if !strings.Contains(db, want) {
			t.Errorf("the move's answer lacks %q: %s", want, db)
		}
	}
	for _, page := range []string{pb, nb, db} {
		for _, l := range f.leaks(served{body: page, header: http.Header{}}) {
			t.Errorf("a move page carries a secret: %s", l)
		}
	}
	if strings.Contains(db, "/apps/shop") || strings.Contains(db, "/apps/perline") {
		t.Error("the move's answer links the app through the source organisation")
	}
	if appExists(t, f.secretsFixture, fixtureOrg, "shop") || !appExists(t, f.secretsFixture, f.acme.ID, "perline") {
		t.Fatal("shop did not move to acme as perline")
	}
	// The way on: the switch lands in acme, where perline is.
	if res := f.post(t, "/org/switch", url.Values{"org": {"acme"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("switch = %d", res.StatusCode)
	}
	if b := getPage(t, f.secretsFixture, "/apps/perline"); !strings.Contains(b, "perline") {
		t.Error("perline's page in acme")
	}
}

// The Move dialog offers only the organisations where the account holds
// app.move (the owner's role), never the one the app is in; and only to
// an operator: an owner of both without the flag is offered no Move, and
// its plan is refused by the service.
func TestMovePageOffersOnlyOwnedOrgs(t *testing.T) {
	f := newMoveUI(t)
	ctx := context.Background()
	for slug, role := range map[string]api.Role{"beta": api.RoleViewer, "gamma": api.RoleAdmin} {
		o, err := f.st.CreateOrg(ctx, slug, strings.ToUpper(slug[:1])+slug[1:])
		if err != nil {
			t.Fatal(err)
		}
		if err := allApps(f.st, o.ID).SetMember(ctx, f.dana.ID, string(role), ""); err != nil {
			t.Fatal(err)
		}
	}
	f.signInHere(t)
	b := getPage(t, f.secretsFixture, "/apps/shop")
	opts := regexp.MustCompile(`<option value="([a-z0-9-]+)">[^<]*</option>`).FindAllStringSubmatch(b[strings.Index(b, `<dialog id="app-move"`):], -1)
	var got []string
	for _, o := range opts {
		got = append(got, o[1])
	}
	if strings.Join(got, ",") != "acme" {
		t.Errorf("Move offers %v, want acme alone", got)
	}
	// Planning into an organisation the account does not own is refused.
	if res, rb := f.hxGet(t, "/apps/shop/move?to=gamma"); res.StatusCode != http.StatusForbidden || !strings.Contains(rb, "in organisation gamma too") {
		t.Errorf("plan into gamma = %d %s", res.StatusCode, rb)
	}

	// olive owns both organisations but is no operator.
	olive := f.account(t, "olive", api.RoleOwner)
	if err := allApps(f.st, f.acme.ID).SetMember(ctx, olive.ID, string(api.RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	f.signInAs(t, olive)
	f.switchHere(t)
	b = getPage(t, f.secretsFixture, "/apps/shop")
	if strings.Contains(b, `id="app-move"`) || !strings.Contains(b, `id="app-rename-open"`) {
		t.Error("a non-operator owner: want Rename and no Move")
	}
	if res, rb := f.hxGet(t, "/apps/shop/move?to=acme"); res.StatusCode != http.StatusForbidden || !strings.Contains(rb, "needs an operator") {
		t.Errorf("the non-operator's plan = %d %s", res.StatusCode, rb)
	}
	if res := f.post(t, "/apps/shop/move", url.Values{"to": {"acme"}, "plan": {"sha256:x"}, "understand": {"yes"}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("the non-operator's move = %d, want 403", res.StatusCode)
	}
	if !appExists(t, f.secretsFixture, fixtureOrg, "shop") {
		t.Error("a refused move moved shop")
	}
}

// Past the proof, the move's confirmation asks for a code, refuses without
// one and moves with one; the plan alone asks for nothing.
func TestMoveAsksForTheProof(t *testing.T) {
	f := newMoveUI(t)
	f.ui.now = f.clock.Now
	f.signInHere(t)
	f.clock.mu.Lock()
	f.clock.t = f.clock.t.Add(api.SecretsProofFor + time.Minute)
	f.clock.mu.Unlock()
	res, pb := f.hxGet(t, "/apps/shop/move?to=acme&name=perline")
	if res.StatusCode != http.StatusOK || !strings.Contains(pb, `name="code"`) {
		t.Fatalf("the plan past the proof = %d, with no field for a code", res.StatusCode)
	}
	m := digestRE.FindStringSubmatch(pb)
	if m == nil {
		t.Fatal("the plan carries no digest")
	}
	form := url.Values{"to": {"acme"}, "name": {"perline"}, "plan": {m[1]}, "understand": {"yes"}}
	res, nb := f.hxPost(t, "/apps/shop/move", form)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(nb, "enter a code from your authenticator first") {
		t.Errorf("a move past the proof = %d %.300s", res.StatusCode, nb)
	}
	if !appExists(t, f.secretsFixture, fixtureOrg, "shop") {
		t.Fatal("a move past the proof moved the app")
	}
	form.Set("code", totpAt(f.dana.Secret, f.clock.next()))
	if res, db := f.hxPost(t, "/apps/shop/move", form); res.StatusCode != http.StatusOK {
		t.Errorf("a move with a code = %d %.300s", res.StatusCode, db)
	}
}
