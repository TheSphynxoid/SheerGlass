package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ciauth"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The Deploys from CI page: an organisation's trust rules, made, changed
// and deleted with a current authenticator code; a CI deploy held for the
// organisation on Approvals; and the run that made a deployment on the
// app's page.

// ciSHA is the commit the CI fixtures deploy: acme/shop@abc1234.
const ciSHA = "abc1234def5678abc1234def5678abc1234def56"

// putCIRule stores r in the fixture's organisation, as a rule write
// would (its defaults taken), and returns it as stored.
func putCIRule(t *testing.T, f *uiFixture, r store.CIRule) store.CIRule {
	t.Helper()
	now := time.Now().UTC()
	r.CreatedAt, r.UpdatedAt, r.Enabled, r.CreatedBy = now, now, true, "dana"
	out, err := allApps(f.st, fixtureOrg).PutCIRule(context.Background(), ciauth.WithDefaults(r))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// uiAppID is the id of the fixture organisation's app name.
func uiAppID(t *testing.T, f *uiFixture, name string) string {
	t.Helper()
	id, err := allApps(f.st, fixtureOrg).AppIDByName(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// ciProvenance is the provenance a CI deploy of acme/shop at ciSHA records,
// by octocat, in run 4242's attempt.
func ciProvenanceJSON(t *testing.T, rule, attempt string) []byte {
	t.Helper()
	b, err := json.Marshal(ciauth.Provenance{Rule: rule, Issuer: ciauth.GitHubIssuer, Repository: "acme/shop", RepositoryID: "101",
		Ref: "refs/heads/main", SHA: ciSHA, WorkflowRef: "acme/shop/.github/workflows/sheerglass.yml@refs/heads/main",
		Environment: "production", EventName: "push", RunID: "4242", RunAttempt: attempt, Actor: "octocat"})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// putCIDeploy stores a CI deploy of app by rule, with the follow handle
// handle (stored hashed).
func putCIDeploy(t *testing.T, f *uiFixture, d store.CIDeploy, handle string) {
	t.Helper()
	sum := sha256.Sum256([]byte(handle))
	now := time.Now().UTC()
	d.FollowHash, d.FollowUntil, d.CreatedAt, d.UpdatedAt = hex.EncodeToString(sum[:]), now.Add(30*time.Minute), now, now
	if err := allApps(f.st, fixtureOrg).PutCIDeploy(context.Background(), d); err != nil {
		t.Fatal(err)
	}
}

// twoRules stores the two rules the page tests read: one pinned on one
// app, one waiting for its first token on every app.
func twoRules(t *testing.T, f *uiFixture) (pinned, unpinned store.CIRule) {
	t.Helper()
	pinned = putCIRule(t, f, store.CIRule{ID: "cr-00000000000000a1", Name: "deploy-shop", Repository: "acme/shop", RepositoryID: "101", OwnerID: "201",
		Refs: []string{"refs/heads/main"}, Workflow: ".github/workflows/sheerglass.yml", Environment: "production",
		AppIDs: []string{uiAppID(t, f, "galerie")}})
	unpinned = putCIRule(t, f, store.CIRule{ID: "cr-00000000000000a2", Name: "deploy-blog", Repository: "acme/blog",
		Refs: []string{"refs/heads/trunk"}, Workflow: ".github/workflows/blog.yml", AllApps: true, Mode: store.CIModeSpec})
	return pinned, unpinned
}

func TestCIPageListsRules(t *testing.T) {
	f := newSecretsFixture(t)
	twoRules(t, f.uiFixture)

	// The owner: both rules, each with its Actions menu, and New rule.
	res := f.get(t, f.client, "/ci", nil)
	b := body(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("owner GET /ci = %d: %s", res.StatusCode, b)
	}
	for _, want := range []string{"deploy-shop", "acme/shop", "IDs pinned", "refs/heads/main", ".github/workflows/sheerglass.yml", "production", "galerie",
		"deploy-blog", "acme/blog", "pinned on first use", "every app", "spec", "never",
		"Actions for deploy-shop", "Actions for deploy-blog", "New rule", `href="/ci/rules/cr-00000000000000a1/workflow"`} {
		if !strings.Contains(b, want) {
			t.Errorf("owner's page lacks %q", want)
		}
	}
	// The public entry is off: no CI deploy is accepted, and the page says so.
	if !strings.Contains(b, "CI deploys need the public entry") {
		t.Error("the page does not say CI deploys need the public entry")
	}
	if !strings.Contains(b, `href="/ci"`) {
		t.Error("the sidebar has no Deploys from CI")
	}

	// A viewer reads the rules, with no Actions menu and no New rule.
	vic := f.account(t, "vic", api.RoleViewer)
	f.signInAs(t, vic)
	res = f.get(t, f.client, "/ci", nil)
	b = body(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("viewer GET /ci = %d", res.StatusCode)
	}
	for _, want := range []string{"deploy-shop", "deploy-blog", `href="/ci/rules/cr-00000000000000a1/workflow"`} {
		if !strings.Contains(b, want) {
			t.Errorf("viewer's page lacks %q", want)
		}
	}
	for _, bad := range []string{"Actions for", "New rule", `action="/ci/rules`} {
		if strings.Contains(b, bad) {
			t.Errorf("viewer's page shows %q", bad)
		}
	}
	// The viewer reads a rule's workflow too: here a refusal, said on the page.
	res = f.get(t, f.client, "/ci/rules/cr-00000000000000a1/workflow", nil)
	b = body(t, res)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "CI deploys need the public entry") || !strings.Contains(b, "deploy-shop") {
		t.Errorf("workflow without the public entry: %d, %s", res.StatusCode, b)
	}
	if res := f.get(t, f.client, "/ci/rules/cr-ffffffffffffffff/workflow", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("workflow of an unknown rule = %d, want 404", res.StatusCode)
	}
	// A viewer may not write a rule.
	if res := f.post(t, "/ci/rules/cr-00000000000000a1/delete", url.Values{"confirm": {"yes"}, "code": {totpAt(vic.Secret, f.clock.next())}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("viewer's delete = %d, want 403", res.StatusCode)
	}

	// A member whose role is on an app alone does not read the organisation.
	dee := f.account(t, "dee", api.RoleDeployer)
	if err := allApps(f.st, fixtureOrg).SetBindings(context.Background(), dee.ID, []store.RoleBinding{{RoleID: string(api.RoleDeployer),
		ScopeKind: store.ScopeKindApp, ScopeID: uiAppID(t, f.uiFixture, "galerie")}}); err != nil {
		t.Fatal(err)
	}
	f.signInAs(t, dee)
	for _, path := range []string{"/ci", "/ci/rules/cr-00000000000000a1/workflow"} {
		res := f.get(t, f.client, path, nil)
		if b := body(t, res); res.StatusCode != http.StatusForbidden || strings.Contains(b, "deploy-shop") {
			t.Errorf("app-scoped GET %s = %d (names a rule: %v)", path, res.StatusCode, strings.Contains(b, "deploy-shop"))
		}
	}
}

// ruleForm is a valid New rule form for acme/shop on galerie, without a
// code.
func ruleForm(name string) url.Values {
	return url.Values{"name": {name}, "repository": {"acme/shop"}, "repository_id": {"101"}, "owner_id": {"201"},
		"refs": {"refs/heads/main"}, "workflow": {".github/workflows/sheerglass.yml"}, "environment": {"production"},
		"events": {"push", "workflow_dispatch"}, "apps": {"galerie"}, "mode": {"images"}, "max_per_hour": {"12"},
		"image_sources": {"ghcr.io/acme/"}}
}

func ciRules(t *testing.T, f *uiFixture) []store.CIRule {
	t.Helper()
	rs, err := allApps(f.st, fixtureOrg).CIRules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestCIRuleFormNeedsCode(t *testing.T) {
	f := newSecretsFixture(t)

	// No code: the dialog again, open, with what was typed and the
	// service's refusal; nothing stored.
	res := f.post(t, "/ci/rules", ruleForm("deploy-shop"))
	b := body(t, res)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("create without a code = %d, want 403", res.StatusCode)
	}
	for _, want := range []string{"forbidden: a current authenticator code is required", `id="ci-new"`, "data-auto-open",
		`value="deploy-shop"`, "ghcr.io/acme/</textarea>", `value="12"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the refusal lacks %q", want)
		}
	}
	if rs := ciRules(t, f.uiFixture); len(rs) != 0 {
		t.Fatalf("a refused create stored %d rules", len(rs))
	}

	// A wrong code is refused alike, and never put back in the form.
	form := ruleForm("deploy-shop")
	form.Set("code", "987654")
	res = f.post(t, "/ci/rules", form)
	if b := body(t, res); res.StatusCode != http.StatusForbidden || strings.Contains(b, "987654") {
		t.Fatalf("create with a wrong code = %d (echoed: %v)", res.StatusCode, strings.Contains(b, "987654"))
	}

	// A field the service refuses: the same dialog, with its message.
	form = ruleForm("deploy-shop")
	form.Set("refs", "refs/pull/1/merge")
	form.Set("code", totpAt(f.dana.Secret, f.clock.next()))
	res = f.post(t, "/ci/rules", form)
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "refs: refs/pull/ never deploys") || !strings.Contains(b, "data-auto-open") {
		t.Fatalf("create with a pull ref = %d: %s", res.StatusCode, b)
	}
	// No event ticked is refused here, not read as every event.
	form = ruleForm("deploy-shop")
	form.Del("events")
	form.Set("code", totpAt(f.dana.Secret, f.clock.next()))
	if res := f.post(t, "/ci/rules", form); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("create with no event = %d, want 400", res.StatusCode)
	}

	// With a current code: made, as the form says.
	form = ruleForm("deploy-shop")
	form.Set("code", totpAt(f.dana.Secret, f.clock.next()))
	form.Set("expires_at", "2099-01-02T03:04")
	res = f.post(t, "/ci/rules", form)
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "deploy-shop") {
		t.Fatalf("create with a code = %d: %s", res.StatusCode, b)
	}
	rs := ciRules(t, f.uiFixture)
	if len(rs) != 1 {
		t.Fatalf("rules after the create: %d", len(rs))
	}
	r := rs[0]
	if r.Name != "deploy-shop" || r.Repository != "acme/shop" || r.RepositoryID != "101" || r.OwnerID != "201" ||
		strings.Join(r.Refs, " ") != "refs/heads/main" || r.Environment != "production" || strings.Join(r.Events, " ") != "push workflow_dispatch" ||
		r.MaxPerHour != 12 || strings.Join(r.ImageSources, " ") != "ghcr.io/acme/" || r.AllApps || len(r.AppIDs) != 1 ||
		!r.ExpiresAt.Equal(time.Date(2099, 1, 2, 3, 4, 0, 0, time.UTC)) {
		t.Errorf("stored rule = %+v", r)
	}

	// Edit without a code: refused, its own dialog open again, unchanged.
	edit := ruleForm("deploy-shop")
	edit.Set("max_per_hour", "7")
	res = f.post(t, "/ci/rules/"+r.ID, edit)
	b = body(t, res)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(b, "a current authenticator code is required") ||
		!strings.Contains(b, `value="7"`) || !strings.Contains(b, "data-auto-open") {
		t.Fatalf("edit without a code = %d: %s", res.StatusCode, b)
	}
	if got := ciRules(t, f.uiFixture)[0]; got.MaxPerHour != 12 || got.Version != r.Version {
		t.Fatalf("a refused edit changed the rule: %+v", got)
	}
	edit.Set("code", totpAt(f.dana.Secret, f.clock.next()))
	if res := f.post(t, "/ci/rules/"+r.ID, edit); res.StatusCode != http.StatusOK {
		t.Fatalf("edit with a code = %d", res.StatusCode)
	}
	if got := ciRules(t, f.uiFixture)[0]; got.MaxPerHour != 7 || got.Version != r.Version+1 || !got.ExpiresAt.IsZero() {
		t.Fatalf("edited rule = %+v", got)
	}

	// Delete: the confirmation, then the code.
	if res := f.post(t, "/ci/rules/"+r.ID+"/delete", url.Values{"code": {totpAt(f.dana.Secret, f.clock.next())}}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete without the confirmation = %d", res.StatusCode)
	}
	res = f.post(t, "/ci/rules/"+r.ID+"/delete", url.Values{"confirm": {"yes"}})
	if b := body(t, res); res.StatusCode != http.StatusForbidden || !strings.Contains(b, "a current authenticator code is required") || !strings.Contains(b, "data-auto-open") {
		t.Fatalf("delete without a code = %d: %s", res.StatusCode, b)
	}
	if len(ciRules(t, f.uiFixture)) != 1 {
		t.Fatal("a refused delete deleted the rule")
	}
	if res := f.post(t, "/ci/rules/"+r.ID+"/delete", url.Values{"confirm": {"yes"}, "code": {totpAt(f.dana.Secret, f.clock.next())}}); res.StatusCode != http.StatusOK {
		t.Fatalf("delete with a code = %d", res.StatusCode)
	}
	if len(ciRules(t, f.uiFixture)) != 0 {
		t.Fatal("the rule was not deleted")
	}
}

func TestCIHoldOnApprovals(t *testing.T) {
	f := newSecretsFixture(t)
	rule, _ := twoRules(t, f.uiFixture)
	galerie := uiAppID(t, f.uiFixture, "galerie")
	now := time.Now().UTC()
	masked := `{"method":"POST","pattern":"POST /v1/ci/deploy","path":{"app":"galerie"},"query":{},"body":{"org":"default","app":"galerie"}}`
	if err := allApps(f.st, fixtureOrg).PutHold(context.Background(), store.ApprovalHold{ID: "h-ci", OrgID: fixtureOrg, Method: "DeployFromCI",
		Pattern: "POST /v1/ci/deploy", Summary: "deploy galerie from CI with a changed spec", RequestHash: "hash-ci", AppID: galerie,
		MaskedRequest: json.RawMessage(masked), State: "pending", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
		CIRule: rule.ID + ":1", CISHA: ciSHA}); err != nil {
		t.Fatal(err)
	}
	putCIDeploy(t, f.uiFixture, store.CIDeploy{ID: "cd-1", AppID: galerie, App: "galerie", RuleID: rule.ID, RuleName: rule.Name,
		State: store.CIHeld, HoldID: "h-ci", Provenance: ciProvenanceJSON(t, rule.Name, "1")}, "sgf_held-handle-not-shown-0001")

	run := `href="https://github.com/acme/shop/actions/runs/4242/attempts/1"`
	ada := f.account(t, "ada", api.RoleAdmin)
	f.signInAs(t, ada)
	for _, path := range []string{"/approvals", "/approvals/h-ci"} {
		res := f.get(t, f.client, path, nil)
		b := body(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("admin GET %s = %d", path, res.StatusCode)
		}
		for _, want := range []string{"acme/shop@abc1234", "by octocat", run, "CI rule deploy-shop"} {
			if !strings.Contains(b, want) {
				t.Errorf("admin's %s lacks %q", path, want)
			}
		}
		if strings.Contains(b, "sgf_") {
			t.Errorf("admin's %s shows the follow handle", path)
		}
	}

	// A deployer may deploy galerie but not manage CI: not theirs to decide.
	dee := f.account(t, "dee", api.RoleDeployer)
	f.signInAs(t, dee)
	res := f.get(t, f.client, "/approvals", nil)
	if b := body(t, res); res.StatusCode != http.StatusOK || strings.Contains(b, "acme/shop@abc1234") || strings.Contains(b, "h-ci") {
		t.Errorf("deployer's approvals: %d, shows the CI hold: %v", res.StatusCode, strings.Contains(b, "acme/shop@abc1234"))
	}
}

func TestDeploymentsShowCI(t *testing.T) {
	f := newSecretsFixture(t)
	rule, _ := twoRules(t, f.uiFixture)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceCLI)
	ds, err := f.svc.Deployments(ctx, owner, "galerie", 1)
	if err != nil || len(ds) != 1 {
		t.Fatalf("galerie's deployment: %v", err)
	}
	galerie := uiAppID(t, f.uiFixture, "galerie")
	putCIDeploy(t, f.uiFixture, store.CIDeploy{ID: "cd-1", AppID: galerie, App: "galerie", RuleID: rule.ID, RuleName: rule.Name,
		State: store.CIStarted, DeploymentID: ds[0].ID, Provenance: ciProvenanceJSON(t, rule.Name, "1")}, "sgf_started-handle-not-shown-0002")

	run := `href="https://github.com/acme/shop/actions/runs/4242/attempts/1"`
	for _, path := range []string{"/apps/galerie", "/apps/galerie/deployments"} {
		res := f.get(t, f.client, path, nil)
		b := body(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d", path, res.StatusCode)
		}
		if !strings.Contains(b, "from CI: acme/shop@abc1234") || !strings.Contains(b, run) {
			t.Errorf("%s does not show the CI deploy's run", path)
		}
		if strings.Contains(b, "re-run") {
			t.Errorf("%s calls a first attempt a re-run", path)
		}
	}

	// A re-run says which attempt deployed.
	putCIDeploy(t, f.uiFixture, store.CIDeploy{ID: "cd-1", AppID: galerie, App: "galerie", RuleID: rule.ID, RuleName: rule.Name,
		State: store.CIStarted, DeploymentID: ds[0].ID, Provenance: ciProvenanceJSON(t, rule.Name, "3")}, "sgf_started-handle-not-shown-0002")
	res := f.get(t, f.client, "/apps/galerie/deployments", nil)
	if b := body(t, res); !strings.Contains(b, "re-run, attempt 3") || !strings.Contains(b, "/attempts/3") {
		t.Errorf("a re-run's deployment does not say its attempt (re-run: %v, link: %v)", strings.Contains(b, "re-run, attempt 3"), strings.Contains(b, "/attempts/3"))
	}
}

// Only a run link of the form the server builds becomes a link.
func TestRunLinkOnlyGitHubRuns(t *testing.T) {
	for _, c := range []struct {
		url  string
		want bool
	}{
		{"https://github.com/acme/shop/actions/runs/4242/attempts/1", true},
		{"https://github.com/acme/shop.js/actions/runs/1/attempts/12", true},
		{"javascript:alert(1)", false},
		{"https://github.com/acme/shop/actions/runs/4242/attempts/1?x=1", false},
		{"https://github.com.example.net/acme/shop/actions/runs/1/attempts/1", false},
		{"https://github.com/acme/../actions/runs/1/attempts/1", false},
		{"", false},
	} {
		if _, ok := runLink(c.url); ok != c.want {
			t.Errorf("runLink(%q) ok = %v, want %v", c.url, ok, c.want)
		}
	}
}

// TestCIFormDefaultsAreTheStores keeps the New rule form's defaults (Ruling
// 19) the store's: the UI does not import the store to read them.
func TestCIFormDefaultsAreTheStores(t *testing.T) {
	if !slices.Equal(ciEvents, store.CIDefaultEvents()) || ciMaxPerHour != store.CIDefaultMaxPerHour {
		t.Fatalf("form defaults %v, %d; the store's %v, %d", ciEvents, ciMaxPerHour, store.CIDefaultEvents(), store.CIDefaultMaxPerHour)
	}
	f := newCIRuleForm()
	if f.Mode != "images" || f.MaxPerHour != "30" || !slices.Equal(f.Events, ciEvents) {
		t.Fatalf("New rule form = %+v", f)
	}
}

// newCIPublicFixture is the secrets fixture with the public entry on (as
// the box's settings say; a save would need a public listener), so a
// rule's workflow template can be written: its audience is the public
// hostname.
func newCIPublicFixture(t *testing.T) *secretsFixture {
	t.Helper()
	return newSecretsFixtureSnap(t, nil, nil, nil, func(s *settings.Snapshot) {
		s.Public.Mode, s.Public.Hostname = settings.PublicDirect, "box.example.net"
	})
}

// TestCIWorkflowPageShowsTemplate: with the public entry on, a rule's
// Workflow page shows the template to copy, and nothing secret: no follow
// handle of the organisation's CI deploys, no vault value.
func TestCIWorkflowPageShowsTemplate(t *testing.T) {
	f := newCIPublicFixture(t)
	ciSweepState(t, f)
	for _, hx := range []bool{false, true} {
		req, err := http.NewRequest(http.MethodGet, f.hs.URL+"/ci/rules/"+sweepRuleID+"/workflow", nil)
		if err != nil {
			t.Fatal(err)
		}
		if hx {
			req.Header.Set("HX-Request", "true")
		}
		s := fetch(t, f.client, req)
		if s.status != http.StatusOK || !strings.Contains(s.body, "<pre") || !strings.Contains(s.body, "data-copy=") ||
			!strings.Contains(s.body, "https://box.example.net") {
			t.Fatalf("workflow page (htmx %v) = %d, want the template with its server and a copy button: %.300s", hx, s.status, s.body[max(0, strings.Index(s.body, "<main")):])
		}
		for _, l := range f.leaks(s) {
			t.Errorf("workflow page (htmx %v): %s", hx, l)
		}
	}
	// The list carries no banner then.
	if b := body(t, f.get(t, f.client, "/ci", nil)); strings.Contains(b, "CI deploys need the public entry") {
		t.Errorf("the public entry is on, yet /ci warns it is off")
	}
}
