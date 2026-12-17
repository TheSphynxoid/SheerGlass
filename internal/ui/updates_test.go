package ui

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// updatesFixture is a UI over a box running v0.4.0 with update files in a
// temp dir.
type updatesFixture struct {
	*uiFixture
	paths api.UpdatePaths
}

func newUpdatesFixture(t *testing.T) *updatesFixture {
	t.Helper()
	return newUpdatesFixtureWith(t, "")
}

// newUpdatesFixtureWith also gives the server a release.yaml path for its
// own release check.
func newUpdatesFixtureWith(t *testing.T, releaseConfig string) *updatesFixture {
	t.Helper()
	dir := t.TempDir()
	paths := api.UpdatePaths{Request: filepath.Join(dir, "upgrade-request.json"),
		Status: filepath.Join(dir, "status.json"), Latest: filepath.Join(dir, "latest.json"),
		CheckRequest: filepath.Join(dir, "check-request.json"), CheckUnit: filepath.Join(dir, "check.path"), Check: filepath.Join(dir, "check.json"),
		ReleaseConfig: releaseConfig}
	unit := "[Path]\nPathChanged=" + paths.CheckRequest + "\nUnit=sheerglass-update-check.service\n[Install]\nWantedBy=multi-user.target\n"
	enabled := filepath.Join(dir, "multi-user.target.wants", "check.path")
	if err := os.Mkdir(filepath.Dir(enabled), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{paths.CheckUnit, enabled} {
		if err := os.WriteFile(p, []byte(unit), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f := newUIFixtureWith(t, func(o *api.Options) {
		o.Version, o.UpdatePaths = "v0.4.0", paths
		ss := settings.NewStore(o.Vault, o.Audit) // for the Settings page
		o.Settings, o.SettingsStore = settings.NewHolder(fixtureOrg, settingsLoad(ss, o.Store)), ss
	})
	f.signIn(t)
	return &updatesFixture{uiFixture: f, paths: paths}
}

func (f *updatesFixture) latest(t *testing.T, v string) {
	t.Helper()
	if err := upgrade.WriteLatest(f.paths.Latest, upgrade.Latest{Version: v, CheckedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

func (f *updatesFixture) status(t *testing.T, s upgrade.Status) {
	t.Helper()
	s.At = time.Now()
	if err := upgrade.WriteStatus(f.paths.Status, s); err != nil {
		t.Fatal(err)
	}
}

func (f *updatesFixture) page(t *testing.T, path string) string {
	t.Helper()
	res := f.get(t, f.client, path, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", path, res.StatusCode)
	}
	return body(t, res)
}

func TestUpdatesPageStates(t *testing.T) {
	f := newUpdatesFixture(t)

	// Nothing known: running version, no button.
	b := f.page(t, "/settings/updates")
	for _, want := range []string{"v0.4.0", "Not checked yet"} {
		if !strings.Contains(b, want) {
			t.Errorf("empty page lacks %q", want)
		}
	}
	if strings.Contains(b, "Upgrade to") {
		t.Error("empty page offers an upgrade")
	}

	// A newer release: the button, a confirm dialog, and the notice on any page.
	f.latest(t, "v0.5.0")
	b = f.page(t, "/settings/updates")
	for _, want := range []string{"Upgrade to v0.5.0", `action="/settings/updates"`, `name="version" value="v0.5.0"`, "<dialog", "v0.5.0"} {
		if !strings.Contains(b, want) {
			t.Errorf("available page lacks %q", want)
		}
	}
	if strings.Contains(b, "every 2s") {
		t.Error("an idle page polls")
	}

	// Running: polls the fragment, no button.
	f.status(t, upgrade.Status{State: upgrade.StateUpgrading, From: "v0.4.0", To: "v0.5.0", Message: "<script>alert(1)</script>"})
	b = f.page(t, "/settings/updates")
	for _, want := range []string{`hx-get="/settings/updates/status"`, "every 2s", "Upgrading", "&lt;script&gt;alert(1)&lt;/script&gt;"} {
		if !strings.Contains(b, want) {
			t.Errorf("running page lacks %q", want)
		}
	}
	if strings.Contains(b, "Upgrade to") {
		t.Error("a running upgrade offers another")
	}
	if strings.Contains(b, "<script>alert") {
		t.Error("a status message is not escaped")
	}

	// Failed / rolled back / completed: the message and the backup dir, no polling.
	for state, word := range map[string]string{upgrade.StateFailed: "Failed", upgrade.StateRolledBack: "Rolled back", upgrade.StateCompleted: "Done"} {
		f.status(t, upgrade.Status{State: state, From: "v0.4.0", To: "v0.5.0", Message: "msg-" + state, Backup: "/root/sheerglass-backups/b1"})
		frag := f.page(t, "/settings/updates/status")
		for _, want := range []string{word, "msg-" + state, "/root/sheerglass-backups/b1"} {
			if !strings.Contains(frag, want) {
				t.Errorf("%s fragment lacks %q", state, want)
			}
		}
		if strings.Contains(frag, "every 2s") {
			t.Errorf("%s fragment polls", state)
		}
	}

	// A pending request polls too.
	os.Remove(f.paths.Status)
	if err := upgrade.WriteRequest(f.paths.Request, upgrade.Request{Version: "v0.5.0", By: "owner"}); err != nil {
		t.Fatal(err)
	}
	b = f.page(t, "/settings/updates/status")
	if !strings.Contains(b, "every 2s") || !strings.Contains(b, "Requested") {
		t.Errorf("pending fragment: %s", b)
	}
	if strings.Contains(b, "reset-failed") {
		t.Errorf("a fresh request shows the stuck hint: %s", b)
	}

	// One the box never picked up: the hint to revive the update units.
	old := time.Now().Add(-3 * time.Minute)
	if err := os.Chtimes(f.paths.Request, old, old); err != nil {
		t.Fatal(err)
	}
	b = f.page(t, "/settings/updates/status")
	for _, want := range []string{"Requested", "has not picked up", "sudo systemctl reset-failed sheerglass-update.path sheerglass-update.service", "sudo systemctl start sheerglass-update.path"} {
		if !strings.Contains(b, want) {
			t.Errorf("stuck fragment lacks %q: %s", want, b)
		}
	}
}

// behindMinor is a server whose own check reads a release list with a newer
// minor and a patch of the running one.
func behindMinor(t *testing.T) *updatesFixture {
	t.Helper()
	return newUpdatesFixtureWith(t, behindMinorConfig(t))
}

// behindMinorConfig is the release.yaml of a server serving that list.
func behindMinorConfig(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"tag_name":"v0.5.1"},{"tag_name":"v0.4.5"}]`))
	}))
	t.Cleanup(srv.Close)
	cfg := filepath.Join(t.TempDir(), "release.yaml")
	yaml := "repo: acme/box\napi_url: " + srv.URL + "\nroot_keys: [" + release.EncodePublicKey(release.DefaultRootKeys()[0]) + "]\n"
	if err := os.WriteFile(cfg, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// With both out, the page offers each by name and the notice names both.
func TestUpdatesPageOffersThePatchBesideANewerMinor(t *testing.T) {
	f := behindMinor(t)
	b := f.page(t, "/settings/updates")
	for _, want := range []string{"Newest patch of v0.4", "Upgrade to v0.5.1", "Upgrade to v0.4.5",
		`name="version" value="v0.5.1"`, `name="version" value="v0.4.5"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	for _, path := range []string{"/apps", "/platform"} {
		if b := f.page(t, path); !strings.Contains(b, "SheerGlass v0.5.1 is available, and v0.4.5, the newest patch of v0.4") {
			t.Errorf("%s does not name both", path)
		}
	}
	res := f.post(t, "/settings/updates", url.Values{"version": {"v0.4.5"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("post: %d", res.StatusCode)
	}
	if req, err := upgrade.ReadRequest(f.paths.Request); err != nil || req.Version != "v0.4.5" {
		t.Fatalf("request: %+v, %v", req, err)
	}
	// Under way: neither is offered.
	if b := f.page(t, "/settings/updates"); strings.Contains(b, "Upgrade to") {
		t.Error("an upgrade is offered while one is under way")
	}
}

func TestUpdatesPageNamesOneReleaseOnce(t *testing.T) {
	f := newUpdatesFixture(t)
	f.latest(t, "v0.4.5")
	b := f.page(t, "/settings/updates")
	if strings.Contains(b, "Newest patch") || strings.Count(b, `name="version"`) != 1 {
		t.Error("the newest release is offered twice when it is the newest patch")
	}
}

func TestUpdatesAutoPatchShown(t *testing.T) {
	f := newUpdatesFixture(t)
	b := f.page(t, "/settings/updates")
	if !strings.Contains(b, "Automatic patch updates") || !strings.Contains(b, `href="/settings/general"`) {
		t.Errorf("page lacks the auto-patch row linking to the settings form")
	}
}

func TestUpdateRequiresCSRFAndRequests(t *testing.T) {
	f := newUpdatesFixture(t)
	f.latest(t, "v0.5.0")
	// No CSRF token: refused, nothing written.
	res := f.postForm(t, f.client, "/settings/updates", f.origin(), url.Values{"version": {"v0.5.0"}}, nil)
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("post without CSRF: %d, want 403", res.StatusCode)
	}
	if _, err := os.Stat(f.paths.Request); err == nil {
		t.Fatal("a request was written without a CSRF token")
	}
	// With it: the request is written and audited.
	res = f.post(t, "/settings/updates", url.Values{"version": {"v0.5.0"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings/updates" {
		t.Fatalf("post: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	req, err := upgrade.ReadRequest(f.paths.Request)
	if err != nil || req.Version != "v0.5.0" {
		t.Fatalf("request: %+v, %v", req, err)
	}
	if n := len(f.auditOf(t, "upgrade.requested")); n != 1 {
		t.Errorf("upgrade.requested entries: %d", n)
	}
	// A second one is refused with a message, not an internal error.
	res = f.post(t, "/settings/updates", url.Values{"version": {"v0.5.0"}})
	b := body(t, res)
	if res.StatusCode != http.StatusConflict || !strings.Contains(b, "already waiting") {
		t.Errorf("second post: %d %s", res.StatusCode, b)
	}
	// A version that is not newer is invalid.
	os.Remove(f.paths.Request)
	res = f.post(t, "/settings/updates", url.Values{"version": {"v0.3.0"}})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("downgrade: %d", res.StatusCode)
	}
}

func TestUpdateNoticeOnlyWithWarning(t *testing.T) {
	f := newUpdatesFixture(t)
	if b := f.page(t, "/apps"); strings.Contains(b, "is available") {
		t.Error("notice without a newer release")
	}
	f.latest(t, "v0.4.0")
	if b := f.page(t, "/apps"); strings.Contains(b, "is available") {
		t.Error("notice for the running release")
	}
	f.latest(t, "v0.5.0")
	b := f.page(t, "/apps")
	if !strings.Contains(b, "SheerGlass v0.5.0 is available — Update") || !strings.Contains(b, `href="/settings/updates"`) {
		t.Errorf("no notice with a newer release")
	}
}

func TestDeploymentRowsShowShortCommit(t *testing.T) {
	sha := "abc1234def5678abc1234def5678abc1234def56"
	rows := deploymentRows([]api.Deployment{{ID: "d1", State: api.DeployDone, Commit: sha},
		{ID: "d2", State: api.DeployDone, Commit: sha + "-dirty"}, {ID: "d3", State: api.DeployDone}})
	for i, want := range []string{"abc1234", "abc1234-dirty", "—"} {
		if rows[i].Commit != want {
			t.Errorf("row %d commit %q, want %q", i, rows[i].Commit, want)
		}
	}
}

// A completed upgrade to a release newer than the running one means the box
// is restarting: no button.
func TestUpdateButtonHiddenWhileRestarting(t *testing.T) {
	f := newUpdatesFixture(t)
	f.latest(t, "v0.6.0")
	f.status(t, upgrade.Status{State: upgrade.StateCompleted, From: "v0.4.0", To: "v0.5.0"})
	if b := f.page(t, "/settings/updates"); strings.Contains(b, "Upgrade to") {
		t.Error("button shown while the box restarts into v0.5.0")
	}
	f.status(t, upgrade.Status{State: upgrade.StateCompleted, From: "v0.3.0", To: "v0.4.0"})
	if b := f.page(t, "/settings/updates"); !strings.Contains(b, "Upgrade to v0.6.0") {
		t.Error("button missing after an older completed upgrade")
	}
}

// The polled fragment asks htmx to reload the page once the attempt ends,
// and only then.
func TestUpdateStatusRefreshesAtTheEnd(t *testing.T) {
	f := newUpdatesFixture(t)
	f.status(t, upgrade.Status{State: upgrade.StateUpgrading, From: "v0.4.0", To: "v0.5.0"})
	hx := map[string]string{"HX-Request": "true"}
	if res := f.get(t, f.client, "/settings/updates/status", hx); res.Header.Get("HX-Refresh") != "" {
		t.Error("refresh while running")
	}
	f.status(t, upgrade.Status{State: upgrade.StateCompleted, From: "v0.4.0", To: "v0.5.0"})
	if res := f.get(t, f.client, "/settings/updates/status", hx); res.Header.Get("HX-Refresh") != "true" {
		t.Error("no refresh at the end")
	}
	if res := f.get(t, f.client, "/settings/updates/status", nil); res.Header.Get("HX-Refresh") != "" {
		t.Error("refresh for a plain request")
	}
}

// Another org gets the running version only: no notice, no button, no tab,
// and a refused post.
func TestUpdatesNonDefaultOrg(t *testing.T) {
	f := newUpdatesFixture(t)
	f.latest(t, "v0.5.0")
	f.signInAs(t, operatorOfAnotherOrg(t, f))
	for _, path := range []string{"/apps", "/settings/updates"} {
		b := f.page(t, path)
		for _, bad := range []string{"is available", "Upgrade to", "Automatic patch updates", "/settings/updates\">Updates", "Check now", "Last check"} {
			if strings.Contains(b, bad) {
				t.Errorf("%s shows %q to another org", path, bad)
			}
		}
		if path == "/settings/updates" && !strings.Contains(b, "v0.4.0") {
			t.Error("the page does not show the running version")
		}
	}
	res := f.post(t, "/settings/updates", url.Values{"version": {"v0.5.0"}})
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("post: %d, want 403", res.StatusCode)
	}
	if _, err := os.Stat(f.paths.Request); err == nil {
		t.Error("a request was written for another org")
	}
}

// Check now asks the box once, and the page says how the check stands: never
// done before it is.
func TestUpdatesCheckNow(t *testing.T) {
	f := newUpdatesFixture(t)
	const form, poll = `action="/settings/updates/check"`, `hx-get="/settings/updates/check"`
	hx := map[string]string{"HX-Request": "true"}
	shows := func(want []string, not ...string) {
		t.Helper()
		b := f.page(t, "/settings/updates")
		for _, w := range want {
			if !strings.Contains(b, w) {
				t.Errorf("page lacks %q", w)
			}
		}
		for _, n := range not {
			if strings.Contains(b, n) {
				t.Errorf("page has %q", n)
			}
		}
	}
	run := func(r upgrade.CheckRun) {
		t.Helper()
		if err := upgrade.WriteCheckRun(f.paths.Check, r); err != nil {
			t.Fatal(err)
		}
	}
	shows([]string{form, "Check now"}, poll)
	res := f.post(t, "/settings/updates/check", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings/updates" {
		t.Fatalf("post: %d", res.StatusCode)
	}
	if n := len(f.auditOf(t, "upgrade.check_requested")); n != 1 {
		t.Fatalf("%d audit entries", n)
	}
	shows([]string{poll, "Waiting for the box"}, form, "Finished")
	run(upgrade.CheckRun{StartedAt: f.clock.Now()})
	shows([]string{poll, "Checking"}, form, "Finished")
	if res := f.get(t, f.client, "/settings/updates/check", hx); res.Header.Get("HX-Refresh") != "" {
		t.Error("refreshed while it runs")
	}
	run(upgrade.CheckRun{StartedAt: f.clock.Now(), EndedAt: f.clock.Now()})
	if res := f.get(t, f.client, "/settings/updates/check", hx); res.Header.Get("HX-Refresh") != "true" {
		t.Error("not refreshed at its end")
	}
	shows([]string{form, "Finished"}, poll)
	// Too soon: the page says so.
	res = f.post(t, "/settings/updates/check", nil)
	if b := body(t, res); res.StatusCode != http.StatusTooManyRequests || !strings.Contains(b, "less than a minute ago") {
		t.Errorf("again: %d", res.StatusCode)
	}
	run(upgrade.CheckRun{StartedAt: f.clock.Now(), EndedAt: f.clock.Now(), Failed: true})
	shows([]string{"Failed", "journalctl -u sheerglass-update-check"}, poll)
	// Turned off: what to run, and no button.
	enabled := filepath.Join(filepath.Dir(f.paths.CheckUnit), "multi-user.target.wants", "check.path")
	if err := os.Remove(enabled); err != nil {
		t.Fatal(err)
	}
	shows([]string{"sheerglass-update-check.path is off", "sudo systemctl enable --now sheerglass-update-check.path"}, form)
	// Units of an older release: what to run instead, and no button.
	if err := os.Remove(f.paths.CheckUnit); err != nil {
		t.Fatal(err)
	}
	shows([]string{"sudo systemctl start sheerglass-update-check.service"}, form)
	if res := f.post(t, "/settings/updates/check", nil); res.StatusCode != http.StatusConflict {
		t.Errorf("without the unit: %d", res.StatusCode)
	}
}

// Who is no operator sees how the last check went, and no button.
func TestUpdatesCheckNowIsTheOperators(t *testing.T) {
	f := newUpdatesFixture(t)
	ctx := context.Background()
	code, err := f.svc.CreateInvite(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), api.InviteRequest{Role: api.RoleOwner})
	if err != nil {
		t.Fatal(err)
	}
	f.signInAs(t, f.confirmed(t, code, "ada"))
	if b := f.page(t, "/settings/updates"); strings.Contains(b, "Check now") || !strings.Contains(b, "Last check") {
		t.Error("the button is shown, or the last check is not")
	}
	if res := f.post(t, "/settings/updates/check", nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("post: %d", res.StatusCode)
	}
	if _, err := os.Stat(f.paths.CheckRequest); err == nil {
		t.Error("a request was written")
	}
}

func TestSettingsUpdatesTabOnlyForTheOwnerOrg(t *testing.T) {
	assets, err := LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false} {
		var buf bytes.Buffer
		if err := pages.Settings(pages.SettingsProps{Layout: components.LayoutProps{Assets: assets}, UpdatesTab: on}).Render(context.Background(), &buf); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(buf.String(), `href="/settings/updates"`); got != on {
			t.Errorf("UpdatesTab %v: tab shown %v", on, got)
		}
	}
}

// An upgrade that was cut off while the clock was ahead is over: the page
// says so and offers the next one, instead of "Downloading" for a month.
func TestUpdatesPageAfterACutOffUpgradeFromTheFuture(t *testing.T) {
	f := newUpdatesFixture(t)
	f.latest(t, "v0.5.0")
	if err := upgrade.WriteStatus(f.paths.Status, upgrade.Status{State: upgrade.StateFetching, From: "v0.4.0", To: "v0.5.0",
		At: time.Now().Add(30 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	b := f.page(t, "/settings/updates")
	for _, want := range []string{"Upgrade to v0.5.0", "Failed", "interrupted"} {
		if !strings.Contains(b, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	for _, not := range []string{"Downloading", "every 2s"} {
		if strings.Contains(b, not) {
			t.Errorf("the page has %q", not)
		}
	}
}

// operatorOfAnotherOrg is olga, an operator who owns the organisation other
// only: a refusal is the organisation's, not a missing permission.
func operatorOfAnotherOrg(t *testing.T, f *updatesFixture) *testAccount {
	t.Helper()
	ctx := context.Background()
	if _, err := api.CreateLegacyOwnerToken(ctx, f.st, f.log, "other"); err != nil { // makes the org
		t.Fatal(err)
	}
	code, err := f.svc.CreateInvite(ctx, api.OwnerActor("other", api.SourceCLI), api.InviteRequest{Role: api.RoleOwner})
	if err != nil {
		t.Fatal(err)
	}
	olga := f.confirmed(t, code, "olga")
	if err := f.svc.SetOperator(ctx, api.OwnerActor("other", api.SourceCLI), olga.Name, true, "the test"); err != nil {
		t.Fatal(err)
	}
	return olga
}
