package ui

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

const (
	flawTitle = "A <b>crafted</b> name"
	bannerTag = "data-security-banner"
)

// flawedFixture is an updates fixture of a server running running, with a security.json that
// lists one flaw of v0.4.0 to v0.4.4, fixed in v0.4.5, and names versions
// as published. change adjusts the file.
func flawedFixture(t *testing.T, running string, change func(*upgrade.SecurityFile), versions ...string) *updatesFixture {
	t.Helper()
	return flawedFixtureWith(t, running, "", change, versions...)
}

// flawedFixtureWith also gives the server a release.yaml for its own check.
func flawedFixtureWith(t *testing.T, running, releaseConfig string, change func(*upgrade.SecurityFile), versions ...string) *updatesFixture {
	t.Helper()
	dir := t.TempDir()
	paths := api.UpdatePaths{Request: filepath.Join(dir, "request.json"), Status: filepath.Join(dir, "status.json"),
		Latest: filepath.Join(dir, "latest.json"), Security: filepath.Join(dir, "security.json"), ReleaseConfig: releaseConfig}
	f := &updatesFixture{paths: paths, uiFixture: newUIFixtureUI(t, func(o *api.Options) {
		o.Version, o.UpdatePaths = running, paths
		ss := settings.NewStore(o.Vault, o.Audit)
		o.Settings, o.SettingsStore = settings.NewHolder(fixtureOrg, settingsLoad(ss, o.Store)), ss
	},
		func(o *Options) { o.Version = running })}
	// A serial above that of the list built in.
	notice, err := json.Marshal(map[string]any{"format": 1, "serial": 1000, "issued": "2026-12-15", "fixes": []any{map[string]any{
		"id": "SG-2026-002", "advisory": "GHSA-abcd-1234-wxyz", "severity": "high", "title": flawTitle,
		"allows": "Read <i>another</i> app's logs.", "do": "Look for <script>odd</script> names.",
		"affected": []map[string]string{{"from": "v0.4.0", "to": "v0.4.4"}}, "fixed": []string{"v0.4.5"}, "fixed_from": "v0.4.5"}}})
	if err != nil {
		t.Fatal(err)
	}
	at := f.clock.Now().Add(-time.Minute)
	sf := upgrade.SecurityFile{CheckedAt: at, OKAt: at, Versions: versions, Notice: notice}
	if change != nil {
		change(&sf)
	}
	if err := upgrade.WriteSecurity(paths.Security, sf); err != nil {
		t.Fatal(err)
	}
	f.signIn(t)
	return f
}

// The banner is on every page of the private listener with the shell, the
// platform's included, says what to do, and nothing in it makes it go away.
func TestBannerStays(t *testing.T) {
	f := flawedFixture(t, "v0.4.0", nil, "v0.5.0", "v0.4.5")
	owner := api.OwnerActor(fixtureOrg, api.SourceUI)
	join, err := api.CreateJoinToken(context.Background(), f.st, f.log, fixtureOrg, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.NewClient(f.hs.URL, "").Register(context.Background(), join, api.NodeInfo{
		Name: "box", Arch: "amd64", CPUs: 4, MemoryMB: 8192}, ""); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"domain": `"example.net"`, "registry": `"ghcr.io/example"`, "ingress.node": `"box"`} {
		if _, err := f.svc.SaveSettings(context.Background(), owner, api.SettingsRequest{Values: map[string]json.RawMessage{
			k: json.RawMessage(v)}}, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.svc.Deploy(context.Background(), owner, "shop", api.DeployRequest{
		Spec: "name: shop\nservices:\n  site:\n    image: nginx:1.27\n"}); err != nil {
		t.Fatal(err)
	}
	banner := regexp.MustCompile(`(?s)<div[^>]*` + bannerTag + `[^>]*>.*?</div>.*?</div>`)
	paths := strings.NewReplacer("{app}", "shop", "{group}", "general", "{slug}", "default", "{$}", "")
	pages := map[string]bool{}
	for _, rt := range routes {
		if rt.Method != http.MethodGet || rt.guard != page && rt.guard != platform {
			continue
		}
		path := paths.Replace(rt.Pattern)
		if strings.Contains(path, "{") {
			continue // one record's page
		}
		res := f.get(t, f.client, path, nil)
		b := body(t, res)
		if !strings.Contains(b, `class="shell"`) {
			continue // a redirect, a fragment, chart data
		}
		pages[path] = true
		got := html.UnescapeString(banner.FindString(b))
		if !strings.Contains(got, "This server has a known security problem (high): "+flawTitle+". Install v0.4.5.") ||
			!strings.Contains(got, `href="/settings/updates"`) {
			t.Errorf("GET %s (%d): banner %q", path, res.StatusCode, got)
		}
		if strings.Contains(got, "<button") || strings.Contains(got, "<form") || strings.Contains(got, "hx-") {
			t.Errorf("GET %s: the banner has a control: %q", path, got)
		}
	}
	for _, must := range []string{"/", "/apps", "/apps/shop", "/platform", "/platform/audit", "/account", "/settings/updates", "/settings/general", "/notifications"} {
		if !pages[must] {
			t.Errorf("%s was not looked at", must)
		}
	}
	// Until it is updated: a version the list calls fixed has none.
	if b := f.page(t, "/apps"); strings.Count(b, bannerTag) != 1 {
		t.Error("the banner is gone, or there twice")
	}
}

// The notice's texts are characters on the page, not markup.
func TestNoticeTextIsText(t *testing.T) {
	f := flawedFixture(t, "v0.4.0", nil, "v0.4.5")
	for _, path := range []string{"/apps", "/settings/updates", "/platform"} {
		b := f.page(t, path)
		if !strings.Contains(b, "A &lt;b&gt;crafted&lt;/b&gt; name") {
			t.Errorf("%s lacks the title", path)
		}
		for _, bad := range []string{"<b>crafted", "<i>another", "<script>odd"} {
			if strings.Contains(b, bad) {
				t.Errorf("%s has markup of the notice: %s", path, bad)
			}
		}
	}
}

// The Updates page tells all of it, and offers the fix first.
func TestUpdatesPageShowsTheProblem(t *testing.T) {
	f := flawedFixture(t, "v0.4.0", nil, "v0.5.0", "v0.4.5")
	b := html.UnescapeString(f.page(t, "/settings/updates"))
	for _, want := range []string{"SG-2026-002", flawTitle, "Read <i>another</i> app's logs.", "Look for <script>odd</script> names.",
		`href="https://github.com/TheSphynxoid/SheerGlass/security/advisories/GHSA-abcd-1234-wxyz"`, "Install v0.4.5."} {
		if !strings.Contains(b, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	i, j := strings.Index(b, "Upgrade to v0.4.5"), strings.Index(b, "Upgrade to v0.5.0")
	if i < 0 || j < i {
		t.Errorf("the fix is not offered first: %d, %d", i, j)
	}
	// On a server that is not affected: says so, with the time.
	f = flawedFixture(t, "v0.4.5", nil, "v0.4.5")
	b = f.page(t, "/settings/updates")
	if !strings.Contains(b, "No known problem") || strings.Contains(b, bannerTag) {
		t.Error("a server without the problem does not say so")
	}
}

// Before the fix is out: what is coming, and no button.
func TestFixNotYetPublished(t *testing.T) {
	f := flawedFixture(t, "v0.4.0", nil, "v0.4.4", "v0.4.0")
	b := f.page(t, "/settings/updates")
	if !strings.Contains(b, "v0.4.5 fixes this and is being published") {
		t.Error("the page does not say that v0.4.5 is coming")
	}
	if strings.Contains(b, "Upgrade to v0.4.5") || strings.Contains(b, `value="v0.4.5"`) {
		t.Error("a button offers a version that is not published")
	}
}

// In doubt the page says what is going on, also when the server's own check
// answered and the time beside the newest release is current.
func TestUpdatesPageExplainsDoubt(t *testing.T) {
	signature := func(f *upgrade.SecurityFile) { f.Problem, f.OKAt = upgrade.SecuritySignature, time.Time{} }
	f := flawedFixture(t, "v0.4.5", signature, "v0.4.5")
	b := html.UnescapeString(f.page(t, "/settings/updates"))
	for _, want := range []string{"Not known", "is not what SheerGlass signed", "systemctl start sheerglass-update-check.service", "no check was in order yet"} {
		if !strings.Contains(b, want) {
			t.Errorf("no time: the page lacks %q", want)
		}
	}
	if strings.Contains(b, "`sudo") {
		t.Error("the page shows the marks around a command")
	}
	if strings.Contains(b, "checked —") {
		t.Error(`the page says "checked —"`)
	}
	if strings.Contains(b, "No known problem") || strings.Contains(b, bannerTag) {
		t.Error("doubt is shown as safe, or as a known problem")
	}
	// The overview warns too.
	if b := html.UnescapeString(f.page(t, "/")); !strings.Contains(b, "It is not known whether this version has a security problem") {
		t.Error("the overview has no warning")
	}

	// With an answer of the server's own check.
	g := flawedFixtureWith(t, "v0.4.5", behindMinorConfig(t), signature, "v0.4.5")
	b = html.UnescapeString(g.page(t, "/settings/updates"))
	if !strings.Contains(b, "v0.5.1") || !strings.Contains(b, "but the signed check was not in order") || !strings.Contains(b, "is not what SheerGlass signed") {
		t.Error("a current time stands there without the warning")
	}
}

// Whoever can't act on it isn't told: another organisation, an app-scoped
// member, the public listener, and nobody who is not signed in. An operator
// is told wherever they are.
func TestSecurityAudience(t *testing.T) {
	ctx := context.Background()
	f := flawedFixture(t, "v0.4.0", nil, "v0.4.5")
	told := func(who, path string, want bool) {
		t.Helper()
		b := f.page(t, path)
		if got := strings.Contains(b, bannerTag) || strings.Contains(b, "crafted"); got != want {
			t.Errorf("%s, %s: told %v, want %v", who, path, got, want)
		}
	}
	if _, err := api.CreateLegacyOwnerToken(ctx, f.st, f.log, "other"); err != nil { // makes the org
		t.Fatal(err)
	}
	code, err := f.svc.CreateInvite(ctx, api.OwnerActor("other", api.SourceCLI), api.InviteRequest{Role: api.RoleOwner})
	if err != nil {
		t.Fatal(err)
	}
	olga := f.confirmed(t, code, "olga")
	f.signInAs(t, olga)
	for _, p := range []string{"/apps", "/settings/updates", "/account"} {
		told("another organisation's owner", p, false)
	}
	if err := f.svc.SetOperator(ctx, api.OwnerActor("other", api.SourceCLI), olga.Name, true, "the test"); err != nil {
		t.Fatal(err)
	}
	f.signInAs(t, olga)
	told("an operator in another organisation", "/apps", true)
	told("an operator in another organisation", "/platform", true)
	if b := f.page(t, "/apps"); !strings.Contains(b, `href="/platform#platform-update-h"`) {
		t.Error("the banner does not lead an operator of another organisation to a page they have")
	}

	f.signInAs(t, f.bareOperator(t, "opal"))
	told("an operator of no organisation", "/platform", true)
	told("an operator of no organisation", "/platform/audit", true)
	told("an operator of no organisation", "/notifications", true)

	val := f.account(t, "val", api.RoleViewer)
	f.signInAs(t, val)
	told("a reader of the default organisation", "/apps", true)
	shop, err := allApps(f.st, fixtureOrg).EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, fixtureOrg).SetBindings(ctx, val.ID, []store.RoleBinding{{RoleID: string(api.RoleDeployer),
		ScopeKind: store.ScopeKindApp, ScopeID: shop.ID}}); err != nil {
		t.Fatal(err)
	}
	f.signInAs(t, val)
	told("an app-scoped member", "/apps", false)
	told("an app-scoped member", "/account", false)

	res := f.get(t, newClient(t), "/sign-in", nil)
	if b := body(t, res); strings.Contains(b, bannerTag) || strings.Contains(b, "crafted") {
		t.Error("the sign-in page tells")
	}

	p := newPublicFixtureOver(t, f.uiFixture)
	p.signInPublic(t)
	for _, path := range []string{"/", "/apps", "/account", "/settings"} {
		if b := body(t, p.get(t, path)); strings.Contains(b, bannerTag) || strings.Contains(b, "crafted") || strings.Contains(b, "security problem") {
			t.Errorf("the public listener tells on %s", path)
		}
	}
	// The bell there is a different matter: an operator's alerts are on the
	// private listener alone.
}

// The platform's overview has the Security panel, and the overview leaves
// the problem to the banner.
func TestSecurityOnTheOverviews(t *testing.T) {
	f := flawedFixture(t, "v0.4.0", nil, "v0.4.5")
	b := html.UnescapeString(f.page(t, "/platform"))
	for _, want := range []string{"Affected", "SG-2026-002", "Read <i>another</i> app's logs.", "Fix: Install v0.4.5."} {
		if !strings.Contains(b, want) {
			t.Errorf("the platform's overview lacks %q", want)
		}
	}
	b = html.UnescapeString(f.page(t, "/"))
	if n := strings.Count(b, flawTitle); n != 1 {
		t.Errorf("the overview names the problem %d times, want once, in the banner", n)
	}
}

// The list does not say whether this version is affected, though the check
// is in order: the time beside the newest release is not called in doubt.
// Its list's serial is far above the built-in list's, which a newer release
// raises: a fetched list no newer than the built-in one is not the one shown.
func TestUpdatesPageBlamesNoWorkingCheck(t *testing.T) {
	f := flawedFixture(t, "v0.4.5", func(sf *upgrade.SecurityFile) {
		sf.Notice = json.RawMessage(`{"format":1,"serial":1000000,"issued":"2026-12-15","fixes":[{"id":"SG-2026-002","severity":"low","title":"t","allows":"a","do":"d",
			"affected":[{"from":"v0.3.0","to":"v0.3.1"}],"fixed":["v0.3.2"],"fixed_from":""}]}`)
	}, "v0.4.5")
	b := html.UnescapeString(f.page(t, "/settings/updates"))
	if !strings.Contains(b, "does not say whether this version is affected") || strings.Contains(b, "was not in order") {
		t.Error("the page blames a check that works, or gives no reason")
	}
}

// Before the first check the page says so, and calls no time in doubt, also
// when the release it knows has no usable time.
func TestUpdatesPageBeforeTheFirstCheck(t *testing.T) {
	for name, at := range map[string]time.Time{"checked": time.Now().Add(-time.Minute), "no usable time": time.Now().Add(time.Hour), "nothing known": {}} {
		f := flawedFixture(t, "v0.4.5", nil)
		if err := os.Remove(f.paths.Security); err != nil {
			t.Fatal(err)
		}
		if !at.IsZero() {
			if err := upgrade.WriteLatest(f.paths.Latest, upgrade.Latest{Version: "v0.4.6", CheckedAt: at}); err != nil {
				t.Fatal(err)
			}
		}
		b := html.UnescapeString(f.page(t, "/settings/updates"))
		if !strings.Contains(b, "The first check has not finished yet") || strings.Contains(b, "see Security") || strings.Contains(b, "in order") {
			t.Errorf("%s: the page blames the first check, or does not name it", name)
		}
	}
}

// The patch that fixes a problem too has its button, after the advised one.
func TestThePatchHasItsButton(t *testing.T) {
	got := fixesFirst([]api.SecurityFix{{InstallVersion: "v0.5.1", PatchVersion: "v0.4.5"}}, []string{"v0.5.1", "v0.4.6"})
	if !slices.Equal(got, []string{"v0.5.1", "v0.4.5", "v0.4.6"}) {
		t.Errorf("targets: %v", got)
	}
}

// An agent with the problem keeps the banner, and the panel names its node.
func TestBannerForAnAgent(t *testing.T) {
	f := flawedFixture(t, "v0.4.5", nil, "v0.4.5")
	join, err := api.CreateJoinToken(context.Background(), f.st, f.log, fixtureOrg, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := api.NewClient(f.hs.URL, "").Register(context.Background(), join, api.NodeInfo{Name: "nas", Arch: "amd64", CPUs: 4, MemoryMB: 8192}, "")
	if err != nil {
		t.Fatal(err)
	}
	if b := f.page(t, "/settings/updates"); strings.Contains(b, "No known problem") {
		t.Error("an agent never heard from reads as safe")
	}
	// The poll is a long one: what it says of the agent counts at once.
	ctx, cancel := context.WithCancel(context.Background())
	polled := make(chan struct{})
	defer func() { cancel(); <-polled }()
	req, err := http.NewRequestWithContext(ctx, "GET", f.hs.URL+"/v1/nodes/"+resp.NodeID+"/assignment?version=v0.4.4", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+resp.NodeToken)
	go func() {
		defer close(polled)
		if res, err := http.DefaultClient.Do(req); err == nil {
			res.Body.Close()
		}
	}()
	var b string
	testwait.For(t, "the banner", func() bool {
		b = html.UnescapeString(f.page(t, "/settings/updates"))
		return strings.Contains(b, bannerTag)
	})
	// The same page, also one read while the poll came in.
	if !strings.Contains(b, "Node nas: its agent has a known security problem (high).") ||
		!strings.Contains(b, "Node nas: its agent runs v0.4.4") || strings.Contains(b, "No known problem") {
		t.Errorf("the page:\n%s", b)
	}
}

// The banner and the panel of one page say the same, also while an agent's
// poll changes the answer: each page is read while a poll comes in, of an
// agent with the problem and of one without it in turn.
func TestBannerAndPanelAgree(t *testing.T) {
	for _, path := range []string{"/settings/updates", "/platform"} {
		t.Run(path, func(t *testing.T) {
			f := flawedFixture(t, "v0.4.5", nil, "v0.4.5")
			join, err := api.CreateJoinToken(context.Background(), f.st, f.log, fixtureOrg, "sheerglass", "")
			if err != nil {
				t.Fatal(err)
			}
			resp, err := api.NewClient(f.hs.URL, "").Register(context.Background(), join, api.NodeInfo{Name: "nas", Arch: "amd64", CPUs: 4, MemoryMB: 8192}, "")
			if err != nil {
				t.Fatal(err)
			}
			round := func(version string) (banner bool) {
				ctx, cancel := context.WithCancel(context.Background())
				req, err := http.NewRequestWithContext(ctx, "GET", f.hs.URL+"/v1/nodes/"+resp.NodeID+"/assignment?version="+version, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+resp.NodeToken)
				polled := make(chan struct{})
				defer func() { cancel(); <-polled }()
				go func() {
					defer close(polled)
					if res, err := http.DefaultClient.Do(req); err == nil {
						res.Body.Close()
					}
				}()
				b := html.UnescapeString(f.page(t, path))
				banner = strings.Contains(b, bannerTag)
				if panel := strings.Contains(b, "Node nas: its agent runs v0.4.4"); banner != panel {
					t.Fatalf("one page: the banner names a problem: %v, the panel: %v", banner, panel)
				}
				return banner
			}
			rounds, with, without := 0, false, false
			testwait.For(t, "a page with the problem and one without it", func() bool {
				for range 20 {
					for _, v := range []string{"v0.4.4", "v0.4.5"} {
						if round(v) {
							with = true
						} else {
							without = true
						}
					}
				}
				rounds++
				return rounds >= 2 && with && without
			})
		})
	}
}

func TestUpdatesPageSaysAPause(t *testing.T) {
	v := updateView(&api.UpdateInfo{Running: "v0.4.0", AutoPatch: true, AutoPatchPaused: "Paused: run `sudo rm x`."}, true)
	if v.AutoPaused != "Paused: run sudo rm x." {
		t.Errorf("paused: %q", v.AutoPaused)
	}
}
