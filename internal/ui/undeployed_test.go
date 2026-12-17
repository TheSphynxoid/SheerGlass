package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// rowOf is the table row of page whose first cell names app, "" for none.
func rowOf(page, app string) string {
	for _, r := range regexp.MustCompile(`(?s)<tr>.*?</tr>`).FindAllString(page, -1) {
		if strings.Contains(r, "<td><b>"+app+"</b></td>") {
			return r
		}
	}
	return ""
}

// An app that was never deployed is in the lists among the others, Not
// deployed and without figures, and every one of its pages opens.
func TestUndeployedAppPages(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	if _, err := f.svc.SetSecret(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), "shop", "API_KEY", "sh0p-v4lue-0001"); err != nil {
		t.Fatal(err)
	}
	if _, err := allApps(f.st, fixtureOrg).EnsureApp(ctx, "bare"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/apps"} {
		page := getPage(t, f, path)
		row := rowOf(page, "shop")
		if !strings.Contains(row, ">Not deployed<") || !strings.Contains(row, "badge-neutral") || !strings.Contains(row, `href="/apps/shop"`) {
			t.Errorf("%s: shop's row = %q", path, row)
		}
		if regexp.MustCompile(`>\s*0[^<]*<|never`).MatchString(row) {
			t.Errorf("%s: shop has figures: %s", path, row)
		}
		// Also one without a secret, which keeps its name until it is removed.
		if row := rowOf(page, "bare"); !strings.Contains(row, ">Not deployed<") {
			t.Errorf("%s: the row of an app without secrets = %q", path, row)
		}
		if strings.Index(page, "<td><b>galerie</b>") > strings.Index(page, "<td><b>shop</b>") {
			t.Errorf("%s: the apps are not in order", path)
		}
	}
	for path, want := range map[string][]string{
		"": {"Not deployed", "sheerglass deploy", "name: shop", `href="/apps/shop/env"`}, "/env": {"API_KEY", "Rotate", `action="/apps/shop/secrets"`},
		"/settings": {"People with access", "first deploy"}, "/audit": {"secret.set"},
		"/deployments": {"deployed first"}, "/domains": {"deployed first"}, "/resources": {"deployed first"}, "/backups": {"deployed first"},
		"/runs": {"deployed first"}, "/logs": {"deployed first"},
	} {
		res := f.get(t, f.client, "/apps/shop"+path, nil)
		page := body(t, res)
		if res.StatusCode != http.StatusOK {
			t.Errorf("/apps/shop%s: %d", path, res.StatusCode)
		}
		for _, w := range want {
			if !strings.Contains(page, w) {
				t.Errorf("/apps/shop%s lacks %q", path, w)
			}
		}
		for _, nope := range []string{`href="/apps/shop/deployments"`, `href="/apps/shop/logs"`, "/redeploy", "spec v0", "app-run", "app-move", "banner-err"} {
			if strings.Contains(page, nope) {
				t.Errorf("/apps/shop%s has %q", path, nope)
			}
		}
	}
	// Who may move a deployed app is not offered to move this one.
	if _, err := f.svc.CreateOrg(ctx, apiActor(f.uiFixture, f.dana), "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	if page := getPage(t, f, "/apps/galerie"); !strings.Contains(page, `id="app-move"`) {
		t.Error("a deployed app cannot be moved: the test shows nothing")
	}
	if page := getPage(t, f, "/apps/shop"); strings.Contains(page, `id="app-move"`) || !strings.Contains(page, `id="app-rename"`) {
		t.Error("shop offers a move, or no rename")
	}
	// Its secrets are set on its page, as any app's.
	res, b := f.hxPost(t, "/apps/shop/secrets", url.Values{"name": {"SECOND"}, "value": {"sh0p-v4lue-0002"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "SECOND") || strings.Contains(b, "sh0p-v4lue") {
		t.Errorf("set: %d %s", res.StatusCode, b)
	}
	// The logs page offers it no logs, and leads to its own.
	if page := getPage(t, f, "/logs"); strings.Contains(page, `value="shop"`) {
		t.Error("/logs offers shop")
	}
	if res := f.get(t, f.client, "/logs?app=shop", nil); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/apps/shop/logs" {
		t.Errorf("/logs?app=shop: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

// A member of one app sees a not deployed one only if it is theirs.
func TestUndeployedAppScopedUI(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	for _, app := range []string{"shop", "blog"} {
		if _, err := f.svc.SetSecret(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), app, "API_KEY", "v4lue-0001"); err != nil {
			t.Fatal(err)
		}
	}
	all := allApps(f.st, fixtureOrg)
	id, err := all.AppIDByName(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	dee := f.account(t, "dee", api.RoleDeployer)
	if err := all.SetBindings(ctx, dee.ID, []store.RoleBinding{{RoleID: string(api.RoleDeployer), ScopeKind: store.ScopeKindApp, ScopeID: id}}); err != nil {
		t.Fatal(err)
	}
	c := f.signInAs(t, dee)
	for _, path := range []string{"/", "/apps", "/apps/shop", "/apps/shop/env", "/apps/shop/settings"} {
		res := f.get(t, c, path, nil)
		page := body(t, res)
		if res.StatusCode != http.StatusOK || !strings.Contains(page, "shop") {
			t.Errorf("%s: %d", path, res.StatusCode)
		}
		if strings.Contains(page, "blog") || strings.Contains(page, "galerie") || strings.Contains(page, `href="/secrets"`) || strings.Contains(page, `id="new-app"`) {
			t.Errorf("%s shows another app, Secrets or New app", path)
		}
	}
	other, unknown := f.get(t, c, "/apps/blog", nil), f.get(t, c, "/apps/nosuch", nil)
	if a, b := body(t, other), body(t, unknown); other.StatusCode != http.StatusNotFound || strings.ReplaceAll(a, "blog", "nosuch") != b {
		t.Errorf("/apps/blog: %d %q, an unknown app %q", other.StatusCode, a, b)
	}
	if res := f.get(t, c, "/secrets", nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("/secrets: %d, want 403", res.StatusCode)
	}
}

// An app that was never deployed can be removed on every one of its pages.
// The question says how many secrets go with it and needs its tick.
func TestRemoveAppUI(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceUI)
	for _, name := range []string{"API_KEY", "SECOND"} {
		if _, err := f.svc.SetSecret(ctx, owner, "shpo", name, "v4lue-0001"); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"", "/settings"} {
		if page := getPage(t, f, "/apps/shpo"+path); !strings.Contains(page, `hx-get="/apps/shpo/remove"`) {
			t.Errorf("/apps/shpo%s has no Remove", path)
		}
	}
	if page := getPage(t, f, "/apps/galerie"); strings.Contains(page, "/remove") {
		t.Error("a deployed app has Remove")
	}
	res, d := f.hxGet(t, "/apps/shpo/remove")
	if res.StatusCode != http.StatusOK || strings.Contains(d, "<html") || strings.Contains(d, "v4lue") {
		t.Fatalf("the question: %d %s", res.StatusCode, d)
	}
	for _, want := range []string{"2 secrets go with it", "API_KEY", "SECOND", "audit log stays", "btn-danger"} {
		if !strings.Contains(d, want) {
			t.Errorf("the question lacks %q: %s", want, d)
		}
	}
	// Many of them are folded, all there: what comes after stays in sight.
	for i := range 6 {
		if _, err := f.svc.SetSecret(ctx, owner, "many", fmt.Sprintf("KEY_%d", i), "v4lue-0001"); err != nil {
			t.Fatal(err)
		}
	}
	if _, d := f.hxGet(t, "/apps/many/remove"); strings.Count(d, "<li><code>KEY_") != 6 || !strings.Contains(d, "<summary>1 more</summary><ul class=\"changes\"><li><code>KEY_5</code>") {
		t.Errorf("the question with many secrets: %s", d)
	}
	if page := getPage(t, f, "/apps/shpo/remove"); !strings.Contains(page, "<html") || !strings.Contains(page, `<dialog id="app-remove"`) {
		t.Error("the page without scripts doesn't show the question")
	}
	plan := regexp.MustCompile(`name="plan" value="([^"]+)"`).FindStringSubmatch(d)[1]
	for what, form := range map[string]url.Values{"no tick": {"plan": {plan}}, "another plan": {"plan": {"sha256:x"}, "confirm": {"yes"}}} {
		res, b := f.hxPost(t, "/apps/shpo/remove", form)
		if res.StatusCode < 400 || res.StatusCode >= 500 || res.Header.Get("HX-Retarget") != "#app-remove-notice" {
			t.Errorf("%s: %d %s", what, res.StatusCode, b)
		}
	}
	if res := f.post(t, "/apps/shpo/remove", url.Values{"plan": {plan}, "confirm": {"yes"}}); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/apps?removed=shpo" {
		t.Errorf("the removal: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if page := getPage(t, f, "/apps"); strings.Contains(page, "shpo") {
		t.Error("still listed")
	}
	if page := getPage(t, f, "/apps?removed=shpo"); !strings.Contains(page, "shpo was removed.") {
		t.Error("the apps don't say that it was removed")
	}
	for _, not := range []string{"galerie", "<b>x", "Not+an+app"} {
		if page := getPage(t, f, "/apps?removed="+not); strings.Contains(page, "was removed") {
			t.Errorf("?removed=%s says that something was removed", not)
		}
	}
	if res := f.get(t, f.client, "/apps/shpo", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("its page: %d", res.StatusCode)
	}
	// A deployed one is refused, in words.
	res, b := f.hxGet(t, "/apps/galerie/remove")
	if res.StatusCode != http.StatusConflict || !strings.Contains(b, "was deployed") {
		t.Errorf("galerie: %d %s", res.StatusCode, b)
	}
}

// The Overview is drawn again every few seconds for each person who has it
// open: it reads the apps once, with Status, and asks only for the names of
// the others. Apps reads every app's spec and deployment again.
func TestOverviewReadsTheAppsOnce(t *testing.T) {
	files := parsePackage(t, ".")
	if calls, found := callsMethod(files, "UI", "overviewBody", "Status"); !found || !calls {
		t.Fatal("overviewBody does not read Status: the test looks at nothing")
	}
	if calls, _ := callsMethod(files, "UI", "overviewBody", "Apps"); calls {
		t.Error("overviewBody calls Apps besides Status")
	}
}
