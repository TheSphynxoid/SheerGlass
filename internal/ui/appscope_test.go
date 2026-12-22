package ui

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// appScopedUI is the secrets fixture with shop deployed beside galerie,
// ann, an organisation admin, and dee, a deployer on shop alone, signed
// in.
func appScopedUI(t *testing.T) (*secretsFixture, *testAccount, *http.Client) {
	t.Helper()
	f := newSecretsFixture(t)
	overviewNode(t, f)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceUI)
	if _, err := f.svc.Deploy(ctx, owner, "shop", api.DeployRequest{
		Spec: "name: shop\nservices:\n  site:\n    image: nginx:1.27\n"}); err != nil {
		t.Fatal(err)
	}
	all := allApps(f.st, fixtureOrg)
	apps, err := all.Apps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var shop string
	for _, a := range apps {
		if a.Name == "shop" {
			shop = a.ID
		}
	}
	f.account(t, "ann", api.RoleAdmin) // another member, whom dee never sees
	dee := f.account(t, "dee", api.RoleDeployer)
	if err := all.SetBindings(ctx, dee.ID, []store.RoleBinding{{RoleID: string(api.RoleDeployer),
		ScopeKind: store.ScopeKindApp, ScopeID: shop}}); err != nil {
		t.Fatal(err)
	}
	return f, dee, f.signInAs(t, dee)
}

// navLinks are the main sidebar's links of a page.
var navLinkRE = regexp.MustCompile(`<a class="nav-item" href="([^"]+)"`)

// The UI counterpart of the API's TestAppScopedMemberSeesOnlyItsApp, over
// every GET route (a GET route without a case fails; the actions are
// TestAppScopedMemberUIRoutesHideOtherApps's): for dee, a deployer on shop
// alone, the pages dee may open are served and name no other app (galerie)
// and no organisation state (the update notice, the node, the checklist's
// setup items, the self backup's schedule); shop's pages are served and
// galerie's answer 404; the organisation's pages are refused; the sidebar
// has only Apps, Notifications, Tokens and Approvals.
func TestAppScopedMemberSeesOnlyItsAppUI(t *testing.T) {
	f, _, c := appScopedUI(t)
	const (
		served  = "served" // 200, nothing of galerie or of the organisation
		appPage = "app"    // shop's: 200; galerie's: 404 as an unknown app's
		org     = "org"    // 403
		hidden  = "hidden" // 404: the operator's, or the public entry's alone
		skip    = "skip"   // why is in the comment
		public  = "public" // no session
	)
	cases := map[string]string{
		"GET /sign-in": public, "GET /invite": public, "GET /invite/{code}": public, "GET /enrol": public,
		"GET /account": served, "GET /tokens": served, "GET /approvals": served, "GET /notify": served, "GET /notifications": served, "GET /notifications/unread": served,
		"GET /account/email/verify": served,
		// A hold's page needs a hold; TestApprovalsShowTheHoldsApp.
		"GET /approvals/{id}": skip,
		"GET /device":         hidden, "GET /oauth/authorize": hidden,
		"GET /platform": hidden, "GET /platform/orgs": hidden, "GET /platform/orgs/{slug}": hidden,
		"GET /platform/accounts": hidden, "GET /platform/audit": hidden,
		"GET /platform/nodes": hidden, "GET /platform/nodes/{node}": hidden, "GET /platform/hosts": hidden, "GET /platform/notify": hidden, "GET /platform/cleanup": hidden, "GET /platform/encryption": hidden,
		"GET /{$}": served, "GET /apps": served, "GET /audit": served, "GET /audit/head": org, "GET /logs": served,
		"GET /backups": served, "GET /secrets": org,
		// Streams and chart data: TestAppScopedMemberUIRoutesHideOtherApps
		// reads each for x, y and an unknown app.
		"GET /events/overview": skip, "GET /logs/stream": skip, "GET /logs/metrics.json": skip,
		"GET /apps/{app}/events": skip, "GET /apps/{app}/logs/stream": skip, "GET /apps/{app}/metrics.json": skip,
		"GET /apps/{app}/runs/{id}/output": skip,
		// A run's page needs a run; the twin test answers its 404s.
		"GET /apps/{app}/runs/{id}": skip,
		"GET /apps/{app}":           appPage, "GET /apps/{app}/deployments": appPage, "GET /apps/{app}/domains": appPage,
		"GET /apps/{app}/env": appPage, "GET /apps/{app}/resources": appPage, "GET /apps/{app}/backups": appPage,
		"GET /apps/{app}/logs": appPage, "GET /apps/{app}/settings": appPage, "GET /apps/{app}/audit": appPage,
		"GET /apps/{app}/runs": appPage,
		// A deployer may not set a secret; the twin test answers its 404s.
		"GET /apps/{app}/secrets/{name}/delete": skip, "GET /secrets/{name}/delete": org,
		// An operator's: refused for the flag, whatever the scope.
		"GET /secrets/box/{name}/delete": skip,
		// Moving or removing an app is an organisation act: refused before
		// the app is read.
		"GET /apps/{app}/remove": org,
		"GET /apps/{app}/move":   org,
		"GET /members":           org, "GET /members/invites": org, "GET /nodes": org, "GET /dns": org, "GET /settings": org,
		"GET /settings/updates": org, "GET /settings/updates/status": org, "GET /settings/updates/check": org, "GET /settings/{group}": org,
	}
	for _, rt := range routes {
		if rt.Method != http.MethodGet {
			continue
		}
		if _, ok := cases[routeKey(rt.Route)]; !ok {
			t.Errorf("%s: no case", routeKey(rt.Route))
		}
	}
	get := func(path string) (int, string) {
		t.Helper()
		res := f.get(t, c, path, nil)
		return res.StatusCode, body(t, res)
	}
	clean := func(path, b string) {
		t.Helper()
		// No other member is named (owner decision 1: no member list).
		if m := regexp.MustCompile(`\b(ann|dana)\b`).FindString(b); m != "" {
			t.Errorf("GET %s names the member %q to an app-scoped member", path, m)
		}
		for _, bad := range []string{"galerie", "data-update-notice", "Runs by itself on", "SheerGlass state", "Hash chain",
			"People with access"} {
			if strings.Contains(b, bad) {
				t.Errorf("GET %s shows %q to an app-scoped member", path, bad)
			}
		}
		if regexp.MustCompile(`<span class="crumb">[^<]*<b>`).MatchString(b) {
			t.Errorf("GET %s names the node in the breadcrumb", path)
		}
		var links []string
		for _, m := range navLinkRE.FindAllStringSubmatch(b, -1) {
			links = append(links, m[1])
		}
		if got := strings.Join(links, " "); strings.Contains(b, `aria-label="Main"`) && got != "/apps /notifications /tokens /approvals" {
			t.Errorf("GET %s: the sidebar links %q, want /apps /notifications /tokens /approvals", path, got)
		}
	}
	for pattern, want := range cases {
		_, p, _ := strings.Cut(pattern, " ")
		switch want {
		case served:
			path := samplePath(p)
			code, b := get(path)
			if code != http.StatusOK {
				t.Errorf("GET %s = %d, want 200", path, code)
				continue
			}
			clean(path, b)
		case appPage:
			path := strings.ReplaceAll(p, "{app}", "shop")
			code, b := get(path)
			if code != http.StatusOK {
				t.Errorf("GET %s = %d %.200q, want 200", path, code, b)
			} else {
				clean(path, b)
			}
			gcode, gbody := get(strings.ReplaceAll(p, "{app}", "galerie"))
			ucode, ubody := get(strings.ReplaceAll(p, "{app}", "nosuchapp"))
			if gcode != http.StatusNotFound || gcode != ucode || gbody != strings.ReplaceAll(ubody, "nosuchapp", "galerie") {
				t.Errorf("%s on galerie = %d %q, want the unknown app's %d %q", pattern, gcode, gbody, ucode, ubody)
			}
		case org:
			path := samplePath(p)
			if code, b := get(path); code != http.StatusForbidden || !strings.Contains(b, "at organisation scope") {
				t.Errorf("GET %s = %d %.200q, want 403 at organisation scope", path, code, b)
			}
		case hidden:
			if code, _ := get(samplePath(p)); code != http.StatusNotFound {
				t.Errorf("GET %s = %d, want 404", samplePath(p), code)
			}
		}
	}
	// The list of apps names shop alone.
	if _, b := get("/apps"); !strings.Contains(b, `href="/apps/shop"`) {
		t.Error("/apps does not list shop")
	}
}

// An organisation reader's app page lists who has access to the app: the
// organisation's members and the app's own; the panel is not shown to an
// app-scoped member, who sees no member list.
func TestPeopleWithAccess(t *testing.T) {
	f, _, c := appScopedUI(t)
	res := f.get(t, c, "/apps/shop/settings", nil)
	if own := body(t, res); res.StatusCode != http.StatusOK || strings.Contains(own, "People with access") || strings.Contains(own, "dee (deployer)") {
		t.Errorf("dee's own app page = %d, shows the panel: %v", res.StatusCode, strings.Contains(own, "People with access"))
	}
	f.account(t, "ada", api.RoleAdmin)
	f.signInAs(t, f.defaultAccount(t))
	b := getPage(t, f, "/apps/shop/settings")
	for _, want := range []string{"People with access", "<li>dee (deployer)</li>", "<li>dana (owner, organisation)</li>", "<li>ada (admin, organisation)</li>"} {
		if !strings.Contains(b, want) {
			t.Errorf("the owner's shop page lacks %q", want)
		}
	}
	if g := getPage(t, f, "/apps/galerie/settings"); strings.Contains(g, "dee (") {
		t.Error("galerie's page names dee, whose role is on shop")
	}
}
