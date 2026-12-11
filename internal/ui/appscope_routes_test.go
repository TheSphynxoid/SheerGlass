package ui

import (
	"context"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// uiAppCase is how TestAppScopedMemberUIRoutesHideOtherApps reaches a UI
// route with an app: in its path ({app}), its query (?app=) or its form
// (app=). noApp names why a route takes no app at all.
type uiAppCase struct {
	in    string // "path", "query" or "form"
	noApp string
}

// The UI twin of the API's TestAppScopedMemberSeesOnlyItsApp: for a member
// bound deployer on x alone, every UI route that names an app answers y
// exactly as it answers an app that does not exist, status and body (with
// the name swapped). Whether x itself is served is Task 19's (app pages
// still need organisation reads). Every route of the UI's table has a
// case, and every case a route.
func TestAppScopedMemberUIRoutesHideOtherApps(t *testing.T) {
	f := newSecretsFixtureUI(t, nil)
	overviewNode(t, f)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceUI)
	for _, app := range []string{"x", "y"} {
		if _, err := f.svc.Deploy(ctx, owner, app, api.DeployRequest{
			Spec: "name: " + app + "\nservices:\n  site:\n    image: nginx:1.27\n"}); err != nil {
			t.Fatal(err)
		}
	}
	all := allApps(f.st, fixtureOrg)
	var xID string
	apps, err := all.Apps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.Name == "x" {
			xID = a.ID
		}
	}
	if xID == "" {
		t.Fatal("no x app row")
	}
	dee := f.account(t, "dee", api.RoleDeployer)
	if err := all.SetBindings(ctx, dee.ID, []store.RoleBinding{{RoleID: string(api.RoleDeployer),
		ScopeKind: store.ScopeKindApp, ScopeID: xID}}); err != nil {
		t.Fatal(err)
	}
	client := f.signInAs(t, dee)

	path, query, form := uiAppCase{in: "path"}, uiAppCase{in: "query"}, uiAppCase{in: "form"}
	public := uiAppCase{noApp: "before sign-in: no session, no app"}
	session := uiAppCase{noApp: "the session or account itself"}
	member := uiAppCase{noApp: "a member's own credentials, agents or approvals: no app in the request"}
	org := uiAppCase{noApp: "an organisation page or action: no app in the request"}
	list := uiAppCase{noApp: "a list, filtered to the member's apps"}
	platform := uiAppCase{noApp: "an operator's platform page"}
	cases := map[string]uiAppCase{
		"GET /sign-in": public, "POST /sign-in": public, "GET /invite": public, "GET /invite/{code}": public,
		"POST /invite": public, "GET /enrol": public, "POST /enrol": public,
		"POST /org/switch": session, "POST /org/leave": session, "GET /account": session, "POST /invite/join": session,
		"POST /orgs":                org,
		"POST /account/totp/rotate": session, "POST /account/totp/rotate/confirm": session,
		"POST /sign-out": session, "POST /sign-out-everywhere": session,
		"GET /members": org, "POST /members/invite": org, "POST /members/{account}/role": org,
		"POST /members/{account}/remove": org,
		"GET /tokens":                    member, "POST /tokens": member, "POST /tokens/{id}/revoke": member, "POST /grants/{id}/revoke": member,
		"GET /device": member, "POST /device": member, "GET /oauth/authorize": member, "POST /oauth/authorize": member,
		"GET /approvals": member, "GET /approvals/{id}": member, "POST /approvals/reauth": member,
		"POST /approvals/{id}/approve": member, "POST /approvals/{id}/deny": member, "POST /approvals/{id}/fill": member,
		"GET /platform": platform, "GET /platform/orgs": platform, "GET /platform/orgs/{slug}": platform,
		"GET /platform/accounts": platform, "GET /platform/audit": platform, "POST /platform/invites": platform,
		"POST /platform/accounts/{account}/operator": platform, "POST /platform/accounts/{account}/unlock": platform,
		"POST /platform/accounts/{account}/reset-totp": platform,
		"GET /{$}": list, "GET /events/overview": list, "GET /apps": list, "GET /audit": list, "GET /backups": list,
		"GET /secrets":    list,
		"GET /apps/{app}": path, "GET /apps/{app}/deployments": path, "GET /apps/{app}/domains": path,
		"GET /apps/{app}/env": path, "GET /apps/{app}/resources": path, "GET /apps/{app}/backups": path,
		"GET /apps/{app}/logs": path, "GET /apps/{app}/settings": path, "GET /apps/{app}/audit": path,
		"GET /apps/{app}/runs": path, "GET /apps/{app}/runs/{id}": path, "GET /apps/{app}/runs/{id}/output": path,
		"GET /apps/{app}/events": path, "GET /apps/{app}/logs/stream": path, "GET /apps/{app}/metrics.json": path,
		"GET /logs": query, "GET /logs/stream": query, "GET /logs/metrics.json": query,
		"POST /apps/{app}/env": path, "POST /apps/{app}/env/reset": path, "POST /apps/{app}/secrets": path,
		"POST /apps/{app}/backups/run": path, "POST /apps/{app}/backups/check": path,
		"POST /apps/{app}/redeploy/preview": path, "POST /apps/{app}/redeploy": path,
		"POST /apps/{app}/domains/preview": path, "POST /apps/{app}/domains": path, "POST /apps/{app}/domains/reset": path,
		"POST /apps/{app}/jobs/{job}/run": path, "POST /apps/{app}/runs/{id}/stop": path,
		"POST /checklist/{item}/dismiss": org, "POST /checklist/{item}/restore": org, "POST /recovery-key/confirm": org,
		"GET /nodes": org, "POST /nodes/join-token": org,
		"POST /backups/run": form, "POST /backups/check": form,
		"GET /dns": org, "POST /dns/delete": org,
		"POST /secrets/{app}": path,
		"GET /settings":       org, "GET /settings/updates": org, "GET /settings/updates/status": org,
		"POST /settings/updates": org, "GET /settings/{group}": org, "POST /settings/{group}/preview": org,
		"POST /settings/{group}": org,
	}
	var patterns []string
	for _, rt := range routes {
		p := rt.Method + " " + rt.Pattern
		patterns = append(patterns, p)
		if _, ok := cases[p]; !ok {
			t.Errorf("%s: no case", p)
		}
	}
	for p := range cases {
		if !slices.Contains(patterns, p) {
			t.Errorf("case %s: no such route", p)
		}
	}

	vars := map[string]string{"id": "rn-0123456789", "job": "nightly"}
	call := func(pattern string, c uiAppCase, app string) (int, string) {
		t.Helper()
		method, p, _ := strings.Cut(pattern, " ")
		for {
			i := strings.Index(p, "{")
			if i < 0 {
				break
			}
			j := strings.Index(p[i:], "}") + i
			v := vars[p[i+1:j]]
			if p[i+1:j] == "app" {
				v = app
			}
			p = p[:i] + v + p[j+1:]
		}
		vals := url.Values{"name": {"KEY"}, "value": {"v1"}, "resource": {"site"}, "host": {"new.example.net"}}
		if c.in == "query" {
			p += "?app=" + url.QueryEscape(app)
		}
		if c.in == "form" {
			vals.Set("app", app)
		}
		var res *http.Response
		if method == http.MethodGet {
			res = f.get(t, client, p, nil)
		} else {
			vals.Set("csrf", f.csrf())
			res = f.postForm(t, client, p, f.origin(), vals, nil)
		}
		b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		return res.StatusCode, string(b)
	}
	const unknownApp = "nosuchapp"
	for _, pattern := range slices.Sorted(maps.Keys(cases)) {
		cs := cases[pattern]
		if cs.in == "" {
			if cs.noApp == "" {
				t.Errorf("%s: names no app, with no reason", pattern)
			}
			continue
		}
		ucode, ubody := call(pattern, cs, unknownApp)
		ycode, ybody := call(pattern, cs, "y")
		if want := strings.ReplaceAll(ubody, unknownApp, "y"); ycode != ucode || ybody != want {
			t.Errorf("%s on y = %d %q, want %d %q as for an unknown app", pattern, ycode, ybody, ucode, want)
		}
		if ucode < 400 {
			t.Errorf("%s on an unknown app = %d %q, want a refusal", pattern, ucode, ubody)
		}
		if cs.in == "path" && (ucode != http.StatusNotFound || !strings.Contains(ubody, `app "`+unknownApp+`" not found`)) {
			t.Errorf("%s on an unknown app = %d %q, want 404 app not found", pattern, ucode, ubody)
		}
	}
}
