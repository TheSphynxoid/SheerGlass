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
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// uiAppCase is how TestAppScopedMemberUIRoutesHideOtherApps reaches a UI
// route with an app: in its path ({app}), its query (?app=) or its form
// (app=). noApp names why a route takes no app at all.
type uiAppCase struct {
	in    string // "path", "query", "form" or "orgpath"
	noApp string
}

// The UI twin of the API's TestAppScopedMemberSeesOnlyItsApp: for a member
// bound deployer on x alone, every UI route that names an app answers y
// exactly as it answers an app that does not exist, status and body (with
// the name swapped); x, the control, is served: its answer is not the
// unknown app's, never "not found" and never the organisation-scope
// refusal, and its pages are 200. Every route of the UI's table has a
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
	// An organisation act on the app its path names (rename, move): the
	// member is refused at organisation scope before the app is looked
	// at, with one answer for x, y and an unknown app.
	orgPath := uiAppCase{in: "orgpath"}
	public := uiAppCase{noApp: "before sign-in: no session, no app"}
	session := uiAppCase{noApp: "the session or account itself"}
	member := uiAppCase{noApp: "a member's own credentials, agents or approvals: no app in the request"}
	org := uiAppCase{noApp: "an organisation page or action: no app in the request"}
	list := uiAppCase{noApp: "a list, filtered to the member's apps"}
	platform := uiAppCase{noApp: "an operator's platform page"}
	// A rule's form names its apps, but a deployer holds no notify.manage
	// anywhere: refused before an app is read. The API's
	// TestAppScopedAdminRules has an admin on one app name the other.
	rules := uiAppCase{noApp: "a rule's change needs notify.manage, which no deployer holds"}
	cases := map[string]uiAppCase{
		"GET /sign-in": public, "POST /sign-in": public, "GET /invite": public, "GET /invite/{code}": public,
		"POST /invite": public, "GET /enrol": public, "POST /enrol": public,
		"POST /org/switch": session, "POST /org/leave": session, "GET /account": session, "POST /invite/join": session,
		"POST /orgs": org, "POST /org/rename": org, "POST /org/delete": org,
		"POST /account/totp/rotate": session, "POST /account/totp/rotate/confirm": session, "POST /account/password": session,
		"POST /account/email": session, "POST /account/email/verify": session, "GET /account/email/verify": session,
		"POST /account/email/prompt/dismiss": session, "POST /theme": session,
		"POST /sign-out": session, "POST /sign-out-everywhere": session,
		"GET /members": org, "POST /members/invite": org, "POST /members/{account}/access": org,
		"GET /members/invites": org, "POST /members/invites/{id}/revoke": org,
		"POST /members/{account}/access/remove": org,
		"POST /members/{account}/remove":        org,
		"POST /nodes/{node}/approve-key":        org,
		"GET /tokens":                           member, "POST /tokens": member, "POST /tokens/{id}/revoke": member, "POST /grants/{id}/revoke": member,
		"GET /device": member, "POST /device": member, "GET /oauth/authorize": member, "POST /oauth/authorize": member,
		"GET /approvals": member, "GET /approvals/{id}": member, "POST /approvals/reauth": member,
		"POST /approvals/{id}/approve": member, "POST /approvals/{id}/deny": member, "POST /approvals/{id}/fill": member,
		"GET /platform": platform, "GET /platform/orgs": platform, "GET /platform/orgs/{slug}": platform,
		"GET /platform/accounts": platform, "GET /platform/audit": platform, "POST /platform/audit/accept": platform, "POST /platform/invites": platform,
		"POST /platform/invites/{id}/revoke":         platform,
		"POST /platform/accounts/{account}/operator": platform, "POST /platform/accounts/{account}/unlock": platform,
		"POST /platform/accounts/{account}/reset-totp": platform,
		"GET /platform/nodes":                          platform, "POST /platform/nodes/{node}/grant": platform, "POST /platform/nodes/{node}/revoke": platform,
		"GET /platform/nodes/{node}": platform,
		"GET /platform/hosts":        platform, "POST /platform/hosts": platform, "POST /platform/hosts/{host}/unassign": platform,
		"POST /platform/secrets": platform,
		"GET /platform/notify":   platform, "POST /platform/notify/channels": platform, "POST /platform/notify/channels/{name}": platform,
		"POST /platform/notify/channels/{name}/delete": platform, "POST /platform/notify/channels/{name}/test": platform,
		"POST /platform/notify/channels/{name}/secret": platform,
		"GET /platform/cleanup":                        platform, "POST /platform/cleanup/{node}": platform, "POST /platform/nodes/{node}/verifier-key": platform, "GET /platform/encryption": platform,
		"GET /{$}": list, "GET /events/overview": list, "GET /apps": list, "GET /audit": query, "GET /audit/head": org, "GET /backups": list,
		"GET /secrets":    org,
		"GET /apps/{app}": path, "GET /apps/{app}/deployments": path, "GET /apps/{app}/domains": path,
		"GET /apps/{app}/env": path, "GET /apps/{app}/resources": path, "GET /apps/{app}/backups": path,
		"GET /apps/{app}/logs": path, "GET /apps/{app}/settings": path, "GET /apps/{app}/audit": path,
		"GET /apps/{app}/runs": path, "GET /apps/{app}/runs/{id}": path, "GET /apps/{app}/runs/{id}/output": path,
		"GET /apps/{app}/events": path, "GET /apps/{app}/logs/stream": path, "GET /apps/{app}/metrics.json": path,
		"GET /logs": query, "GET /logs/stream": query, "GET /logs/metrics.json": query,
		"POST /apps/{app}/env": path, "POST /apps/{app}/env/reset": path, "POST /apps/{app}/env/confirm": path, "POST /apps/{app}/secrets": path,
		"GET /apps/{app}/secrets/{name}/delete": path, "POST /apps/{app}/secrets/{name}/delete": path,
		"GET /secrets/box/{name}/delete": org, "POST /secrets/box/{name}/delete": org,
		"GET /secrets/{name}/delete": org, "POST /secrets/{name}/delete": org,
		"POST /apps/{app}/backups/run": path, "POST /apps/{app}/backups/check": path,
		"POST /apps/{app}/redeploy/preview": path, "POST /apps/{app}/redeploy": path,
		"POST /apps/{app}/deploy": path, "POST /deploy": org, "POST /apps/{app}/runs": path,
		"POST /apps/{app}/resources/{resource}/import": path, "POST /apps/{app}/volumes/{volume}/copy": path,
		"POST /apps/{app}/secrets/{name}/show": path, "POST /apps/{app}/secrets/export": path, "POST /apps/{app}/secrets/prove": path,
		"POST /apps/{app}/resources/{resource}/query": path,
		"POST /apps/{app}/domains/preview":            path, "POST /apps/{app}/domains": path, "POST /apps/{app}/domains/reset": path,
		"POST /apps/{app}/access/preview": path, "POST /apps/{app}/access": path, "POST /apps/{app}/access/clear": path,
		"POST /apps/{app}/jobs/{job}/run": path, "POST /apps/{app}/runs/{id}/stop": path,
		"GET /apps/{app}/remove": orgPath, "POST /apps/{app}/remove": orgPath, "POST /apps/{app}/rename": orgPath, "GET /apps/{app}/move": orgPath, "POST /apps/{app}/move": orgPath,
		"POST /checklist/{item}/dismiss": org, "POST /checklist/{item}/restore": org, "POST /recovery-key/confirm": org,
		"GET /nodes": org, "POST /nodes/join-token": org,
		"POST /backups/run": form, "POST /backups/check": form, "POST /backups/secrets": org,
		"GET /dns": org, "POST /dns/delete": org,
		"POST /secrets/{app}": path,
		"GET /settings":       org, "GET /settings/updates": org, "GET /settings/updates/status": org,
		"GET /settings/updates/check": org, "POST /settings/updates/check": org,
		"POST /settings/updates": org, "GET /settings/{group}": org, "POST /settings/{group}/preview": org,
		"POST /settings/{group}": org,
		"GET /notify":            list, "POST /notify/channels": org, "POST /notify/channels/{name}": org,
		"POST /notify/channels/{name}/delete": org, "POST /notify/channels/{name}/test": org,
		"POST /notify/channels/{name}/secret": org,
		"POST /notify/rules":                  rules, "POST /notify/rules/{name}": rules, "POST /notify/rules/{name}/delete": rules,
		// The inbox: its ?app= filter answers y as an unknown app (the
		// page with the refusal); a mute names its app in its form.
		"GET /notifications/unread": session, "GET /notifications": query, "POST /notifications/read": session,
		"POST /notifications/mutes": form, "POST /notifications/mutes/{id}/delete": member,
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

	vars := map[string]string{"name": "KEY", "id": "rn-0123456789", "job": "nightly", "resource": "data", "volume": "data"}
	call := func(pattern string, c uiAppCase, app string) (int, string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, testwait.Ceiling) // a ceiling on the answer
		defer cancel()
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
		var body io.Reader
		if method != http.MethodGet {
			vals.Set("csrf", f.csrf())
			body = strings.NewReader(vals.Encode())
		}
		req, err := http.NewRequestWithContext(ctx, method, f.hs.URL+p, body)
		if err != nil {
			t.Fatal(err)
		}
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", f.origin())
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s on %s: %v", pattern, app, err)
		}
		defer res.Body.Close()
		defer time.AfterFunc(3*time.Second, cancel).Stop() // a stream is read for a while, then cut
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
		if cs.in == "orgpath" {
			xcode, xbody := call(pattern, cs, "x")
			if ucode != http.StatusForbidden || !strings.Contains(ubody, "at organisation scope") {
				t.Errorf("%s on an unknown app = %d %q, want 403 at organisation scope", pattern, ucode, ubody)
			}
			for app, got := range map[string]struct {
				code int
				body string
			}{"x": {xcode, xbody}, "y": {ycode, ybody}} {
				if want := strings.ReplaceAll(ubody, unknownApp, app); got.code != ucode || got.body != want {
					t.Errorf("%s on %s = %d %q, want %d %q as for an unknown app", pattern, app, got.code, got.body, ucode, want)
				}
			}
			continue
		}
		if want := strings.ReplaceAll(ubody, unknownApp, "y"); ycode != ucode || ybody != want {
			t.Errorf("%s on y = %d %q, want %d %q as for an unknown app", pattern, ycode, ybody, ucode, want)
		}
		// The audit page's ?app= is a filter: an app it does not reach shows
		// an empty list (as for y), not a refusal.
		if ucode < 400 && pattern != "GET /audit" {
			t.Errorf("%s on an unknown app = %d %q, want a refusal", pattern, ucode, ubody)
		}
		if cs.in == "path" && (ucode != http.StatusNotFound || !strings.Contains(ubody, `app "`+unknownApp+`" not found`)) {
			t.Errorf("%s on an unknown app = %d %q, want 404 app not found", pattern, ucode, ubody)
		}
		// The control: x is the member's own app.
		xcode, xbody := call(pattern, cs, "x")
		switch {
		case xcode == ucode && xbody == strings.ReplaceAll(ubody, unknownApp, "x"):
			t.Errorf("%s on x = %d %q, the answer of an unknown app", pattern, xcode, xbody)
		case strings.Contains(xbody, `app "x" not found`), strings.Contains(xbody, "at organisation scope"):
			t.Errorf("%s on x = %d %q, refused as outside the member's scope", pattern, xcode, xbody)
		}
		if method, p, _ := strings.Cut(pattern, " "); method == http.MethodGet && !strings.Contains(p, "{id}") && xcode != http.StatusOK &&
			!(xcode == http.StatusConflict && strings.Contains(xbody, "telemetry is off")) && // the charts' data: served, telemetry is off
			!(xcode == http.StatusForbidden && strings.Contains(xbody, "secrets.write")) { // a deployer sets and deletes no secret
			t.Errorf("%s on x = %d %.200q, want 200", pattern, xcode, xbody)
		}
	}
}
