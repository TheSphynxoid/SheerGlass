package ui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// publicCSRF is the CSRF token of p's public session.
func publicCSRF(t *testing.T, p *publicFixture) string {
	t.Helper()
	u, _ := url.Parse(p.pub.URL)
	for _, c := range p.client.Jar.Cookies(u) {
		if c.Name == session.PublicCookieName {
			return session.CSRFToken(c.Value, fixtureOrg)
		}
	}
	t.Fatal("no public session cookie")
	return ""
}

// TestPublicSettingsPagesShowTheOrgsOwn: on the public listener the
// Settings page (signed in as an owner who is an operator on the private
// listener) offers the organisation's own groups and settings, no server
// setting, no group of server settings and no Updates tab; a group of
// server settings answers, read or posted, as a group that does not
// exist. An organisation setting saves there; a system setting of the
// default organisation is shown read-only with the private address named,
// and its post is refused; a secret setting saves and never shows.
func TestPublicSettingsPagesShowTheOrgsOwn(t *testing.T) {
	f := newFreshFixture(t)
	p := newPublicFixtureOver(t, f.uiFixture)
	if res := p.signInPublic(t); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("public sign-in: %d", res.StatusCode)
	}
	csrf := publicCSRF(t, p)
	page := func(path string) (int, string) {
		t.Helper()
		res := p.get(t, path)
		return res.StatusCode, body(t, res)
	}
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		form.Set("csrf", csrf)
		res := p.do(t, http.MethodPost, path, p.origin(), "", form)
		return res.StatusCode, body(t, res)
	}

	code, first := page("/settings")
	if code != http.StatusOK {
		t.Fatalf("public /settings: %d", code)
	}
	all := ""
	for _, g := range settings.Groups() {
		orgKeys := false
		for _, k := range settings.GroupKeys(g) {
			if e, _ := settings.Lookup(k); e.Scope == settings.ScopeOrg {
				orgKeys = true
			}
		}
		href := `href="/settings/` + string(g) + `"`
		if strings.Contains(first, href) != orgKeys {
			t.Errorf("public tabs: %s offered %v, want %v", g, !orgKeys, orgKeys)
		}
		if !orgKeys {
			// As a group that does not exist, read or posted.
			for _, path := range []string{"/settings/" + string(g), "/settings/nope"} {
				if code, _ := page(path); code != http.StatusNotFound {
					t.Errorf("public GET %s: %d, want 404", path, code)
				}
				for _, sub := range []string{"", "/preview"} {
					if code, _ := post(path+sub, url.Values{}); code != http.StatusNotFound {
						t.Errorf("public POST %s%s: %d, want 404", path, sub, code)
					}
				}
			}
			continue
		}
		_, b := page("/settings/" + string(g))
		all += b
	}
	if strings.Contains(first, `href="/settings/updates"`) {
		t.Error("the public settings page offers the Updates tab")
	}
	for _, e := range settings.All() {
		if e.Scope == settings.ScopeServer && strings.Contains(all, `"v.`+e.Key+`"`) {
			t.Errorf("the public settings pages show the server setting %s", e.Key)
		}
	}
	for _, path := range []string{"/settings/updates", "/settings/updates/status"} {
		if code, _ := page(path); code != http.StatusNotFound {
			t.Errorf("public GET %s: %d, want 404", path, code)
		}
		if code, _ := post(path, url.Values{}); code != http.StatusNotFound {
			t.Errorf("public POST %s: %d, want 404", path, code)
		}
	}

	// An organisation setting saves.
	if code, b := post("/settings/general", url.Values{"v.domain": {"apps.example.net"}}); code != http.StatusSeeOther {
		t.Errorf("public save of domain: %d %s", code, b)
	}
	if v := settingValue(t, f, "domain"); string(v.Value) != `"apps.example.net"` {
		t.Errorf("domain after the public save = %s", v.Value)
	}
	// A secret saves, and never shows.
	const pull = "ghp-public-pull-t0ken"
	if code, b := post("/settings/general", url.Values{"v.registry.pull_token": {pull}}); code != http.StatusSeeOther || strings.Contains(b, pull) {
		t.Errorf("public save of the pull token: %d (value in the answer: %v)", code, strings.Contains(b, pull))
	}
	if v := settingValue(t, f, "registry.pull_token"); !v.Set {
		t.Error("the pull token was not saved")
	}
	if _, b := page("/settings/general"); strings.Contains(b, pull) {
		t.Error("the general settings page shows the pull token")
	}

	// A system setting of the default organisation: read-only, named as
	// an operator's on the private address; its post is refused.
	_, backups := page("/settings/backups")
	if strings.Contains(backups, `name="v.backup.schedule"`) || !strings.Contains(backups, "Only an operator can change this, on the private address.") {
		t.Error("public backups page: backup.schedule is not read-only with the private address named")
	}
	before := settingValue(t, f, "backup.schedule")
	code, b := post("/settings/backups", url.Values{"v.backup.schedule": {"0 5 * * *"}})
	if code != http.StatusForbidden || !strings.Contains(b, "system setting") {
		t.Errorf("public post of backup.schedule by an operator's account: %d", code)
	}
	if after := settingValue(t, f, "backup.schedule"); string(after.Value) != string(before.Value) {
		t.Error("a refused public save stored backup.schedule")
	}

	// The private listener still offers the server settings and the
	// Updates tab to the same account.
	priv := f.pageText(t, f.client, "/settings/ingress")
	if !strings.Contains(priv, `name="v.ingress.local_port"`) {
		t.Error("the private ingress page lost its inputs")
	}
	if _, err := f.svc.Setting(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI), "ingress.node"); err != nil {
		t.Errorf("private read of ingress.node: %v", err)
	}
}

// TestPublicCloudflarePageHasNoZonePicker: listing the registrar's zones
// is /v1/zones, a private route, so the public Cloudflare page never calls
// it, even for a session whose zones field is not locked (made so here:
// the actor keeps the operator flag the public listener would drop). The
// field is the plain JSON list there; the private page keeps its picker.
func TestPublicCloudflarePageHasNoZonePicker(t *testing.T) {
	f, reg := newZonesFixture(t)
	p := newPublicFixtureOver(t, f.uiFixture)
	inner := p.pubUI.actorOf
	p.pubUI.actorOf = func(ctx context.Context, sess session.Session) (api.Actor, error) {
		a, err := inner(ctx, sess)
		a.Operator = true
		return a, err
	}
	if res := p.signInPublic(t); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("public sign-in: %d", res.StatusCode)
	}
	res := p.get(t, "/settings/cloudflare")
	page := body(t, res)
	reg.mu.Lock()
	listed := reg.listed
	reg.mu.Unlock()
	if res.StatusCode != http.StatusOK || listed != 0 || strings.Contains(page, `name="zones.picker"`) || !strings.Contains(page, `name="v.cloudflare.zones"`) {
		t.Errorf("public Cloudflare page: %d, zones listed %d times, picker %v, JSON field %v; want 200, none, no picker, the field",
			res.StatusCode, listed, strings.Contains(page, `name="zones.picker"`), strings.Contains(page, `name="v.cloudflare.zones"`))
	}
	if priv := getPage(t, f, "/settings/cloudflare"); !strings.Contains(priv, `name="zones.picker"`) {
		t.Error("the private Cloudflare page lost its picker")
	}
}
