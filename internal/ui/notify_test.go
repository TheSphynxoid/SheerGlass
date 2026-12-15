package ui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The Notifications page lists a channel by its service and host, never
// its URL; a new webhook's secret is shown once, in the answer to the
// post that adds it, with a copy button, and on no page after it.
func TestNotifyPageShowsSecretOnce(t *testing.T) {
	f := newSecretsFixture(t)
	const tok = "p4ge-ch4nnel-t0ken"
	res := f.post(t, "/notify/channels", url.Values{"service": {"webhook"}, "name": {"hook"},
		"url": {"https://hooks.example.net/in/" + tok}})
	b := body(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("add = %d (Cache-Control %q): %.300s", res.StatusCode, res.Header.Get("Cache-Control"), b)
	}
	m := tokenRE.FindStringSubmatch(b)
	if m == nil || len(m[1]) != 43 {
		t.Fatalf("no secret shown once: %.500s", b)
	}
	if strings.Contains(b, tok) {
		t.Error("the answer carries the URL's token")
	}
	page := body(t, f.get(t, f.client, "/notify", nil))
	if strings.Contains(page, m[1]) || strings.Contains(page, tok) {
		t.Error("the page shows the secret or the URL again")
	}
	if !strings.Contains(page, "webhook · hooks.example.net") {
		t.Errorf("the page does not show the channel's host: %.2000s", page)
	}
	// Turning it off, then on, through the page.
	if res := f.post(t, "/notify/channels/hook", url.Values{"enabled": {"off"}}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("turn off = %d", res.StatusCode)
	}
	cs, err := f.svc.NotifyChannels(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if c.Name == "hook" && c.Enabled {
			t.Error("the channel is still on")
		}
	}
}

// An admin bound to one app (and viewer of another) sets a rule limited
// to it on the page; a rule on every app, on another app, or a channel is
// refused. The page offers no channel form, no app it does not manage,
// and no dialog to change a rule on every app.
func TestNotifyAppScopedAdminUI(t *testing.T) {
	f := newSecretsFixture(t)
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
	ids := map[string]string{}
	for _, a := range apps {
		ids[a.Name] = a.ID
	}
	eve := f.account(t, "eve", api.RoleAdmin)
	if err := all.SetBindings(ctx, eve.ID, []store.RoleBinding{
		{RoleID: string(api.RoleAdmin), ScopeKind: store.ScopeKindApp, ScopeID: ids["shop"]},
		{RoleID: string(api.RoleViewer), ScopeKind: store.ScopeKindApp, ScopeID: ids["galerie"]}}); err != nil {
		t.Fatal(err)
	}
	f.signInAs(t, eve)
	page := body(t, f.get(t, f.client, "/notify", nil))
	if strings.Contains(page, `action="/notify/channels"`) || !strings.Contains(page, `action="/notify/rules"`) {
		t.Errorf("an app's admin: the channel form shown, or the rule form not")
	}
	if strings.Contains(page, `value="galerie"`) || !strings.Contains(page, `value="shop"`) {
		t.Error("the rule form offers an app the admin does not manage, or not the one it does")
	}
	if strings.Contains(page, `action="/notify/rules/Critical%20alerts"`) {
		t.Error("the page offers to change a rule on every app")
	}
	rule := func(apps ...string) url.Values {
		return url.Values{"name": {"shop-crit"}, "severity": {"critical"}, "role": {"admin"}, "app": apps, "enabled": {"yes"}}
	}
	if res := f.post(t, "/notify/rules", rule("shop")); res.StatusCode != http.StatusSeeOther {
		t.Errorf("a rule on shop = %d: %.300s", res.StatusCode, body(t, res))
	}
	page = body(t, f.get(t, f.client, "/notify", nil))
	if !strings.Contains(page, `action="/notify/rules/shop-crit"`) {
		t.Error("the page offers no change of the admin's own rule")
	}
	for name, form := range map[string]url.Values{"every app": rule(), "galerie": rule("galerie")} {
		if res := f.post(t, "/notify/rules", form); res.StatusCode < 400 {
			t.Errorf("a rule on %s = %d", name, res.StatusCode)
		}
	}
	if res := f.post(t, "/notify/channels", url.Values{"service": {"generic"}, "name": {"x"},
		"url": {"generic://hooks.example.net/x"}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("an app's admin adds a channel = %d", res.StatusCode)
	}
	rs, err := f.svc.NotifyRules(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, r := range rs {
		if r.Name == "shop-crit" {
			found = strings.Join(r.Apps, ",") == "shop"
		}
	}
	if !found {
		t.Errorf("rules = %+v", rs)
	}
}
