package ui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// putUIGrant gives account a grant in the fixture's organisation, with an
// agent access token on it.
func putUIGrant(t *testing.T, f *uiFixture, id, account string, scopes []string) {
	t.Helper()
	ctx := context.Background()
	if err := f.st.PutOAuthClient(ctx, store.OAuthClient{ID: "client-1", Name: "Claude Code"}); err != nil && !strings.Contains(err.Error(), "exists") {
		t.Fatal(err)
	}
	if err := allApps(f.st, fixtureOrg).PutGrant(ctx, store.AgentGrant{ID: id, OrgID: fixtureOrg, AccountID: account, ClientID: "client-1",
		Scopes: scopes, ExpiresAt: time.Now().Add(24 * time.Hour).UTC()}); err != nil {
		t.Fatal(err)
	}
	if _, err := allApps(f.st, fixtureOrg).PutAPIToken(ctx, store.APIToken{Hash: "h-" + id, OrgID: fixtureOrg, AccountID: account, Kind: "agent",
		Name: "agent:client-1", Scopes: scopes, GrantID: id, ExpiresAt: time.Now().Add(time.Hour).UTC()}); err != nil {
		t.Fatal(err)
	}
}

// The Tokens page lists agent grants (not each hourly access token): a
// member sees its own, an owner the organisation's; revoking asks for the
// box, ends the grant, and is refused for another member's grant.
func TestTokensPageShowsGrants(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	eli := f.account(t, "eli", api.RoleDeployer)
	putUIGrant(t, f, "grant-dana", dana.ID, []string{"read", "deploy"})
	putUIGrant(t, f, "grant-eli", eli.ID, []string{"read"})

	f.signIn(t)
	b := f.pageText(t, f.client, "/tokens")
	for _, want := range []string{"Agent access", "Claude Code", "grant-dana", "grant-eli", "/grants/grant-eli/revoke"} {
		if !strings.Contains(b, want) {
			t.Errorf("the owner's tokens page lacks %q", want)
		}
	}
	if strings.Contains(b, "agent:client-1") {
		t.Error("the tokens page lists an agent access token")
	}

	f.signInAs(t, eli)
	b = f.pageText(t, f.client, "/tokens")
	if !strings.Contains(b, "grant-eli") || strings.Contains(b, "grant-dana") {
		t.Errorf("eli's tokens page: its own grant only, got\n%s", b)
	}
	// Eli may not revoke dana's: not found, and the grant stays.
	res := f.post(t, "/grants/grant-dana/revoke", url.Values{"confirm": {"yes"}})
	if res.StatusCode == http.StatusSeeOther {
		t.Errorf("eli revoking dana's grant: %d", res.StatusCode)
	}
	if _, err := f.st.Grant(context.Background(), "grant-dana"); err != nil {
		t.Errorf("dana's grant after eli's post: %v", err)
	}
	// Without the tick nothing changes.
	res = f.post(t, "/grants/grant-eli/revoke", nil)
	if res.StatusCode == http.StatusSeeOther {
		t.Errorf("revoke without the box ticked: %d", res.StatusCode)
	}
	if _, err := f.st.Grant(context.Background(), "grant-eli"); err != nil {
		t.Fatalf("grant after an unconfirmed revoke: %v", err)
	}
	res = f.post(t, "/grants/grant-eli/revoke", url.Values{"confirm": {"yes"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke: %d", res.StatusCode)
	}
	if _, err := f.st.Grant(context.Background(), "grant-eli"); err == nil {
		t.Error("the grant survived its revoke")
	}
}

// The Tokens page makes a token limited to the apps named in its form and
// lists each token's and grant's apps; an app the session does not reach
// is refused as an unknown one.
func TestTokensPageAppLimit(t *testing.T) {
	f := newUIFixture(t)
	ctx := context.Background()
	all := allApps(f.st, fixtureOrg)
	for _, n := range []string{"shop", "blog"} {
		if _, err := all.EnsureApp(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "grant-dana", dana.ID, []string{"read"})
	f.signIn(t)
	res := f.post(t, "/tokens", url.Values{"name": {"ci-shop"}, "scope": {"read", "deploy"}, "apps": {"shop, blog"}, "expires": {"0"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("create a token for shop and blog: %d", res.StatusCode)
	}
	ts, err := f.svc.Tokens(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range ts {
		if v.Name == "ci-shop" {
			found = true
			if strings.Join(v.Apps, ",") != "blog,shop" {
				t.Errorf("ci-shop apps = %v, want blog and shop", v.Apps)
			}
		}
	}
	if !found {
		t.Fatal("no ci-shop token")
	}
	b := f.pageText(t, f.client, "/tokens")
	for _, want := range []string{"blog, shop", "every app"} {
		if !strings.Contains(b, want) {
			t.Errorf("the tokens page lacks %q", want)
		}
	}
	if res := f.post(t, "/tokens", url.Values{"name": {"ci-nosuch"}, "scope": {"read"}, "apps": {"nosuch"}, "expires": {"0"}}); res.StatusCode != http.StatusNotFound {
		t.Errorf("a token for an unknown app: %d, want 404", res.StatusCode)
	}
}

// A member whose roles are on apps alone (dee, a deployer on shop) is
// offered on the Tokens page the scopes its role holds there (read and
// deploy, never write or admin), with its apps named; a token made with no
// app named is limited to shop, as `tokens create --app shop` would make
// it. A scope beyond the role is refused.
func TestTokensPageAppScopedMember(t *testing.T) {
	f, _, c := appScopedUI(t)
	ctx := context.Background()
	res := f.get(t, c, "/tokens", nil)
	page := body(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /tokens: %d", res.StatusCode)
	}
	for _, want := range []string{`name="scope" value="read"`, `name="scope" value="deploy"`, `name="apps" value="shop"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the tokens page lacks %q", want)
		}
	}
	for _, not := range []string{`value="write"`, `value="secrets"`, `value="admin"`, "galerie"} {
		if strings.Contains(page, not) {
			t.Errorf("the tokens page offers or names %q", not)
		}
	}
	res = f.post(t, "/tokens", url.Values{"name": {"ci-dee"}, "scope": {"read", "deploy"}, "expires": {"0"}})
	page = body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(page, "ci-dee created") {
		t.Fatalf("create a token as dee: %d", res.StatusCode)
	}
	ts, err := f.svc.Tokens(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	var made *api.TokenView
	for i := range ts {
		if ts[i].Name == "ci-dee" {
			made = &ts[i]
		}
	}
	if made == nil || strings.Join(made.Apps, ",") != "shop" || strings.Join(made.Scopes, ",") != "read,deploy" {
		t.Fatalf("dee's token = %+v, want read and deploy limited to shop", made)
	}
	if res := f.post(t, "/tokens", url.Values{"name": {"ci-dee-write"}, "scope": {"write"}, "expires": {"0"}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("a write token for dee: %d, want 403", res.StatusCode)
	}
}

// The new-token dialog ticks apps one box each: the form posts apps
// repeated, and the token is limited to every one ticked. The dialog lists
// the apps the session reaches, as the Members page lists them.
func TestTokensPageAppsTicked(t *testing.T) {
	f := newSecretsFixture(t) // galerie deployed
	ctx := context.Background()
	if _, err := allApps(f.st, fixtureOrg).EnsureApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	page := getPage(t, f, "/tokens")
	if !strings.Contains(page, `name="apps" value="galerie"`) {
		t.Error("the new-token dialog has no box for galerie")
	}
	res := f.post(t, "/tokens", url.Values{"name": {"ci-ticked"}, "scope": {"read"}, "apps": {"galerie", "shop"}, "expires": {"0"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(body(t, res), "ci-ticked created") {
		t.Fatalf("create a token with two apps ticked: %d", res.StatusCode)
	}
	ts, err := f.svc.Tokens(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range ts {
		if v.Name == "ci-ticked" {
			if strings.Join(v.Apps, ",") != "galerie,shop" {
				t.Errorf("ci-ticked apps = %v, want galerie and shop", v.Apps)
			}
			return
		}
	}
	t.Fatal("no ci-ticked token")
}

// The agent table shows each access's label, mode and auto entries; an
// access the upgrade made careful is marked until its person switches it,
// and Switch to careful lowers an auto access at once.
func TestTokensPageShowsModeAndLowers(t *testing.T) {
	f := newUIFixture(t)
	ctx := context.Background()
	dana := f.defaultAccount(t)
	if err := f.st.PutOAuthClient(ctx, store.OAuthClient{ID: "client-1", Name: "Claude Code"}); err != nil {
		t.Fatal(err)
	}
	all := allApps(f.st, fixtureOrg)
	if err := all.PutGrant(ctx, store.AgentGrant{ID: "grant-auto", OrgID: fixtureOrg, AccountID: dana.ID, ClientID: "client-1",
		Scopes: []string{"deploy"}, Label: "laptop", Mode: store.ModeAuto, AutoActions: []string{"restart"},
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := all.PutGrant(ctx, store.AgentGrant{ID: "grant-old", OrgID: fixtureOrg, AccountID: dana.ID, ClientID: "client-1",
		Scopes: []string{"read"}, Label: "server", Mode: store.ModeCareful, SetByUpgrade: true,
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC()}); err != nil {
		t.Fatal(err)
	}
	const marker = "careful, set by the upgrade: approve the agent again to clear this"
	f.signIn(t)
	b := f.pageText(t, f.client, "/tokens")
	if strings.Contains(b, "choose auto") {
		t.Error("the marker offers auto, which no consent grants in this release")
	}
	for _, want := range []string{"laptop", "server", "auto", "restart", marker, "/grants/grant-auto/mode", "Switch to careful"} {
		if !strings.Contains(b, want) {
			t.Errorf("the tokens page lacks %q", want)
		}
	}
	if strings.Contains(b, "/grants/grant-old/mode") {
		t.Error("a careful access offers Switch to careful")
	}
	// Switching the marked one to careful clears the marker.
	res := f.post(t, "/grants/grant-old/mode", url.Values{"mode": {"careful"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("switch the marked access: %d", res.StatusCode)
	}
	if b := f.pageText(t, f.client, "/tokens"); strings.Contains(b, marker) {
		t.Error("the marker survived Switch to careful")
	}
	res = f.post(t, "/grants/grant-auto/mode", url.Values{"mode": {"careful"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("switch to careful: %d", res.StatusCode)
	}
	g, err := f.st.Grant(ctx, "grant-auto")
	if err != nil || g.Mode != store.ModeCareful || len(g.AutoActions) != 0 {
		t.Errorf("after Switch to careful: %+v, %v", g, err)
	}
	// Asking for more is refused, and nothing changes.
	res = f.post(t, "/grants/grant-auto/mode", url.Values{"mode": {"auto"}})
	if res.StatusCode == http.StatusSeeOther {
		t.Errorf("raising the mode from the page: %d", res.StatusCode)
	}
	if g, _ := f.st.Grant(ctx, "grant-auto"); g.Mode != store.ModeCareful {
		t.Errorf("mode after a refused raise: %s", g.Mode)
	}
}

// TestAgentTokenFormShowsTokenOnce makes a pasted agent token from the
// Tokens page: the token shows once, on the answer, and the access is
// listed under Agent access in careful mode.
func TestAgentTokenFormShowsTokenOnce(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	page := f.pageText(t, f.client, "/tokens")
	for _, want := range []string{`action="/tokens/agent"`, "Agent token", "8 hours", pages.PersonalTokenLine} {
		if !strings.Contains(page, want) {
			t.Errorf("the tokens page lacks %q", want)
		}
	}
	res := f.post(t, "/tokens/agent", url.Values{"label": {"ci-runner"}, "scope": {"read"}, "lifetime": {"8h"}})
	b := body(t, res)
	m := tokenRE.FindStringSubmatch(b)
	if res.StatusCode != http.StatusOK || m == nil || !strings.HasPrefix(m[1], "sga_") || !strings.Contains(b, "not shown again") {
		t.Fatalf("create agent token: status %d", res.StatusCode)
	}
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	list := f.pageText(t, f.client, "/tokens")
	if strings.Contains(list, m[1]) {
		t.Error("the agent token is shown again")
	}
	if !strings.Contains(list, "<b>ci-runner</b>") || !strings.Contains(list, "careful") {
		t.Error("the agent access is not listed in careful mode")
	}
	// A lifetime the form does not offer is refused.
	if res := f.post(t, "/tokens/agent", url.Values{"label": {"x"}, "scope": {"read"}, "lifetime": {"9999h"}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("an unoffered lifetime: %d, want 400", res.StatusCode)
	}
}
