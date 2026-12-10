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
