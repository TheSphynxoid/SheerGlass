package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// switchRig has dana, an owner of the default organisation and of acme,
// signed in to the default one, and acme.
type switchRig struct {
	*fixture
	dana, acmeID string
	signin       SignInResponse
}

func newSwitchRig(t *testing.T) *switchRig {
	t.Helper()
	f := newFixture(t, time.Second)
	ctx := context.Background()
	dana := putMember(t, f.st, org, "dana", RoleOwner, false)
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, acme.ID).SetMember(ctx, dana.ID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	orgs, err := f.srv.Service().accountOrgs(ctx, dana.ID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.srv.Service().signInToken(ctx, SignInResult{AccountID: dana.ID, Orgs: orgs, pwHash: dana.Password}, "default", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	return &switchRig{fixture: f, dana: dana.ID, acmeID: acme.ID, signin: res}
}

// A person's own sign-in token is exchanged for one of another organisation
// the account belongs to, as the web UI's switcher moves its session: the old
// one is revoked, the new one ends when the old one would have, and the
// switch is audited in both organisations, without a token.
func TestSwitchOrgExchangesTheSignIn(t *testing.T) {
	r := newSwitchRig(t)
	code, _, body := r.call(t, r.signin.Token, http.MethodPost, "/v1/account/org", `{"org":"acme"}`, nil)
	if code != http.StatusOK {
		t.Fatalf("switch = %d %s", code, body)
	}
	var res SignInResponse
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatal(err)
	}
	if res.Org.Slug != "acme" || res.Token == "" || res.Token == r.signin.Token || !res.ExpiresAt.Equal(r.signin.ExpiresAt) {
		t.Errorf("answer %+v; the old one ends at %v", res, r.signin.ExpiresAt)
	}
	if code, _ := getAs(t, r.fixture, "/v1/apps", r.signin.Token); code != http.StatusUnauthorized {
		t.Errorf("the old token still works: %d", code)
	}
	if code, b := getAs(t, r.fixture, "/v1/apps", res.Token); code != http.StatusOK {
		t.Errorf("the new token: %d %s", code, b)
	}
	for _, o := range []string{org, r.acmeID} {
		es := auditOf(t, r.fixture, o, "session.switch_org")
		if len(es) != 1 {
			t.Errorf("%s: %d switch entries", o, len(es))
			continue
		}
		raw, _ := json.Marshal(es[0])
		if strings.Contains(string(raw), res.Token) || strings.Contains(string(raw), r.signin.Token) {
			t.Errorf("%s: the entry carries a token", o)
		}
	}
	// Back again: still no later end.
	code, _, body = r.call(t, res.Token, http.MethodPost, "/v1/account/org", `{"org":"default"}`, nil)
	var back SignInResponse
	if code != http.StatusOK || json.Unmarshal([]byte(body), &back) != nil || !back.ExpiresAt.Equal(r.signin.ExpiresAt) {
		t.Errorf("back = %d %s", code, body)
	}
}

// An organisation the account isn't a member of answers as one that doesn't
// exist, and nothing changes.
func TestSwitchOrgOutsideTheAccountsOrgs(t *testing.T) {
	r := newSwitchRig(t)
	if _, err := r.st.CreateOrg(context.Background(), "other", "Other"); err != nil {
		t.Fatal(err)
	}
	c1, b1 := postAs(t, r.fixture, http.MethodPost, "/v1/account/org", r.signin.Token, `{"org":"other"}`)
	c2, b2 := postAs(t, r.fixture, http.MethodPost, "/v1/account/org", r.signin.Token, `{"org":"nosuch"}`)
	if c1 != http.StatusNotFound || c1 != c2 || strings.ReplaceAll(b1, "other", "X") != strings.ReplaceAll(b2, "nosuch", "X") {
		t.Errorf("a non-member %d %s, an unknown one %d %s", c1, b1, c2, b2)
	}
	if code, _ := getAs(t, r.fixture, "/v1/apps", r.signin.Token); code != http.StatusOK {
		t.Errorf("the token was spent: %d", code)
	}
}

// Nothing but the person's own sign-in token switches: not an agent's, an
// integration token, a token made with tokens create (full or limited), nor
// one named like a sign-in.
func TestSwitchOrgOnlyForTheOwnSignIn(t *testing.T) {
	r := newSwitchRig(t)
	all := []string{"read", "deploy", "write", "secrets", "admin"}
	tokens := map[string]string{
		"an agent's":              putAgent(t, r.st, org, r.dana, all, time.Time{}).Token,
		"an integration token":    putToken(t, r.st, org, "", kindIntegration, "ci", all, time.Time{}),
		"a personal token":        putToken(t, r.st, org, r.dana, kindPersonal, "laptop", all, time.Time{}),
		"one named like a signin": putToken(t, r.st, org, r.dana, kindPersonal, "signin 2026-12-17T00:00:00Z", all, time.Now().Add(SignInTokenTTL)),
	}
	for what, tok := range tokens {
		if code, b := postAs(t, r.fixture, http.MethodPost, "/v1/account/org", tok, `{"org":"acme"}`); code != http.StatusForbidden {
			t.Errorf("%s: %d %s", what, code, b)
		}
	}
	if _, err := r.srv.Service().CreateToken(context.Background(), Actor{Org: org, Name: "dana", Account: r.dana, Source: SourceCLI, Access: testAccess(org, r.dana, RoleOwner)}, TokenRequest{Name: "signin now", Scopes: []Scope{ScopeRead}}); kindOf(err) != KindInvalid {
		t.Errorf("a token named like a sign-in: %v", err)
	}
}

// auditOf is orgID's audit entries of action.
func auditOf(t *testing.T, f *fixture, orgID, action string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, orgID), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return es
}
