package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// testAccess is account's access in org as a binding of role at
// organisation scope, narrowed by scopes when any are given: what a token
// or session of that member holds, for tests that build an Actor by hand.
func testAccess(org, account string, role Role, scopes ...string) authz.Principal {
	p := authz.Principal{Org: org, Account: account,
		Bindings: []authz.Binding{{Role: role, Scope: authz.BindingScope{Kind: authz.ScopeOrg}}}}
	if len(scopes) > 0 {
		p.Limits = []authz.Limit{{Perms: authz.ScopeSet(scopes, false)}}
	}
	return p
}

// orgSet is every permission p holds in org at organisation scope.
func orgSet(p authz.Principal, org string) authz.Set {
	var s authz.Set
	for _, perm := range authz.All() {
		if allows(p, org, perm) {
			s |= authz.SetOf(perm)
		}
	}
	return s
}

// An integration token, with write or with admin, never manages tokens:
// it sees no token but its own (it has none), cannot revoke another's,
// cannot make an integration token, cannot change a member and cannot
// invite anyone (v0.14.0's callerRole refused it a member's token's
// powers).
func TestIntegrationTokenNeverManages(t *testing.T) {
	f := newFixture(t, time.Second)
	ada := putMember(t, f.st, org, "ada", RoleOwner, false)
	adasTok := putToken(t, f.st, org, ada.ID, kindPersonal, "ada-laptop", []string{"read"}, time.Time{})
	_ = adasTok
	putMember(t, f.st, org, "vera", RoleViewer, false)
	ts, err := allApps(f.st, org).APITokens(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var adasID string
	for _, tk := range ts {
		if tk.Name == "ada-laptop" {
			adasID = tk.ID
		}
	}
	if adasID == "" {
		t.Fatal("ada's token not found")
	}
	for _, scopes := range [][]string{{"write"}, {"deploy", "write"}, {"admin"}, {"read", "deploy", "write", "secrets", "admin"}} {
		tok := putToken(t, f.st, org, "", kindIntegration, "ci-"+strings.Join(scopes, "-"), scopes, time.Time{})
		code, body := getAs(t, f, "/v1/tokens", tok)
		if code == http.StatusOK && strings.Contains(body, "ada-laptop") {
			t.Errorf("%v: GET /v1/tokens lists another's token: %s", scopes, body)
		}
		if code != http.StatusOK && code != http.StatusForbidden {
			t.Errorf("%v: GET /v1/tokens = %d %s", scopes, code, body)
		}
		if code, msg := postAs(t, f, http.MethodDelete, "/v1/tokens/"+adasID, tok, ""); code != http.StatusForbidden && code != http.StatusNotFound {
			t.Errorf("%v: DELETE another's token = %d %q, want refused", scopes, code, msg)
		}
		if code, msg := postAs(t, f, http.MethodPost, "/v1/account/org", tok, `{"org":"default"}`); code != http.StatusForbidden {
			t.Errorf("%v: POST /v1/account/org = %d %q, want 403", scopes, code, msg)
		}
		if code, msg := postAs(t, f, http.MethodPost, "/v1/tokens", tok, `{"name":"x","scopes":["read"],"integration":true}`); code != http.StatusForbidden {
			t.Errorf("%v: POST /v1/tokens integration = %d %q, want 403", scopes, code, msg)
		}
		if code, msg := postAs(t, f, http.MethodPut, "/v1/org/members/vera", tok, `{"role":"deployer"}`); code != http.StatusForbidden {
			t.Errorf("%v: PUT /v1/org/members/vera = %d %q, want 403", scopes, code, msg)
		}
		for _, role := range []string{"viewer", "deployer"} {
			if code, msg := postAs(t, f, http.MethodPost, "/v1/org/invites", tok, `{"role":"`+role+`"}`); code != http.StatusForbidden {
				t.Errorf("%v: POST /v1/org/invites %s = %d %q, want 403", scopes, role, code, msg)
			}
		}
	}
	var invites int
	if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT COUNT(*) FROM invites`).Scan(&invites); err != nil || invites != 0 {
		t.Errorf("%d invites, %v; want none", invites, err)
	}
	// ada's token is still there, vera still a viewer.
	if _, err := allApps(f.st, org).APITokenByID(context.Background(), adasID); err != nil {
		t.Errorf("ada's token: %v", err)
	}
	if got := bindingsOf(t, f.st, "vera"); !slices.Equal(got, []string{"viewer@org"}) {
		t.Errorf("vera = %v; want a viewer", got)
	}
}

// getAs sends a GET to path with tok and returns the status and body.
func getAs(t *testing.T, f *fixture, path, tok string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.http.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return res.StatusCode, b.String()
}
