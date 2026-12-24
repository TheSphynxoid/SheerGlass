package api

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A token never starts with "-": invite and claim codes are typed as
// command-line arguments, where a leading dash reads as a flag. URL-safe
// base64 starts with "-" one time in 64, so 2000 draws all but surely hit
// one if newToken allowed it.
func TestNewTokenNeverStartsWithADash(t *testing.T) {
	for i := 0; i < 2000; i++ {
		tok, err := newToken()
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(tok, "-") {
			t.Fatalf("token %d starts with a dash", i)
		}
		if len(tok) != 43 {
			t.Fatalf("token length = %d, want 43", len(tok))
		}
	}
}

// putToken stores tok's hash as an api token of kind for account (""
// for none) in org with scopes and expiry.
func putToken(t *testing.T, st *store.Store, org, account, kind, name string, scopes []string, expires time.Time) string {
	t.Helper()
	tok, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	row := store.APIToken{Hash: hashToken(tok), OrgID: org, AccountID: account, Kind: kind, Name: name, Scopes: scopes, ExpiresAt: expires}
	if org == "" {
		_, err = st.PutPlatformToken(context.Background(), row)
	} else {
		_, err = allApps(st, org).PutAPIToken(context.Background(), row)
	}
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// putMember creates account name with role in org.
func putMember(t *testing.T, st *store.Store, org, name string, role Role, operator bool) store.Account {
	t.Helper()
	ctx := context.Background()
	a, err := st.CreateAccount(ctx, name, "hash", operator)
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(st, org).SetMember(ctx, a.ID, string(role), ""); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestLegacyOwnerTokenStillWorks(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	tok, err := CreateLegacyOwnerToken(ctx, f.st, f.log, org)
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.srv.Service().Authenticate(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if a.Org != org || a.Name != ActorOwner || a.Account != "" || orgSet(a.Access, org) != roleSet(RoleOwner) || !a.Operator {
		t.Errorf("actor = %+v, want owner of %s with all perms", a, org)
	}
	if o, err := f.st.Org(ctx, org); err != nil || o.ID != org || o.Prefix == "" {
		t.Errorf("org row = %+v, %v", o, err)
	}
	// The owner token still reaches owner routes.
	if _, err := f.owner.Apps(ctx); err != nil {
		t.Errorf("owner route: %v", err)
	}
}

func TestLinkedLegacyOwnerTokenTakesTheAccountsRole(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	acc := putMember(t, f.st, org, "alice", RoleDeployer, true)
	tok := putToken(t, f.st, org, acc.ID, "legacy-owner", "owner", []string{"read", "deploy", "write", "secrets", "builds", "admin"}, time.Time{})
	a, err := f.srv.Service().Authenticate(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "alice" || a.Account != acc.ID || orgSet(a.Access, org) != roleSet(RoleDeployer) || !a.Operator {
		t.Errorf("actor = %+v", a)
	}
}

func TestPersonalTokenClampedToRole(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	acc := putMember(t, f.st, org, "dee", RoleDeployer, false)
	tok := putToken(t, f.st, org, acc.ID, "personal", "laptop", []string{"admin"}, time.Time{})
	a, err := f.srv.Service().Authenticate(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if orgSet(a.Access, org) != roleSet(RoleDeployer) || a.Operator || a.Name != "dee" || a.Account != acc.ID || a.Org != org {
		t.Errorf("actor = %+v, want dee with read|deploy", a)
	}
	// A deployer reads, but may not change settings.
	if _, err := NewClient(f.http.URL, tok).Apps(ctx); err != nil {
		t.Errorf("deployer token refused a read: %v", err)
	}
	if code, msg := postAs(t, f, http.MethodPut, "/v1/settings", tok, `{}`); code != http.StatusForbidden {
		t.Errorf("deployer PUT /v1/settings = %d %q, want 403", code, msg)
	}
}

// An operator's personal token carries the operator flag only with the
// admin scope (R21); the role still clamps its org permissions.
func TestPersonalTokenOfOperatorCarriesOperator(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	acc := putMember(t, f.st, org, "op", RoleViewer, true)
	tok := putToken(t, f.st, org, acc.ID, "personal", "t", []string{"read"}, time.Time{})
	a, err := f.srv.Service().Authenticate(ctx, tok)
	if err != nil || orgSet(a.Access, org) != roleSet(RoleViewer) || a.Operator {
		t.Errorf("read-scoped: actor = %+v, %v; want read only", a, err)
	}
	tok = putToken(t, f.st, org, acc.ID, "personal", "t2", []string{"read", "admin"}, time.Time{})
	a, err = f.srv.Service().Authenticate(ctx, tok)
	if err != nil || orgSet(a.Access, org) != roleSet(RoleViewer) || !a.Operator {
		t.Errorf("admin-scoped: actor = %+v, %v; want read and operator", a, err)
	}
}

func TestTokenOfRemovedMemberRefused(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	acc := putMember(t, f.st, org, "bob", RoleAdmin, false)
	tok := putToken(t, f.st, org, acc.ID, "personal", "t", []string{"read"}, time.Time{})
	if _, err := f.srv.Service().Authenticate(ctx, tok); err != nil {
		t.Fatalf("member: %v", err)
	}
	if err := allApps(f.st, org).RemoveMember(ctx, acc.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().Authenticate(ctx, tok); !IsUnauthenticated(err) {
		t.Errorf("removed member: err = %v, want errNoToken", err)
	}
	// A member of another org only is refused too.
	if err := allApps(f.st, "elsewhere").SetMember(ctx, acc.ID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().Authenticate(ctx, tok); !IsUnauthenticated(err) {
		t.Errorf("member elsewhere: err = %v", err)
	}
}

func TestExpiredIntegrationTokenRefused(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	old := putToken(t, f.st, org, "", "integration", "ci", []string{"deploy"}, time.Now().Add(-time.Second))
	if _, err := f.srv.Service().Authenticate(ctx, old); !IsUnauthenticated(err) {
		t.Errorf("expired: err = %v", err)
	}
	if _, err := NewClient(f.http.URL, old).Apps(ctx); err == nil || !strings.Contains(err.Error(), errNoToken.Error()) {
		t.Errorf("expired over HTTP: %v", err)
	}
	fresh := putToken(t, f.st, org, "", "integration", "ci2", []string{"deploy"}, time.Now().Add(time.Hour))
	if _, err := f.srv.Service().Authenticate(ctx, fresh); err != nil {
		t.Errorf("unexpired: %v", err)
	}
}

func TestIntegrationActorName(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	tok := putToken(t, f.st, org, "", "integration", "github", []string{"admin", "read"}, time.Time{})
	a, err := f.srv.Service().Authenticate(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "token:github" || a.Account != "" || orgSet(a.Access, org) != roleSet(RoleAdmin)&^authz.SetOf(authz.TokensManage) || a.Operator {
		t.Errorf("actor = %+v, want token:github with admin perms", a)
	}
}

func TestUnknownTokenKindRefused(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	for _, tc := range []struct{ account, kind string }{{"", "weird"}, {"", "personal"}, {"someone", "integration"}} {
		tok := putToken(t, f.st, org, tc.account, tc.kind, "x", []string{"read"}, time.Time{})
		if _, err := f.srv.Service().Authenticate(ctx, tok); !IsUnauthenticated(err) {
			t.Errorf("%+v: err = %v", tc, err)
		}
	}
}

func TestAuthenticateRefusesNodeAndEmptyTokens(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	for _, bad := range []string{"", "not-a-token", f.node.Token} {
		if _, err := f.srv.Service().Authenticate(ctx, bad); !errors.Is(err, errNoToken) {
			t.Errorf("token %q: err = %v", bad, err)
		}
	}
	// The node token still authenticates as its node.
	p, err := f.srv.authenticate(ctx, f.node.Token)
	if err != nil || p.kind != kindNode || p.nodeID != f.nodeID || p.actor() != "node:box" || p.access.Member() || p.operator {
		t.Errorf("node principal = %+v, %v", p, err)
	}
}

func TestLastUsedAtMostOnceAMinute(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	tok := putToken(t, f.st, org, "", "integration", "ci", []string{"read"}, time.Time{})
	if _, err := f.srv.Service().Authenticate(ctx, tok); err != nil {
		t.Fatal(err)
	}
	first, err := f.st.APIToken(ctx, hashToken(tok))
	if err != nil || first.LastUsed.IsZero() {
		t.Fatalf("after first use: %+v, %v", first, err)
	}
	if _, err := f.srv.Service().Authenticate(ctx, tok); err != nil {
		t.Fatal(err)
	}
	second, err := f.st.APIToken(ctx, hashToken(tok))
	if err != nil || !second.LastUsed.Equal(first.LastUsed) {
		t.Errorf("second use within a minute moved last_used: %v -> %v (%v)", first.LastUsed, second.LastUsed, err)
	}
}

func TestLastUsedFailureDoesNotFailTheRequest(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	tok := putToken(t, f.st, org, "", "integration", "ci", []string{"read"}, time.Time{})
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	// A failing update is logged, not returned.
	store.TriggersForTest(t, f.st)
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `CREATE TRIGGER no_last_used BEFORE UPDATE OF last_used ON api_tokens
		BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().Authenticate(ctx, tok); err != nil {
		t.Errorf("authenticate: %v", err)
	}
	if !strings.Contains(buf.String(), "last used") {
		t.Errorf("failure not logged: %q", buf.String())
	}
	if strings.Contains(buf.String(), tok) || strings.Contains(buf.String(), hashToken(tok)) {
		t.Errorf("log carries the token: %q", buf.String())
	}
}

// A database failure while looking up a node token's node is a 500 (an
// internal error, logged without the token), not a 401 that would tell
// the agent its token is bad.
func TestNodeLookupFailureIs500(t *testing.T) {
	f := newFixture(t, time.Second)
	reg, err := CreateJoinToken(context.Background(), f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewClient(f.http.URL, "").Register(context.Background(), reg, NodeInfo{
		Name: "worker", Arch: "amd64", Location: "home", Availability: "best-effort", CPUs: 2, MemoryMB: 2048,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	get := func() (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, f.http.URL+"/v1/nodes/"+res.NodeID+"/runs", nil)
		req.Header.Set("Authorization", "Bearer "+res.NodeToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		b.ReadFrom(resp.Body)
		return resp.StatusCode, b.String()
	}
	if code, _ := get(); code != http.StatusOK {
		t.Fatalf("node route before = %d", code)
	}
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `ALTER TABLE nodes RENAME TO nodes_away`); err != nil {
		t.Fatal(err)
	}
	code, body := get()
	if code != http.StatusInternalServerError {
		t.Errorf("node route with the nodes table gone = %d %s, want 500", code, body)
	}
	if strings.Contains(body, res.NodeToken) || strings.Contains(buf.String(), res.NodeToken) ||
		strings.Contains(buf.String(), hashToken(res.NodeToken)) {
		t.Error("the node token reached the answer or the log")
	}
}
