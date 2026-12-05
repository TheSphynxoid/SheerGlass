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

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// putToken stores tok's hash as an api token of kind for account (""
// for none) in org with scopes and expiry.
func putToken(t *testing.T, st *store.Store, org, account, kind, name string, scopes []string, expires time.Time) string {
	t.Helper()
	tok, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutAPIToken(context.Background(), store.APIToken{Hash: hashToken(tok), OrgID: org, AccountID: account,
		Kind: kind, Name: name, Scopes: scopes, ExpiresAt: expires}); err != nil {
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
	if err := st.SetMember(ctx, org, a.ID, string(role)); err != nil {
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
	all := ownerPerms | PermOperator
	if a.Org != org || a.Name != ActorOwner || a.Account != "" || a.Perms != all {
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
	if a.Name != "alice" || a.Account != acc.ID || a.Perms != PermRead|PermDeploy|PermOperator {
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
	if a.Perms != PermRead|PermDeploy || a.Name != "dee" || a.Account != acc.ID || a.Org != org {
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

// An operator's personal token carries PermOperator only with the admin
// scope (R21); the role still clamps its org perms.
func TestPersonalTokenOfOperatorCarriesOperator(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	acc := putMember(t, f.st, org, "op", RoleViewer, true)
	tok := putToken(t, f.st, org, acc.ID, "personal", "t", []string{"read"}, time.Time{})
	a, err := f.srv.Service().Authenticate(ctx, tok)
	if err != nil || a.Perms != PermRead {
		t.Errorf("read-scoped: actor = %+v, %v; want read only", a, err)
	}
	tok = putToken(t, f.st, org, acc.ID, "personal", "t2", []string{"read", "admin"}, time.Time{})
	a, err = f.srv.Service().Authenticate(ctx, tok)
	if err != nil || a.Perms != PermRead|PermOperator {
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
	if err := f.st.RemoveMember(ctx, org, acc.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().Authenticate(ctx, tok); !IsUnauthenticated(err) {
		t.Errorf("removed member: err = %v, want errNoToken", err)
	}
	// A member of another org only is refused too.
	if err := f.st.SetMember(ctx, "elsewhere", acc.ID, string(RoleOwner)); err != nil {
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
	if a.Name != "token:github" || a.Account != "" || a.Perms != RoleAdmin.Perms() {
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
	if err != nil || p.kind != kindNode || p.nodeID != f.nodeID || p.actor() != "node:box" || p.perms != 0 {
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
	if _, err := f.st.Q().ExecContext(ctx, `CREATE TRIGGER no_last_used BEFORE UPDATE OF last_used ON api_tokens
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
