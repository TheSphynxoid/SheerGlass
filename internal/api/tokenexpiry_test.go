package api

import (
	"context"
	"testing"
	"time"
)

// A token never makes a token that outlives it; a sign-in's own token, the
// person signed in, makes one as long as it asks.
func TestTokenOutlivesNoParent(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, time.Second)
	acc := putMember(t, f.st, org, "dee", RoleDeployer, false)
	short := putToken(t, f.st, org, acc.ID, kindPersonal, "ci-short", []string{"read"}, time.Now().Add(time.Hour))
	cl := NewClient(f.http.URL, short)
	if _, err := cl.CreateToken(ctx, TokenRequest{Name: "forever", Scopes: []Scope{ScopeRead}}); err == nil {
		t.Error("a 1-hour token made one that never expires")
	}
	if _, err := cl.CreateToken(ctx, TokenRequest{Name: "longer", Scopes: []Scope{ScopeRead}, Expires: 2 * time.Hour}); err == nil {
		t.Error("a 1-hour token made a 2-hour one")
	}
	if _, err := cl.CreateToken(ctx, TokenRequest{Name: "shorter", Scopes: []Scope{ScopeRead}, Expires: 30 * time.Minute}); err != nil {
		t.Errorf("a 1-hour token makes a 30-minute one: %v", err)
	}
	login := putToken(t, f.st, org, acc.ID, kindPersonal, signInPrefix+"2026-12-22T10:00:00Z", []string{"read", "deploy"}, time.Now().Add(SignInTokenTTL))
	if _, err := NewClient(f.http.URL, login).CreateToken(ctx, TokenRequest{Name: "ci", Scopes: []Scope{ScopeRead}}); err != nil {
		t.Errorf("a sign-in's token makes a token with no expiry: %v", err)
	}
}
