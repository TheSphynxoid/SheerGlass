package api

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestRolePerms(t *testing.T) {
	all := []Perm{PermRead, PermDeploy, PermWrite, PermSecrets, PermMembers, PermDeleteOrg, PermOperator}
	names := []string{"read", "deploy", "write", "secrets", "members", "deleteorg", "operator"}
	want := map[Role][]bool{
		RoleOwner:    {true, true, true, true, true, true, false},
		RoleAdmin:    {true, true, true, true, false, false, false},
		RoleDeployer: {true, true, false, false, false, false, false},
		RoleViewer:   {true, false, false, false, false, false, false},
	}
	for r, exp := range want {
		for i, p := range all {
			if got := r.Perms().Has(p); got != exp[i] {
				t.Errorf("%s has %s = %v, want %v", r, names[i], got, exp[i])
			}
		}
	}
	if Role("bogus").Perms() != 0 {
		t.Error("unknown role must have no perms")
	}
}

func TestScopesNeverExceedRole(t *testing.T) {
	all := []Scope{ScopeRead, ScopeDeploy, ScopeWrite, ScopeSecrets, ScopeBuilds, ScopeAdmin}
	for _, r := range []Role{RoleOwner, RoleAdmin, RoleDeployer, RoleViewer} {
		for mask := 0; mask < 1<<len(all); mask++ {
			var sc []Scope
			for i, s := range all {
				if mask&(1<<i) != 0 {
					sc = append(sc, s)
				}
			}
			got := Clamp(r, sc)
			if got != ScopePerms(sc)&r.Perms() {
				t.Errorf("Clamp(%s,%v)=%v", r, sc, got)
			}
			if got&^r.Perms() != 0 || got.Has(PermOperator) {
				t.Errorf("Clamp(%s,%v) exceeds role", r, sc)
			}
		}
	}
	// An agent principal is the person's role clamped to the grant's scopes:
	// never more than the role, never PermOperator, for an operator
	// account too.
	f := newFixture(t, time.Second)
	for _, r := range []Role{RoleOwner, RoleAdmin, RoleDeployer, RoleViewer} {
		acc := putMember(t, f.st, org, "agent-"+string(r), r, true)
		for mask := 1; mask < 1<<len(all); mask += 3 {
			var names []string
			var sc []Scope
			for i, s := range all {
				if mask&(1<<i) != 0 {
					sc, names = append(sc, s), append(names, string(s))
				}
			}
			c := putAgent(t, f.st, org, acc.ID, names, time.Time{})
			p, err := f.srv.Service().authenticate(context.Background(), c.Token)
			if err != nil {
				t.Fatalf("agent %s %v: %v", r, names, err)
			}
			if p.perms != Clamp(r, sc) || p.perms&^r.Perms() != 0 || p.perms.Has(PermOperator) || p.operator || p.tokenHash != "" {
				t.Errorf("agent %s %v: perms %v, operator %v, tokenHash %q; want Clamp and no operator", r, names, p.perms, p.operator, p.tokenHash)
			}
		}
	}
	// The admin scope is an owner's perms, never the operator's; the role
	// clamps it, so an admin's admin-scoped token still lacks members.
	if got := ScopePerms([]Scope{ScopeAdmin}); got != ownerPerms {
		t.Errorf("admin scope = %v, want the owner's perms", got)
	}
	if Clamp(RoleOwner, []Scope{ScopeAdmin}) != ownerPerms {
		t.Error("an owner's admin-scoped token must manage members")
	}
	if Clamp(RoleAdmin, []Scope{ScopeAdmin}).Has(PermMembers) || Clamp(RoleAdmin, []Scope{ScopeAdmin}).Has(PermDeleteOrg) {
		t.Error("an admin's admin-scoped token must not manage members or delete the org")
	}
	// deploy, write and secrets each imply read.
	for sc, want := range map[Scope]Perm{
		ScopeRead: PermRead, ScopeDeploy: PermRead | PermDeploy,
		ScopeWrite: PermRead | PermWrite, ScopeSecrets: PermRead | PermSecrets,
	} {
		if got := ScopePerms([]Scope{sc}); got != want {
			t.Errorf("scope %s = %v, want %v", sc, got, want)
		}
	}
	if ScopePerms([]Scope{ScopeBuilds}) != 0 {
		t.Error("builds scope maps to nothing yet")
	}
}

func TestParseScopesUnknown(t *testing.T) {
	_, err := ParseScopes([]string{"read", "root"})
	if err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("want error naming root, got %v", err)
	}
	sc, err := ParseScopes([]string{"read", "deploy"})
	if err != nil || len(sc) != 2 {
		t.Fatalf("got %v %v", sc, err)
	}
}
