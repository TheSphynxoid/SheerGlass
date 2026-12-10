package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
)

// The oracle (perm_legacy_test.go) is v0.14.0's: the roles' bits as they
// were.
func TestRolePerms(t *testing.T) {
	all := []legacyPerm{legacyPermRead, legacyPermDeploy, legacyPermWrite, legacyPermSecrets, legacyPermMembers, legacyPermDeleteOrg, legacyPermOperator}
	names := []string{"read", "deploy", "write", "secrets", "members", "deleteorg", "operator"}
	want := map[legacyRole][]bool{
		legacyRoleOwner:    {true, true, true, true, true, true, false},
		legacyRoleAdmin:    {true, true, true, true, false, false, false},
		legacyRoleDeployer: {true, true, false, false, false, false, false},
		legacyRoleViewer:   {true, false, false, false, false, false, false},
	}
	for r, exp := range want {
		for i, p := range all {
			if got := r.Perms().Has(p); got != exp[i] {
				t.Errorf("%s has %s = %v, want %v", r, names[i], got, exp[i])
			}
		}
	}
	if legacyRole("bogus").Perms() != 0 {
		t.Error("unknown role must have no perms")
	}
}

func TestScopesNeverExceedRole(t *testing.T) {
	all := []string{"read", "deploy", "write", "secrets", "builds", "admin"}
	adminSet, ownerSet, viewerSet := roleSet(RoleAdmin), roleSet(RoleOwner), roleSet(RoleViewer)
	for _, r := range []Role{RoleOwner, RoleAdmin, RoleDeployer, RoleViewer} {
		for mask := 0; mask < 1<<len(all); mask++ {
			var sc []string
			for i, s := range all {
				if mask&(1<<i) != 0 {
					sc = append(sc, s)
				}
			}
			p := testAccess(org, "acc", r)
			p.Limits = []authz.Limit{{Perms: authz.ScopeSet(sc, false)}}
			got := orgSet(p, org)
			if len(sc) == 0 && got != 0 {
				t.Errorf("token of %s with no scopes holds %v, want nothing", r, got.Names())
			}
			if got != authz.ScopeSet(sc, false)&roleSet(r) {
				t.Errorf("token of %s scoped %v holds %v, want the scopes' permissions within the role's", r, sc, got.Names())
			}
			if !roleSet(r).Covers(got) {
				t.Errorf("token of %s scoped %v exceeds the role: %v", r, sc, got.Names())
			}
			// An integration token is the built-in admin narrowed by its
			// scopes, never with what an integration may not hold.
			integ := authz.Principal{Org: org, Integration: true,
				Bindings: []authz.Binding{{Role: RoleAdmin, Scope: authz.BindingScope{Kind: authz.ScopeOrg}}},
				Limits:   []authz.Limit{{Perms: authz.ScopeSet(sc, true)}}}
			ig := orgSet(integ, org)
			if !adminSet.Covers(ig) || ig.Has(authz.TokensManage) || ig.Has(authz.MembersManage) || ig.Has(authz.OrgDelete) || ig.Has(authz.AppMove) {
				t.Errorf("integration token scoped %v holds %v", sc, ig.Names())
			}
			// Limited to one app, it never acts at organisation scope, and on
			// apps only on that one.
			one := testAccess(org, "acc", r, sc...)
			one.Limits = append(one.Limits, authz.Limit{Perms: authz.SetOf(authz.All()...), Apps: []string{"a1"}})
			if s := orgSet(one, org); s != 0 {
				t.Errorf("token of %s scoped %v to app a1 holds %v at organisation scope", r, sc, s.Names())
			}
			for _, perm := range authz.All() {
				set := authorizer.Apps(context.Background(), one, perm, org)
				if every, ids := set.All, set.IDs; every || len(ids) > 1 || len(ids) == 1 && ids[0] != "a1" {
					t.Errorf("token of %s scoped %v to app a1 holds %s on %v (every app %v)", r, sc, perm, ids, every)
				}
			}
		}
	}
	// An agent principal is the person's bindings narrowed by the grant's
	// scopes: never more than the role, never the operator flag, for an
	// operator account too.
	f := newFixture(t, time.Second)
	for _, r := range []Role{RoleOwner, RoleAdmin, RoleDeployer, RoleViewer} {
		acc := putMember(t, f.st, org, "agent-"+string(r), r, true)
		for mask := 1; mask < 1<<len(all); mask += 3 {
			var names []string
			for i, s := range all {
				if mask&(1<<i) != 0 {
					names = append(names, s)
				}
			}
			c := putAgent(t, f.st, org, acc.ID, names, time.Time{})
			p, err := f.srv.Service().authenticate(context.Background(), c.Token)
			if err != nil {
				t.Fatalf("agent %s %v: %v", r, names, err)
			}
			got := orgSet(p.access, org)
			if got != authz.ScopeSet(names, false)&roleSet(r) || !roleSet(r).Covers(got) || p.operator || !p.access.Agent || p.tokenHash != "" {
				t.Errorf("agent %s %v: holds %v, operator %v, agent %v, tokenHash %q; want the clamp and no operator",
					r, names, got.Names(), p.operator, p.access.Agent, p.tokenHash)
			}
		}
	}
	// The admin scope is an owner's permissions, never the operator's; the
	// role clamps it, so an admin's admin-scoped token still lacks
	// members.manage and org.delete.
	if got := authz.ScopeSet([]string{"admin"}, false); got != ownerSet {
		t.Errorf("admin scope = %v, want the owner's permissions", got.Names())
	}
	if orgSet(testAccess(org, "acc", RoleOwner, "admin"), org) != ownerSet {
		t.Error("an owner's admin-scoped token must manage members")
	}
	if s := orgSet(testAccess(org, "acc", RoleAdmin, "admin"), org); s.Has(authz.MembersManage) || s.Has(authz.OrgDelete) {
		t.Error("an admin's admin-scoped token must not manage members or delete the org")
	}
	// deploy, write and secrets each imply read.
	for _, sc := range []string{"read", "deploy", "write", "secrets"} {
		if got := authz.ScopeSet([]string{sc}, false); !got.Covers(viewerSet) {
			t.Errorf("scope %s = %v, does not read", sc, got.Names())
		}
	}
	if authz.ScopeSet([]string{"builds"}, false) != 0 {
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
