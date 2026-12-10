package api

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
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
	scopesNeverExceedRoleOnApps(t)
}

// scopesNeverExceedRoleOnApps is TestScopesNeverExceedRole for tokens
// limited to apps (tokens create --app), over two organisations with an x
// and a y each: a member bound on x alone is refused a token for y, named,
// exactly as for an app that does not exist; their token for x works on x
// and answers y as unknown; an admin's integration token for x is limited
// to x and never acts at organisation scope; a limit whose apps are gone
// loads as no app, never every app.
func scopesNeverExceedRoleOnApps(t *testing.T) {
	r := newScopedReads(t)
	f, svc := r.f, r.svc
	ctx := context.Background()
	xID := appIDOf(t, f.st, org, "x")
	dee, err := svc.Authenticate(ctx, r.deeToken(t))
	if err != nil {
		t.Fatal(err)
	}

	// y, outside dee's scope, is refused as an app that does not exist is,
	// naming the app asked; so is shop's y, another organisation's.
	yErr := func() error {
		_, err := svc.CreateToken(ctx, dee, TokenRequest{Name: "for-y", Scopes: []Scope{ScopeDeploy}, Apps: []string{"y"}})
		return err
	}()
	noErr := func() error {
		_, err := svc.CreateToken(ctx, dee, TokenRequest{Name: "for-nosuch", Scopes: []Scope{ScopeDeploy}, Apps: []string{"nosuch"}})
		return err
	}()
	wantKind(t, "token for y", yErr, KindNotFound)
	wantKind(t, "token for nosuch", noErr, KindNotFound)
	if yErr.Error() != `app "y" not found` || strings.Replace(noErr.Error(), "nosuch", "y", 1) != yErr.Error() {
		t.Errorf("refusals differ: y %q, nosuch %q", yErr, noErr)
	}
	// Mixed with x, y is still refused; nothing was stored.
	if _, err := svc.CreateToken(ctx, dee, TokenRequest{Name: "for-xy", Scopes: []Scope{ScopeDeploy}, Apps: []string{"x", "y"}}); kindOf(err) != KindNotFound {
		t.Errorf("token for x and y: %v, want y not found", err)
	}
	// An empty list is no app, refused; never every app.
	if _, err := svc.CreateToken(ctx, dee, TokenRequest{Name: "for-none", Scopes: []Scope{ScopeDeploy}, Apps: []string{}}); kindOf(err) != KindInvalid {
		t.Errorf("token for no app: %v, want refused", err)
	}
	// Without --app, dee's token would act at organisation scope, beyond
	// an app binding: refused, naming the scope.
	if _, err := svc.CreateToken(ctx, dee, TokenRequest{Name: "everywhere", Scopes: []Scope{ScopeDeploy}}); kindOf(err) != KindForbidden ||
		!strings.Contains(err.Error(), `"deploy"`) {
		t.Errorf("dee's token for every app: %v, want refused naming deploy", err)
	}
	// A scope beyond dee's role on x: refused, naming it.
	if _, err := svc.CreateToken(ctx, dee, TokenRequest{Name: "secrets-x", Scopes: []Scope{ScopeSecrets}, Apps: []string{"x"}}); kindOf(err) != KindForbidden ||
		!strings.Contains(err.Error(), `"secrets"`) {
		t.Errorf("dee's secrets token for x: %v, want refused naming secrets", err)
	}

	// dee's token for x: deploys x, answers y as unknown, holds nothing at
	// organisation scope.
	tok, err := svc.CreateToken(ctx, dee, TokenRequest{Name: "for-x", Scopes: []Scope{ScopeRead, ScopeDeploy}, Apps: []string{"x"}})
	if err != nil {
		t.Fatal(err)
	}
	limited, err := svc.Authenticate(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.can(ctx, limited, authz.Deploy, "x"); err != nil {
		t.Errorf("dee's x token deploying x: %v", err)
	}
	for _, app := range []string{"y", "nosuch"} {
		if err := svc.can(ctx, limited, authz.AppRead, app); kindOf(err) != KindNotFound || err.Error() != fmt.Sprintf("app %q not found", app) {
			t.Errorf("dee's x token reading %s: %v, want not found", app, err)
		}
	}
	if code, _, body := f.call(t, tok, "GET", "/v1/apps/y", "", nil); code != 404 {
		t.Errorf("GET /v1/apps/y with dee's x token = %d %s, want 404", code, body)
	}
	if code, _, body := f.call(t, tok, "GET", "/v1/apps/x", "", nil); code != 200 {
		t.Errorf("GET /v1/apps/x with dee's x token = %d %s, want 200", code, body)
	}
	if s := orgSet(limited.Access, org); s != 0 {
		t.Errorf("dee's x token holds %v at organisation scope", s.Names())
	}
	stored, err := svc.Tokens(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range stored {
		if v.Name == "for-x" && (len(v.AppLimit) != 1 || v.AppLimit[0] != "x") {
			t.Errorf("listed for-x with apps %v, want [x]", v.AppLimit)
		}
		if v.Name == "laptop" && v.AppLimit != nil {
			t.Errorf("listed laptop with apps %v, want every app (nil)", v.AppLimit)
		}
	}
	if e, ok := findEntry(f.auditActions(t), "token.create"); !ok || e.Data["apps"] != "x" {
		t.Errorf("token.create entry = %+v (%v), want apps x", e, ok)
	}

	// An admin's integration token for x: limited to x, never acting at
	// organisation scope (an org-only permission is refused, whatever the
	// request names).
	ada := putMember(t, f.st, org, "ada", RoleAdmin, false)
	adaActor, err := svc.Authenticate(ctx, putToken(t, f.st, org, ada.ID, kindPersonal, "ada-laptop", []string{"deploy", "write"}, time.Time{}))
	if err != nil {
		t.Fatal(err)
	}
	integ, err := svc.CreateToken(ctx, adaActor, TokenRequest{Name: "ci-x", Scopes: []Scope{ScopeDeploy, ScopeWrite}, Integration: true, Apps: []string{"x"}})
	if err != nil {
		t.Fatal(err)
	}
	ia, err := svc.Authenticate(ctx, integ)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.can(ctx, ia, authz.Deploy, "x"); err != nil {
		t.Errorf("integration token for x deploying x: %v", err)
	}
	if err := svc.can(ctx, ia, authz.Deploy, "y"); kindOf(err) != KindNotFound {
		t.Errorf("integration token for x deploying y: %v, want not found", err)
	}
	for _, perm := range authz.All() {
		if !perm.OrgOnly() {
			continue
		}
		for _, app := range []string{"", "x"} {
			if err := svc.can(ctx, ia, perm, app); err == nil {
				t.Errorf("integration token for x holds %s (app %q)", perm, app)
			}
		}
	}
	if got := authorizer.Apps(ctx, ia.Access, authz.Deploy, org); got.All || len(got.IDs) != 1 || got.IDs[0] != xID {
		t.Errorf("integration token for x deploys on %+v, want x alone", got)
	}
	// An admin may limit a token to y too; shop's apps are not this
	// organisation's.
	if _, err := svc.CreateToken(ctx, adaActor, TokenRequest{Name: "ci-y", Scopes: []Scope{ScopeRead}, Integration: true, Apps: []string{"y"}}); err != nil {
		t.Errorf("admin's token for y: %v", err)
	}

	// A limit whose apps are all gone (a stored empty list) loads as no
	// app, never every app.
	gone := putToken(t, f.st, org, ada.ID, kindPersonal, "gone", []string{"read", "deploy"}, time.Time{})
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE api_tokens SET apps='[]' WHERE name='gone'`); err != nil {
		t.Fatal(err)
	}
	ga, err := svc.Authenticate(ctx, gone)
	if err != nil {
		t.Fatal(err)
	}
	if len(ga.Access.Limits) == 0 || ga.Access.Limits[0].Apps == nil || len(ga.Access.Limits[0].Apps) != 0 {
		t.Fatalf("a token limited to no app loads with %+v", ga.Access.Limits)
	}
	for _, app := range []string{"x", "y"} {
		if err := svc.can(ctx, ga, authz.AppRead, app); kindOf(err) != KindNotFound {
			t.Errorf("a token limited to no app reading %s: %v, want not found", app, err)
		}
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
