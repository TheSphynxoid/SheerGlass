package authz

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestBuiltinRoles(t *testing.T) {
	viewer := "app.read env.read logs.read audit.read org.read settings.read"
	deployer := "app.read env.read logs.read audit.read deploy env.write domain.write org.read settings.read"
	admin := "app.read env.read logs.read audit.read deploy env.write domain.write secrets.read secrets.write data.import app.manage " +
		"org.read settings.read settings.write dns.write org.write members.invite tokens.manage ci.manage"
	owner := "app.read env.read logs.read audit.read deploy env.write domain.write secrets.read secrets.write data.import app.manage app.move " +
		"org.read settings.read settings.write dns.write org.write members.invite members.manage tokens.manage org.delete ci.manage"
	for _, c := range []struct {
		id   RoleID
		want string
	}{{Viewer, viewer}, {Deployer, deployer}, {Admin, admin}, {Owner, owner}} {
		s, ok := BuiltinRole(c.id)
		if !ok {
			t.Fatalf("BuiltinRole(%q) not found", c.id)
		}
		if got := strings.Join(s.Names(), " "); got != c.want {
			t.Errorf("%s = %q\nwant %q", c.id, got, c.want)
		}
	}
	if s, ok := BuiltinRole("root"); ok || s != 0 {
		t.Errorf("BuiltinRole(root) = %v, %v; want 0, false", s, ok)
	}
	if n := len(All()); n != 22 {
		t.Errorf("len(All()) = %d, want 22", n)
	}
	for i, p := range All() {
		if p.OrgOnly() != (i >= firstOrgOnly) {
			t.Errorf("%s.OrgOnly() = %v", p, p.OrgOnly())
		}
	}
}

// TestCIManageOrgOnly: ci.manage is held at organisation scope only, so an
// admin bound on one app never holds it, on that app or anywhere.
func TestCIManageOrgOnly(t *testing.T) {
	if !CIManage.OrgOnly() {
		t.Fatal("ci.manage is not org-only")
	}
	az := Builtin()
	appAdmin := Principal{Org: "o", Account: "u", Bindings: []Binding{appB(Admin, "a1")}}
	for _, app := range []string{"", "a1", "a2"} {
		if d := az.Can(context.Background(), Request{Principal: appAdmin, Permission: CIManage, Org: "o", App: app}); d.Allow {
			t.Errorf("admin on a1 holds ci.manage (app %q)", app)
		}
	}
	if got := az.Apps(context.Background(), appAdmin, CIManage, "o"); got.All || len(got.IDs) != 0 {
		t.Errorf("Apps(admin on a1, ci.manage) = %+v, want none", got)
	}
	for _, r := range []RoleID{Owner, Admin} {
		p := Principal{Org: "o", Account: "u", Bindings: []Binding{orgB(r)}}
		if d := az.Can(context.Background(), Request{Principal: p, Permission: CIManage, Org: "o"}); !d.Allow {
			t.Errorf("%s at organisation scope lacks ci.manage: %s", r, d.Reason)
		}
	}
	for _, r := range []RoleID{Deployer, Viewer} {
		p := Principal{Org: "o", Account: "u", Bindings: []Binding{orgB(r)}}
		if d := az.Can(context.Background(), Request{Principal: p, Permission: CIManage, Org: "o"}); d.Allow {
			t.Errorf("%s holds ci.manage", r)
		}
	}
}

// TestIntegrationNeverCIManage: an integration token, even scoped admin and
// made by an owner, never holds ci.manage (Ruling 8).
func TestIntegrationNeverCIManage(t *testing.T) {
	if ScopeSet([]string{"admin"}, true).Has(CIManage) {
		t.Error("integration admin scope holds ci.manage")
	}
	p := Principal{Org: "o", Bindings: []Binding{orgB(Admin)}, Integration: true,
		Limits: []Limit{{Perms: ScopeSet([]string{"admin"}, true)}}}
	if d := Builtin().Can(context.Background(), Request{Principal: p, Permission: CIManage, Org: "o"}); d.Allow {
		t.Error("integration token holds ci.manage")
	}
	// Even unnarrowed by a limit, the integration flag refuses it.
	p.Limits = nil
	if d := Builtin().Can(context.Background(), Request{Principal: p, Permission: CIManage, Org: "o"}); d.Allow {
		t.Error("integration principal with no limit holds ci.manage")
	}
}

// TestScopeSetCIManage: only the admin scope carries ci.manage.
func TestScopeSetCIManage(t *testing.T) {
	if !ScopeSet([]string{"admin"}, false).Has(CIManage) {
		t.Error("admin scope lacks ci.manage")
	}
	for _, scopes := range [][]string{{"read"}, {"deploy"}, {"write"}, {"secrets"}, {"write", "secrets"},
		{"read", "deploy", "write", "secrets", "builds"}} {
		if ScopeSet(scopes, false).Has(CIManage) {
			t.Errorf("%v holds ci.manage", scopes)
		}
	}
}

func TestSetOps(t *testing.T) {
	s := SetOf(Deploy, OrgRead, "nope")
	if !s.Has(Deploy) || !s.Has(OrgRead) || s.Has(AppRead) || s.Has("nope") {
		t.Errorf("Has wrong for %v", s.Names())
	}
	if !s.Covers(SetOf(Deploy)) || s.Covers(SetOf(Deploy, AppRead)) || !s.Covers(0) {
		t.Error("Covers wrong")
	}
	if got := Set(0).Names(); got == nil || len(got) != 0 {
		t.Errorf("empty Names() = %#v", got)
	}
}

func TestScopeSet(t *testing.T) {
	viewer, _ := BuiltinRole(Viewer)
	owner, _ := BuiltinRole(Owner)
	if got := ScopeSet([]string{"read"}, false); got != viewer {
		t.Errorf("read = %v, want viewer's set", got.Names())
	}
	if got := ScopeSet([]string{"read"}, false); got.Has(TokensManage) {
		t.Error("read holds tokens.manage")
	}
	w := ScopeSet([]string{"write"}, false)
	if w.Has(SettingsWrite) || !w.Has(TokensManage) {
		t.Errorf("write = %v", w.Names())
	}
	if !ScopeSet([]string{"write", "secrets"}, false).Has(SettingsWrite) {
		t.Error("write+secrets lacks settings.write")
	}
	if ScopeSet([]string{"secrets"}, false).Has(SettingsWrite) {
		t.Error("secrets alone holds settings.write")
	}
	d := ScopeSet([]string{"deploy"}, false)
	if d != viewer|SetOf(Deploy, EnvWrite, DomainWrite) {
		t.Errorf("deploy = %v", d.Names())
	}
	if got := ScopeSet([]string{"admin"}, false); got != owner {
		t.Errorf("admin = %v, want owner's set", got.Names())
	}
	if got := ScopeSet([]string{"builds"}, false); got != 0 {
		t.Errorf("builds = %v, want empty", got.Names())
	}
	if got := ScopeSet([]string{"bogus"}, false); got != 0 {
		t.Errorf("bogus = %v, want empty", got.Names())
	}
	integ := ScopeSet([]string{"admin"}, true)
	for _, p := range []Permission{TokensManage, MembersManage, OrgDelete, AppMove} {
		if integ.Has(p) {
			t.Errorf("integration admin holds %s", p)
		}
	}
	if !integ.Has(SettingsWrite) || !integ.Has(SecretsWrite) {
		t.Errorf("integration admin = %v", integ.Names())
	}
	for _, scopes := range [][]string{{"read"}, {"deploy"}, {"secrets"}, {"builds"}} {
		if ScopeSet(scopes, false).Has(TokensManage) {
			t.Errorf("%v holds tokens.manage", scopes)
		}
	}
}

type canCase struct {
	name  string
	p     Principal
	perm  Permission
	org   string
	app   string
	allow bool
}

func orgB(r RoleID) Binding { return Binding{Role: r, Scope: BindingScope{Kind: ScopeOrg}} }
func appB(r RoleID, app string) Binding {
	return Binding{Role: r, Scope: BindingScope{Kind: ScopeApp, App: app}}
}

func canCases() []canCase {
	viewerOrg := Principal{Org: "o", Account: "u", Bindings: []Binding{orgB(Viewer)}}
	depA1 := Principal{Org: "o", Account: "u", Bindings: []Binding{appB(Deployer, "a1")}}
	both := Principal{Org: "o", Account: "u", Bindings: []Binding{orgB(Viewer), appB(Deployer, "a1")}}
	deploySet, _ := BuiltinRole(Deployer)
	limited := Principal{Org: "o", Account: "u", Bindings: []Binding{orgB(Owner)},
		Limits: []Limit{{Perms: deploySet, Apps: []string{"a1"}}}}
	permLimited := Principal{Org: "o", Account: "u", Bindings: []Binding{orgB(Owner)},
		Limits: []Limit{{Perms: SetOf(AppRead)}}}
	writeA1 := Principal{Org: "o", Account: "u", Bindings: []Binding{orgB(Owner)},
		Limits: []Limit{{Perms: ScopeSet([]string{"write"}, false), Apps: []string{"a1"}}}}
	integ := Principal{Org: "o", Account: "u", Bindings: []Binding{orgB(Owner)}, Integration: true}
	ownerOrg := Principal{Org: "o", Account: "u", Bindings: []Binding{orgB(Owner)}, Operator: true}
	none := Principal{Org: "o", Account: "u"}
	return []canCase{
		{"viewer at org reads a1", viewerOrg, AppRead, "o", "a1", true},
		{"viewer at org reads org scope", viewerOrg, OrgRead, "o", "", true},
		{"viewer at org reads app at org scope", viewerOrg, AppRead, "o", "", true},
		{"viewer at org cannot deploy", viewerOrg, Deploy, "o", "a1", false},
		{"deployer on a1 deploys a1", depA1, Deploy, "o", "a1", true},
		{"deployer on a1 not a2", depA1, Deploy, "o", "a2", false},
		{"deployer on a1 not at org scope", depA1, Deploy, "o", "", false},
		{"deployer on a1 never org.read", depA1, OrgRead, "o", "", false},
		{"deployer on a1 never org.read on a1", depA1, OrgRead, "o", "a1", false},
		{"viewer org + deployer a1 deploys a1", both, Deploy, "o", "a1", true},
		{"viewer org + deployer a1 not a2", both, Deploy, "o", "a2", false},
		{"viewer org + deployer a1 not org scope", both, Deploy, "o", "", false},
		{"viewer org + deployer a1 reads a2", both, AppRead, "o", "a2", true},
		{"limited owner deploys a1", limited, Deploy, "o", "a1", true},
		{"limited owner not a2", limited, Deploy, "o", "a2", false},
		{"limited owner not org.write", limited, OrgWrite, "o", "", false},
		{"limited owner not org scope", limited, AppRead, "o", "", false},
		{"write token on a1 not org.write via a1", writeA1, OrgWrite, "o", "a1", false},
		{"write token on a1 not dns.write via a1", writeA1, DNSWrite, "o", "a1", false},
		{"write token on a1 not members.invite via a1", writeA1, MembersInvite, "o", "a1", false},
		{"write token on a1 not tokens.manage via a1", writeA1, TokensManage, "o", "a1", false},
		{"write token on a1 manages a1", writeA1, AppManage, "o", "a1", true},
		{"perm-limited owner reads", permLimited, AppRead, "o", "a1", true},
		{"perm-limited owner cannot deploy", permLimited, Deploy, "o", "a1", false},
		{"other org denied", ownerOrg, AppRead, "other", "a1", false},
		{"empty org denied", Principal{Bindings: []Binding{orgB(Owner)}}, AppRead, "", "a1", false},
		{"no bindings denied", none, AppRead, "o", "a1", false},
		{"unknown role holds nothing", Principal{Org: "o", Bindings: []Binding{orgB("root")}}, AppRead, "o", "a1", false},
		{"unknown permission denied", ownerOrg, "root", "o", "", false},
		{"unknown permission on an app denied", ownerOrg, "root", "o", "a1", false},
		{"owner deletes org", ownerOrg, OrgDelete, "o", "", true},
		{"integration not tokens.manage", integ, TokensManage, "o", "", false},
		{"integration not members.manage", integ, MembersManage, "o", "", false},
		{"integration not org.delete", integ, OrgDelete, "o", "", false},
		{"integration not app.move", integ, AppMove, "o", "a1", false},
		{"integration deploys", integ, Deploy, "o", "a1", true},
	}
}

func TestCanScopes(t *testing.T) {
	az := Builtin()
	for _, c := range canCases() {
		d := az.Can(context.Background(), Request{Principal: c.p, Permission: c.perm, Org: c.org, App: c.app})
		if d.Allow != c.allow {
			t.Errorf("%s: Allow = %v, want %v (reason %q)", c.name, d.Allow, c.allow, d.Reason)
		}
		if d.Allow && d.Reason != "" {
			t.Errorf("%s: allowed with reason %q", c.name, d.Reason)
		}
	}
}

func TestReasonOrganisationScope(t *testing.T) {
	az := Builtin()
	deploySet, _ := BuiltinRole(Deployer)
	depA1 := Principal{Org: "o", Bindings: []Binding{appB(Deployer, "a1")}}
	ownerA1 := Principal{Org: "o", Bindings: []Binding{orgB(Owner)}, Limits: []Limit{{Perms: deploySet, Apps: []string{"a1"}}}}
	viewerOrgDepA1 := Principal{Org: "o", Bindings: []Binding{orgB(Viewer), appB(Deployer, "a1")}}
	viewerOrg := Principal{Org: "o", Bindings: []Binding{orgB(Viewer)}}
	integA1 := Principal{Org: "o", Bindings: []Binding{orgB(Owner)}, Integration: true,
		Limits: []Limit{{Perms: ScopeSet([]string{"admin"}, true), Apps: []string{"a1"}}}}
	const sfx = " at organisation scope"
	for _, c := range []struct {
		name string
		p    Principal
		perm Permission
		app  string
		want string
	}{
		{"app binding, org-only", depA1, OrgRead, "", "this needs the org.read permission" + sfx},
		{"app binding, org-only named with an app", depA1, OrgWrite, "a1", "this needs the org.write permission" + sfx},
		{"app binding, app perm at org scope", depA1, Deploy, "", "this needs the deploy permission" + sfx},
		{"app binding, role lacks it too", depA1, TokensManage, "", "this needs the tokens.manage permission" + sfx},
		{"app binding, other app", depA1, Deploy, "a2", "this needs the deploy permission"},
		{"app binding, unknown app", depA1, Deploy, "nosuch", "this needs the deploy permission"},
		{"app limit, org scope", ownerA1, Deploy, "", "this needs the deploy permission" + sfx},
		{"app limit, limit lacks it", ownerA1, OrgWrite, "", "this needs the org.write permission"},
		{"app limit, other app", ownerA1, Deploy, "a2", "this needs the deploy permission"},
		{"org viewer + app deployer, deploy at org", viewerOrgDepA1, Deploy, "", "this needs the deploy permission" + sfx},
		{"org viewer + app deployer, org.write", viewerOrgDepA1, OrgWrite, "", "this needs the org.write permission" + sfx},
		{"org viewer only", viewerOrg, OrgWrite, "", "this needs the org.write permission"},
		{"integration refusal names itself", integA1, TokensManage, "", "this needs the tokens.manage permission"},
		{"unknown permission never echoed", viewerOrg, "secret-value-xyz", "", "this needs a permission"},
	} {
		d := az.Can(context.Background(), Request{Principal: c.p, Permission: c.perm, Org: "o", App: c.app})
		if d.Allow || d.Reason != c.want {
			t.Errorf("%s: %+v, want reason %q", c.name, d, c.want)
		}
	}
}

func TestAppsSet(t *testing.T) {
	az := Builtin()
	ctx := context.Background()
	deploySet, _ := BuiltinRole(Deployer)
	for _, c := range []struct {
		name    string
		p       Principal
		perm    Permission
		org     string
		wantAll bool
		want    []string
	}{
		{"org binding", Principal{Org: "o", Bindings: []Binding{orgB(Viewer)}}, AppRead, "o", true, nil},
		{"two app bindings sorted", Principal{Org: "o", Bindings: []Binding{appB(Deployer, "b"), appB(Viewer, "a"), appB(Viewer, "b")}},
			AppRead, "o", false, []string{"a", "b"}},
		{"app binding without the perm", Principal{Org: "o", Bindings: []Binding{appB(Deployer, "b"), appB(Viewer, "a")}},
			Deploy, "o", false, []string{"b"}},
		{"limit intersects org binding", Principal{Org: "o", Bindings: []Binding{orgB(Owner)},
			Limits: []Limit{{Perms: deploySet, Apps: []string{"z", "a1"}}}}, Deploy, "o", false, []string{"a1", "z"}},
		{"limit intersects app bindings", Principal{Org: "o", Bindings: []Binding{appB(Owner, "a1"), appB(Owner, "a2")},
			Limits: []Limit{{Perms: deploySet, Apps: []string{"a2", "a3"}}}}, Deploy, "o", false, []string{"a2"}},
		{"two limits intersect", Principal{Org: "o", Bindings: []Binding{orgB(Owner)},
			Limits: []Limit{{Perms: deploySet, Apps: []string{"a1", "a2"}}, {Perms: deploySet, Apps: []string{"a2", "a3"}}}},
			Deploy, "o", false, []string{"a2"}},
		{"limit lacking the perm", Principal{Org: "o", Bindings: []Binding{orgB(Owner)},
			Limits: []Limit{{Perms: SetOf(AppRead)}}}, Deploy, "o", false, []string{}},
		{"no binding holding the perm", Principal{Org: "o", Bindings: []Binding{orgB(Viewer)}}, Deploy, "o", false, []string{}},
		{"no bindings", Principal{Org: "o"}, AppRead, "o", false, []string{}},
		{"other org", Principal{Org: "o", Bindings: []Binding{orgB(Owner)}}, AppRead, "x", false, []string{}},
		{"org-only perm from app binding", Principal{Org: "o", Bindings: []Binding{appB(Owner, "a1")}}, OrgRead, "o", false, []string{}},
		{"integration app.move", Principal{Org: "o", Bindings: []Binding{orgB(Owner)}, Integration: true}, AppMove, "o", false, []string{}},
	} {
		set := az.Apps(ctx, c.p, c.perm, c.org)
		all, ids := set.All, set.IDs
		if all != c.wantAll || (!all && (ids == nil || !slices.Equal(ids, c.want))) {
			t.Errorf("%s: Apps = %v, %#v; want %v, %#v", c.name, all, ids, c.wantAll, c.want)
		}
	}
}

// TestAppsAgreesWithCan keeps Apps the same rule as Can, turned into a set,
// over every permission, and keeps org-only permissions away from
// app-scoped principals and app-restricting limits.
func TestAppsAgreesWithCan(t *testing.T) {
	az := Builtin()
	ctx := context.Background()
	writeScope := ScopeSet([]string{"write"}, false)
	adminScope := ScopeSet([]string{"admin"}, false)
	principals := []struct {
		name     string
		p        Principal
		appBound bool // app-scoped: may never hold an org-only permission
	}{
		{"org owner", Principal{Org: "o", Bindings: []Binding{orgB(Owner)}}, false},
		{"org viewer", Principal{Org: "o", Bindings: []Binding{orgB(Viewer)}}, false},
		{"app owner a1", Principal{Org: "o", Bindings: []Binding{appB(Owner, "a1")}}, true},
		{"app deployer a1 + viewer a2", Principal{Org: "o", Bindings: []Binding{appB(Deployer, "a1"), appB(Viewer, "a2")}}, true},
		{"org viewer + app admin a1", Principal{Org: "o", Bindings: []Binding{orgB(Viewer), appB(Admin, "a1")}}, false},
		{"org owner, write token on a1", Principal{Org: "o", Bindings: []Binding{orgB(Owner)},
			Limits: []Limit{{Perms: writeScope, Apps: []string{"a1"}}}}, true},
		{"org owner, admin token on no app", Principal{Org: "o", Bindings: []Binding{orgB(Owner)},
			Limits: []Limit{{Perms: adminScope, Apps: []string{}}}}, true},
		{"org owner, admin token, no app limit", Principal{Org: "o", Bindings: []Binding{orgB(Owner)},
			Limits: []Limit{{Perms: adminScope}}}, false},
		{"app owner a1, admin token on a1 a2", Principal{Org: "o", Bindings: []Binding{appB(Owner, "a1")},
			Limits: []Limit{{Perms: adminScope, Apps: []string{"a1", "a2"}}}}, true},
		{"app owner a1 a2, limit on a2", Principal{Org: "o", Bindings: []Binding{appB(Owner, "a1"), appB(Owner, "a2")},
			Limits: []Limit{{Perms: adminScope, Apps: []string{"a2"}}}}, true},
		{"integration admin", Principal{Org: "o", Bindings: []Binding{orgB(Owner)}, Integration: true,
			Limits: []Limit{{Perms: ScopeSet([]string{"admin"}, true)}}}, false},
		{"integration admin on a1", Principal{Org: "o", Bindings: []Binding{orgB(Owner)}, Integration: true,
			Limits: []Limit{{Perms: ScopeSet([]string{"admin"}, true), Apps: []string{"a1"}}}}, true},
		{"no bindings", Principal{Org: "o"}, true},
	}
	apps := []string{"", "a1", "a2"}
	for _, pr := range principals {
		for _, perm := range All() {
			set := az.Apps(ctx, pr.p, perm, "o")
			all, ids := set.All, set.IDs
			if !all && ids == nil {
				t.Errorf("%s %s: Apps gave nil ids", pr.name, perm)
			}
			for _, app := range apps {
				d := az.Can(ctx, Request{Principal: pr.p, Permission: perm, Org: "o", App: app})
				if app != "" && !perm.OrgOnly() {
					if in := all || slices.Contains(ids, app); in != d.Allow {
						t.Errorf("%s: %s on %s: Apps says %v, Can says %v", pr.name, perm, app, in, d.Allow)
					}
				}
				if app == "" && d.Allow && !all {
					t.Errorf("%s: %s allowed at org scope but Apps is not all", pr.name, perm)
				}
				if perm.OrgOnly() {
					if d.Allow != all {
						t.Errorf("%s: org-only %s on %q: Can says %v, Apps all %v", pr.name, perm, app, d.Allow, all)
					}
					if pr.appBound && d.Allow {
						t.Errorf("%s: app-scoped principal allowed org-only %s on %q", pr.name, perm, app)
					}
				}
				if pr.appBound && app == "" && d.Allow {
					t.Errorf("%s: app-scoped principal allowed %s at org scope", pr.name, perm)
				}
			}
			if perm.OrgOnly() && !all && len(ids) != 0 {
				t.Errorf("%s: org-only %s lists apps %v", pr.name, perm, ids)
			}
		}
	}
}

func TestReasonNeverNamesCredential(t *testing.T) {
	re := regexp.MustCompile(`^this needs (a permission|the [a-z.]+ permission( at organisation scope)?)$`)
	az := Builtin()
	denials := 0
	for _, c := range canCases() {
		d := az.Can(context.Background(), Request{Principal: c.p, Permission: c.perm, Org: c.org, App: c.app})
		if d.Allow {
			continue
		}
		denials++
		if !re.MatchString(d.Reason) {
			t.Errorf("%s: reason %q does not match %s", c.name, d.Reason, re)
		}
	}
	if denials == 0 {
		t.Fatal("no denials checked")
	}
}
