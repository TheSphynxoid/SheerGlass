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
		"org.read settings.read settings.write dns.write org.write members.invite tokens.manage"
	owner := "app.read env.read logs.read audit.read deploy env.write domain.write secrets.read secrets.write data.import app.manage app.move " +
		"org.read settings.read settings.write dns.write org.write members.invite members.manage tokens.manage org.delete"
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
	if n := len(All()); n != 21 {
		t.Errorf("len(All()) = %d, want 21", n)
	}
	for i, p := range All() {
		if p.OrgOnly() != (i >= 12) {
			t.Errorf("%s.OrgOnly() = %v", p, p.OrgOnly())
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
		{"perm-limited owner reads", permLimited, AppRead, "o", "a1", true},
		{"perm-limited owner cannot deploy", permLimited, Deploy, "o", "a1", false},
		{"other org denied", ownerOrg, AppRead, "other", "a1", false},
		{"empty org denied", Principal{Bindings: []Binding{orgB(Owner)}}, AppRead, "", "a1", false},
		{"no bindings denied", none, AppRead, "o", "a1", false},
		{"unknown role holds nothing", Principal{Org: "o", Bindings: []Binding{orgB("root")}}, AppRead, "o", "a1", false},
		{"unknown permission denied", ownerOrg, "root", "o", "", false},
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
	depA1 := Principal{Org: "o", Bindings: []Binding{appB(Deployer, "a1")}}
	for _, c := range []struct {
		perm Permission
		app  string
		want string
	}{
		{OrgRead, "", "this needs the org.read permission at organisation scope"},
		{Deploy, "", "this needs the deploy permission at organisation scope"},
		{Deploy, "a2", "this needs the deploy permission"},
		{TokensManage, "", "this needs the tokens.manage permission"},
	} {
		d := az.Can(context.Background(), Request{Principal: depA1, Permission: c.perm, Org: "o", App: c.app})
		if d.Allow || d.Reason != c.want {
			t.Errorf("%s on %q: %+v, want reason %q", c.perm, c.app, d, c.want)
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
		all, ids := az.Apps(ctx, c.p, c.perm, c.org)
		if all != c.wantAll || (!all && (ids == nil || !slices.Equal(ids, c.want))) {
			t.Errorf("%s: Apps = %v, %#v; want %v, %#v", c.name, all, ids, c.wantAll, c.want)
		}
	}
}

// TestAppsAgreesWithCan keeps Apps the same rule as Can, turned into a set.
func TestAppsAgreesWithCan(t *testing.T) {
	az := Builtin()
	ctx := context.Background()
	apps := []string{"a1", "a2", "a3"}
	for _, c := range canCases() {
		all, ids := az.Apps(ctx, c.p, c.perm, c.org)
		for _, app := range apps {
			can := az.Can(ctx, Request{Principal: c.p, Permission: c.perm, Org: c.org, App: app}).Allow
			if in := all || slices.Contains(ids, app); in != can {
				t.Errorf("%s: %s on %s: Apps says %v, Can says %v", c.name, c.perm, app, in, can)
			}
		}
	}
}

func TestReasonNeverNamesCredential(t *testing.T) {
	re := regexp.MustCompile(`^this needs the [a-z.]+ permission( at organisation scope)?$`)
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
