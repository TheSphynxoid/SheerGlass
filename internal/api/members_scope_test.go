package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// scopeApps gives org the apps called names and returns their ids by name.
func scopeApps(t *testing.T, st *store.Store, names ...string) map[string]string {
	t.Helper()
	ids := map[string]string{}
	for _, n := range names {
		a, err := allApps(st, org).EnsureApp(context.Background(), n)
		if err != nil {
			t.Fatal(err)
		}
		ids[n] = a.ID
	}
	return ids
}

// boundActor makes account name a member of org with bindings bs alone
// (no organisation binding unless bs has one) and returns its session's
// actor.
func boundActor(t *testing.T, f *fixture, name string, bs ...store.RoleBinding) Actor {
	t.Helper()
	ctx := context.Background()
	acc, err := f.st.CreateAccount(ctx, name, "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, org).SetBindings(ctx, acc.ID, bs); err != nil {
		t.Fatal(err)
	}
	a, err := f.srv.Service().SessionActor(ctx, acc.ID, org)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func appBinding(role Role, id string) store.RoleBinding {
	return store.RoleBinding{RoleID: string(role), ScopeKind: store.ScopeKindApp, ScopeID: id}
}

func orgBinding(role Role) store.RoleBinding {
	return store.RoleBinding{RoleID: string(role), ScopeKind: store.ScopeKindOrg}
}

// bindingsOf is account name's bindings in org, as role@scope strings
// (role@org, role@<app id>), sorted.
func bindingsOf(t *testing.T, st *store.Store, name string) []string {
	t.Helper()
	ctx := context.Background()
	acc, err := st.AccountByName(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	bs, err := allApps(st, org).Bindings(ctx, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, b := range bs {
		scope := "org"
		if b.ScopeKind == store.ScopeKindApp {
			scope = b.ScopeID
		}
		out = append(out, b.RoleID+"@"+scope)
	}
	slices.Sort(out)
	return out
}

// wantRefusal fails unless err is of kind k and its message holds every
// one of parts.
func wantRefusal(t *testing.T, what string, err error, k Kind, parts ...string) {
	t.Helper()
	wantKind(t, what, err, k)
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("%s: %q does not say %q", what, err, p)
		}
	}
}

// A granter gives a role at a scope only when it holds every permission of
// the role there: an admin changes no one's access and invites no owner;
// an owner on app x alone grants nothing, and is told y does not exist as
// an unknown app would be; an app-scoped member invites no one.
func TestGrantNeverExceedsGranter(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	ids := scopeApps(t, f.st, "x", "y")
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	adam := memberActor(t, f.st, org, "adam", RoleAdmin)
	memberActor(t, f.st, org, "vic", RoleViewer)

	wantRefusal(t, "admin sets a role", errOf(svc.SetMemberAccess(ctx, adam, "vic", AccessRequest{Role: RoleDeployer})),
		KindForbidden, "members.manage")
	wantRefusal(t, "admin sets a role on x", errOf(svc.SetMemberAccess(ctx, adam, "vic", AccessRequest{Role: RoleViewer, Apps: []string{"x"}})),
		KindForbidden, "members.manage")
	wantRefusal(t, "admin unsets", errOf(svc.RemoveMemberAccess(ctx, adam, "vic", "")), KindForbidden, "members.manage")
	_, err := svc.CreateInvite(ctx, adam, InviteRequest{Role: RoleOwner})
	wantRefusal(t, "admin invites an owner", err, KindForbidden, "members.manage")
	if _, err := svc.CreateInvite(ctx, adam, InviteRequest{Role: RoleAdmin, Apps: []string{"x"}}); err != nil {
		t.Errorf("admin invites an admin on x: %v", err)
	}

	// oscar is owner on x alone.
	oscar := boundActor(t, f, "oscar", appBinding(RoleOwner, ids["x"]))
	for _, app := range []string{"y", "nosuch"} {
		wantRefusal(t, "app owner grants on "+app,
			errOf(svc.SetMemberAccess(ctx, oscar, "vic", AccessRequest{Role: RoleViewer, Apps: []string{app}})),
			KindNotFound, fmt.Sprintf(`app %q not found`, app))
		wantRefusal(t, "app owner unsets on "+app, errOf(svc.RemoveMemberAccess(ctx, oscar, "vic", app)),
			KindNotFound, fmt.Sprintf(`app %q not found`, app))
		_, err := svc.CreateInvite(ctx, oscar, InviteRequest{Role: RoleViewer, Apps: []string{app}})
		wantRefusal(t, "app owner invites on "+app, err, KindNotFound, fmt.Sprintf(`app %q not found`, app))
	}
	wantRefusal(t, "app owner grants at the organisation",
		errOf(svc.SetMemberAccess(ctx, oscar, "vic", AccessRequest{Role: RoleViewer})),
		KindForbidden, "members.manage permission at organisation scope")
	wantRefusal(t, "app owner grants on x",
		errOf(svc.SetMemberAccess(ctx, oscar, "vic", AccessRequest{Role: RoleViewer, Apps: []string{"x"}})),
		KindForbidden, "members.manage permission at organisation scope")
	_, err = svc.CreateInvite(ctx, oscar, InviteRequest{Role: RoleViewer})
	wantRefusal(t, "app owner invites at the organisation", err, KindForbidden, "members.invite permission at organisation scope")
	_, err = svc.CreateInvite(ctx, oscar, InviteRequest{Role: RoleViewer, Apps: []string{"x"}})
	wantRefusal(t, "app owner invites on x", err, KindForbidden, "members.invite")

	// An owner whose token lacks secrets.read gives viewer on x, never admin.
	narrow := olive
	narrow.Access.Limits = []authz.Limit{{Perms: roleSet(RoleOwner) &^ authz.SetOf(authz.SecretsRead)}}
	if err := errOf(svc.SetMemberAccess(ctx, narrow, "vic", AccessRequest{Role: RoleViewer, Apps: []string{"x"}})); err != nil {
		t.Errorf("narrowed owner gives viewer on x: %v", err)
	}
	wantRefusal(t, "narrowed owner gives admin on x",
		errOf(svc.SetMemberAccess(ctx, narrow, "vic", AccessRequest{Role: RoleAdmin, Apps: []string{"x"}})),
		KindForbidden, "admin on x", "secrets.read")
	_, err = svc.CreateInvite(ctx, narrow, InviteRequest{Role: RoleAdmin})
	wantRefusal(t, "narrowed owner invites an admin", err, KindForbidden, "secrets.read")

	// The owner grants and invites on x; vic keeps viewer on the
	// organisation.
	if err := errOf(svc.SetMemberAccess(ctx, olive, "vic", AccessRequest{Role: RoleDeployer, Apps: []string{"x", "x"}})); err != nil {
		t.Fatal(err)
	}
	if got, want := bindingsOf(t, f.st, "vic"), []string{"deployer@" + ids["x"], "viewer@org"}; !slices.Equal(got, want) {
		t.Errorf("vic = %v, want %v", got, want)
	}
	es := auditEntries(t, f, org, "member.access")
	if len(es) == 0 || fmt.Sprint(es[len(es)-1].Data["apps"]) != "[x]" || es[len(es)-1].Data["role"] != "deployer" {
		t.Errorf("member.access = %+v", es)
	}
}

// The last organisation owner is neither narrowed nor unset, whatever app
// roles it holds; a second organisation owner lets it go.
func TestLastOrgOwnerKept(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	ids := scopeApps(t, f.st, "x")
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	// An app role does not narrow the organisation role.
	if err := errOf(svc.SetMemberAccess(ctx, olive, "olive", AccessRequest{Role: RoleViewer, Apps: []string{"x"}})); err != nil {
		t.Fatal(err)
	}
	wantRefusal(t, "sole owner narrowed", errOf(svc.SetMemberAccess(ctx, olive, "olive", AccessRequest{Role: RoleAdmin})),
		KindConflict, "last owner")
	wantRefusal(t, "sole owner unset", errOf(svc.RemoveMemberAccess(ctx, olive, "olive", "")), KindConflict, "last owner")
	wantRefusal(t, "sole owner removed", errOf(svc.RemoveMember(ctx, olive, "olive")), KindConflict, "last owner")
	if got, want := bindingsOf(t, f.st, "olive"), []string{"owner@org", "viewer@" + ids["x"]}; !slices.Equal(got, want) {
		t.Errorf("olive = %v, want %v", got, want)
	}
	// An owner on an app alone is no organisation owner.
	boundActor(t, f, "otto", appBinding(RoleOwner, ids["x"]))
	wantRefusal(t, "owner of x does not count", errOf(svc.SetMemberAccess(ctx, olive, "olive", AccessRequest{Role: RoleAdmin})),
		KindConflict, "last owner")
	if err := errOf(svc.SetMemberAccess(ctx, olive, "otto", AccessRequest{Role: RoleOwner})); err != nil {
		t.Fatal(err)
	}
	if err := errOf(svc.RemoveMemberAccess(ctx, olive, "olive", "")); err != nil {
		t.Fatalf("unset with a second owner: %v", err)
	}
	if got, want := bindingsOf(t, f.st, "olive"), []string{"viewer@" + ids["x"]}; !slices.Equal(got, want) {
		t.Errorf("olive = %v, want %v", got, want)
	}
	// The last binding goes with members remove.
	oona := memberActor(t, f.st, org, "oona", RoleOwner)
	wantRefusal(t, "last binding unset", errOf(svc.RemoveMemberAccess(ctx, oona, "olive", "x")), KindConflict, "members remove")
	wantRefusal(t, "no such binding", errOf(svc.RemoveMemberAccess(ctx, oona, "olive", "")), KindNotFound, "no access")
	if es := auditEntries(t, f, org, "member.unset"); len(es) != 1 || es[0].Target != "olive" || es[0].Data["role"] != "owner" {
		t.Errorf("member.unset = %+v", es)
	}
}

// legacyBits is the v0.14.0 permission bits whose every new permission p
// holds at organisation scope: read is a viewer's set, and so on.
func legacyBits(p authz.Principal) legacyPerm {
	have := orgSet(p, org)
	var out legacyPerm
	for bit, needs := range map[legacyPerm]authz.Set{
		legacyPermRead:   roleSet(RoleViewer),
		legacyPermDeploy: authz.SetOf(authz.Deploy, authz.EnvWrite, authz.DomainWrite),
		legacyPermWrite: authz.SetOf(authz.DataImport, authz.AppManage, authz.DNSWrite, authz.OrgWrite, authz.MembersInvite,
			authz.TokensManage),
		legacyPermSecrets:   authz.SetOf(authz.SecretsRead, authz.SecretsWrite, authz.SettingsWrite),
		legacyPermMembers:   authz.SetOf(authz.MembersManage),
		legacyPermDeleteOrg: authz.SetOf(authz.OrgDelete),
	} {
		if have.Covers(needs) {
			out |= bit
		}
	}
	return out
}

// Going back to v0.14.0 reads members.role alone. For every set of bindings
// the new code writes (one or two of the four roles on the organisation,
// x or y; at most one organisation role and one role per app), the role
// v0.14.0 would read never gives more than the member's organisation
// access gives now: an app role never becomes an organisation one.
func TestRollbackFailsClosed(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	ids := scopeApps(t, f.st, "x", "y")
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	roles := []Role{RoleOwner, RoleAdmin, RoleDeployer, RoleViewer}
	type binding struct {
		role  Role
		scope string // "" for the organisation, else the app's name
	}
	var single []binding
	for _, r := range roles {
		for _, sc := range []string{"", "x", "y"} {
			single = append(single, binding{r, sc})
		}
	}
	var sets [][]binding
	for i, b := range single {
		sets = append(sets, []binding{b})
		for _, c := range single[i+1:] {
			if b.scope != c.scope { // one role per scope
				sets = append(sets, []binding{b, c})
			}
		}
	}
	if len(sets) != 12+48 {
		t.Fatalf("%d sets", len(sets))
	}
	for n, set := range sets {
		name := fmt.Sprintf("rb%d", n)
		memberActor(t, f.st, org, name, RoleViewer)
		var want []string
		var orgRole Role
		for _, b := range set {
			if b.scope == "" {
				orgRole = b.role
				want = append(want, string(b.role)+"@org")
				continue
			}
			want = append(want, string(b.role)+"@"+ids[b.scope])
			if err := errOf(svc.SetMemberAccess(ctx, olive, name, AccessRequest{Role: b.role, Apps: []string{b.scope}})); err != nil {
				t.Fatalf("%v: %v", set, err)
			}
		}
		if orgRole != "" {
			if err := errOf(svc.SetMemberAccess(ctx, olive, name, AccessRequest{Role: orgRole})); err != nil {
				t.Fatalf("%v: %v", set, err)
			}
		} else if err := errOf(svc.RemoveMemberAccess(ctx, olive, name, "")); err != nil {
			t.Fatalf("%v: %v", set, err)
		}
		slices.Sort(want)
		if got := bindingsOf(t, f.st, name); !slices.Equal(got, want) {
			t.Fatalf("%v: bindings %v, want %v", set, got, want)
		}
		acc, err := f.st.AccountByName(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		m, err := allApps(f.st, org).Member(ctx, acc.ID)
		if err != nil {
			t.Fatal(err)
		}
		p, err := svc.loadAccess(ctx, org, acc.ID)
		if err != nil {
			t.Fatal(err)
		}
		oracle, now := legacyRole(m.Role).Perms(), legacyBits(p)
		if !now.Has(oracle) {
			t.Errorf("%v: members.role %q gives %s after a rollback, more than the organisation access %s", set, m.Role, oracle, now)
		}
		if orgRole == "" && m.Role != "" {
			t.Errorf("%v: members.role = %q, want none", set, m.Role)
		}
	}
}

// An app-scoped member is listed only itself: never the member list, nor
// an app outside its scope. An organisation reader is listed every
// binding.
func TestAppScopedMemberSeesOnlySelf(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	ids := scopeApps(t, f.st, "x", "y")
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	memberActor(t, f.st, org, "olga", RoleAdmin)
	dee := boundActor(t, f, "dee", appBinding(RoleDeployer, ids["x"]))
	ms, err := svc.Members(ctx, dee)
	if err != nil {
		t.Fatal(err)
	}
	if want := []BindingView{{Account: "dee", Role: RoleDeployer, App: "x"}}; !slices.Equal(ms, want) {
		t.Errorf("dee's Members = %+v, want %+v", ms, want)
	}
	tok := putToken(t, f.st, org, dee.Account, kindPersonal, "laptop", []string{"read"}, time.Time{})
	code, _, body := f.call(t, tok, http.MethodGet, "/v1/org/members", "", nil)
	if code != http.StatusOK || strings.Contains(body, "olga") || strings.Contains(body, "olive") || !strings.Contains(body, `"app":"x"`) {
		t.Errorf("GET /v1/org/members as dee = %d %s", code, body)
	}
	if code, _, body := f.call(t, tok, http.MethodGet, "/v1/roles", "", nil); code != http.StatusOK || !strings.Contains(body, `"members.manage"`) {
		t.Errorf("GET /v1/roles as dee = %d %s", code, body)
	}

	ms, err = svc.Members(ctx, olive)
	if err != nil {
		t.Fatal(err)
	}
	want := []BindingView{{Account: "dee", Role: RoleDeployer, App: "x"}, {Account: "olga", Role: RoleAdmin}, {Account: "olive", Role: RoleOwner}}
	if !slices.Equal(ms, want) {
		t.Errorf("olive's Members = %+v, want %+v", ms, want)
	}
	rs, err := svc.Roles(ctx, dee)
	if err != nil || len(rs) != 4 || rs[0].ID != RoleOwner || rs[3].ID != RoleViewer ||
		!slices.Equal(rs[3].Permissions, []string{"app.read", "env.read", "logs.read", "audit.read", "org.read", "settings.read"}) {
		t.Errorf("Roles = %+v, %v", rs, err)
	}
}

// Every change of a member's access ends its tokens and sessions in the
// organisation, as a role change does.
func TestAccessChangeRevokesTokens(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	scopeApps(t, f.st, "x")
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	dee := memberActor(t, f.st, org, "dee", RoleDeployer)
	tok := putToken(t, f.st, org, dee.Account, kindPersonal, "laptop", []string{"deploy"}, time.Time{})
	if code, _ := postAs(t, f, http.MethodGet, "/v1/apps", tok, ""); code != http.StatusOK {
		t.Fatalf("token before = %d", code)
	}
	ch, err := svc.SetMemberAccess(ctx, olive, "dee", AccessRequest{Role: RoleViewer, Apps: []string{"x"}})
	if err != nil || ch.TokensRevoked != 1 {
		t.Fatalf("SetMemberAccess = %+v, %v", ch, err)
	}
	if code, _ := postAs(t, f, http.MethodGet, "/v1/apps", tok, ""); code != http.StatusUnauthorized {
		t.Errorf("old token after an app role = %d, want 401", code)
	}
	tok2 := putToken(t, f.st, org, dee.Account, kindPersonal, "again", []string{"read"}, time.Time{})
	if ch, err := svc.RemoveMemberAccess(ctx, olive, "dee", "x"); err != nil || ch.TokensRevoked != 1 {
		t.Fatalf("RemoveMemberAccess = %+v, %v", ch, err)
	}
	if code, _ := postAs(t, f, http.MethodGet, "/v1/apps", tok2, ""); code != http.StatusUnauthorized {
		t.Errorf("old token after unset = %d, want 401", code)
	}
	// The same access again changes nothing and ends nothing.
	tok3 := putToken(t, f.st, org, dee.Account, kindPersonal, "third", []string{"read"}, time.Time{})
	if ch, err := svc.SetMemberAccess(ctx, olive, "dee", AccessRequest{Role: RoleDeployer}); err != nil || ch.TokensRevoked != 0 {
		t.Fatalf("same access = %+v, %v", ch, err)
	}
	if code, _ := postAs(t, f, http.MethodGet, "/v1/apps", tok3, ""); code != http.StatusOK {
		t.Errorf("token after no change = %d", code)
	}
}

// An app-scoped invite makes a member with its role on those apps alone,
// and an invite whose apps are all gone is refused, never widened to the
// organisation.
func TestAppInviteBindsItsApps(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	ids := scopeApps(t, f.st, "x", "y")
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	code, err := svc.CreateInvite(ctx, olive, InviteRequest{Role: RoleDeployer, Apps: []string{"x", "y"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.AcceptInvite(ctx, code, "dana", "a-long-password-1", ""); err != nil {
		t.Fatal(err)
	}
	want := []string{"deployer@" + ids["x"], "deployer@" + ids["y"]}
	slices.Sort(want)
	if got := bindingsOf(t, f.st, "dana"); !slices.Equal(got, want) {
		t.Errorf("dana = %v, want %v", got, want)
	}
	if es := auditEntries(t, f, org, "invite.create"); len(es) != 1 || fmt.Sprint(es[0].Data["apps"]) != "[x y]" {
		t.Errorf("invite.create = %+v", es)
	}
	if es := auditEntries(t, f, org, "member.join"); len(es) != 1 || fmt.Sprint(es[0].Data["apps"]) != "[x y]" {
		t.Errorf("member.join = %+v", es)
	}

	code, err = svc.CreateInvite(ctx, olive, InviteRequest{Role: RoleViewer, Apps: []string{"y"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DELETE FROM apps WHERE id=?`, ids["y"]); err != nil {
		t.Fatal(err)
	}
	_, _, err = svc.AcceptInvite(ctx, code, "gus", "a-long-password-1", "")
	wantRefusal(t, "invite to a deleted app", err, KindConflict, "no longer exist")
	if _, err := f.st.AccountByName(ctx, "gus"); err == nil {
		t.Error("gus was created")
	}
}

// An empty list of apps, on a member's access or an invite, is no app at
// all, never the organisation: it is refused, over the API as from the
// service, and nothing changes. The wire types send an empty list (so the
// server sees it) and leave out a nil one (organisation scope).
func TestEmptyAppListIsRefused(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	scopeApps(t, f.st, "x")
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	memberActor(t, f.st, org, "vic", RoleViewer)
	tok := putToken(t, f.st, org, olive.Account, kindPersonal, "laptop", []string{"admin"}, time.Time{})
	pending := func() int {
		t.Helper()
		n, err := f.st.PendingInvites(ctx, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := pending()

	wantRefusal(t, "members set with apps []", errOf(svc.SetMemberAccess(ctx, olive, "vic", AccessRequest{Role: RoleAdmin, Apps: []string{}})),
		KindInvalid, "at least one app")
	_, err := svc.CreateInvite(ctx, olive, InviteRequest{Role: RoleAdmin, Apps: []string{}})
	wantRefusal(t, "an invite with apps []", err, KindInvalid, "at least one app")
	for _, c := range []struct{ method, path, body string }{
		{"PUT", "/v1/org/members/vic", `{"role":"admin","apps":[]}`},
		{"POST", "/v1/org/invites", `{"role":"admin","apps":[]}`},
	} {
		if code, _, b := f.call(t, tok, c.method, c.path, c.body, nil); code != http.StatusBadRequest || !strings.Contains(b, "at least one app") {
			t.Errorf("%s %s %s = %d %s, want 400", c.method, c.path, c.body, code, b)
		}
	}
	if got := bindingsOf(t, f.st, "vic"); !slices.Equal(got, []string{"viewer@org"}) {
		t.Errorf("vic's bindings = %v, want viewer@org alone", got)
	}
	if n := pending(); n != before {
		t.Errorf("pending invites = %d, want %d: no invite made", n, before)
	}

	for _, c := range []struct {
		v    any
		want string
	}{
		{AccessRequest{Role: RoleAdmin}, `{"role":"admin"}`},
		{AccessRequest{Role: RoleAdmin, Apps: []string{}}, `{"role":"admin","apps":[]}`},
		{InviteRequest{Role: RoleAdmin}, `{"role":"admin"}`},
		{InviteRequest{Role: RoleAdmin, Apps: []string{}}, `{"role":"admin","apps":[]}`},
	} {
		if got := jsonBody(c.v); got != c.want {
			t.Errorf("%#v as JSON = %s, want %s", c.v, got, c.want)
		}
	}
}
