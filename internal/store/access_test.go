package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// memberRole is the members.role column of account in org, which nothing
// reads since v0.16.0.
func memberRole(t *testing.T, s *Store, org, account string) string {
	t.Helper()
	var role string
	if err := s.q.QueryRowContext(context.Background(), `SELECT role FROM members WHERE org_id=? AND account_id=?`, org, account).Scan(&role); err != nil {
		t.Fatal(err)
	}
	return role
}

// Every binding set leaves members.role empty: a rollback restores the
// upgrade's snapshot, never reads what v0.16.0 wrote.
func TestSetBindingsLeavesMembersRoleEmpty(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, c := range []struct {
		name string
		bs   []RoleBinding
		want string
	}{
		{"viewer@org", []RoleBinding{{RoleID: "viewer", ScopeKind: "org"}}, ""},
		{"deployer@app", []RoleBinding{{RoleID: "deployer", ScopeKind: "app", ScopeID: "x"}}, ""},
		{"viewer@org+deployer@app", []RoleBinding{{RoleID: "viewer", ScopeKind: "org"}, {RoleID: "deployer", ScopeKind: "app", ScopeID: "x"}}, ""},
		{"custom@org", []RoleBinding{{RoleID: "r-custom", ScopeKind: "org"}}, ""},
		{"two built-ins@org", []RoleBinding{{RoleID: "viewer", ScopeKind: "org"}, {RoleID: "admin", ScopeKind: "org"}}, ""},
	} {
		if err := scopeAll(s, "o").SetBindings(ctx, "acc", c.bs); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := memberRole(t, s, "o", "acc"); got != c.want {
			t.Errorf("%s: members.role = %q, want %q", c.name, got, c.want)
		}
		got, err := scopeAll(s, "o").Bindings(ctx, "acc")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(c.bs) {
			t.Errorf("%s: bindings = %+v, want %d (replaced, not added to)", c.name, got, len(c.bs))
		}
		for _, b := range got {
			if b.OrgID != "o" || b.PrincipalKind != "account" || b.PrincipalID != "acc" || b.CreatedAt.IsZero() {
				t.Errorf("%s: binding = %+v", c.name, b)
			}
		}
	}
	if ms, _ := scopeAll(s, "o").Members(ctx); len(ms) != 1 {
		t.Errorf("members = %+v, want one", ms)
	}
	// A row an older release wrote is emptied when its bindings are set.
	if _, err := s.q.ExecContext(ctx, `INSERT INTO members(org_id,account_id,role) VALUES('o','old','owner')`); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "o").SetMember(ctx, "old", "owner", ""); err != nil {
		t.Fatal(err)
	}
	if got := memberRole(t, s, "o", "old"); got != "" {
		t.Errorf("an older row: members.role = %q, want empty", got)
	}
}

func TestSetBindingsRefusesBadBindings(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := scopeAll(s, "o").SetMember(ctx, "acc", "admin", ""); err != nil {
		t.Fatal(err)
	}
	for name, bs := range map[string][]RoleBinding{
		"none":           nil,
		"no role":        {{ScopeKind: "org"}},
		"app without id": {{RoleID: "viewer", ScopeKind: "app"}},
		"org with an id": {{RoleID: "viewer", ScopeKind: "org", ScopeID: "x"}},
		"unknown scope":  {{RoleID: "viewer", ScopeKind: "env", ScopeID: "x"}},
	} {
		if err := scopeAll(s, "o").SetBindings(ctx, "acc", bs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A refused change leaves what was there.
	if bs, _ := scopeAll(s, "o").Bindings(ctx, "acc"); len(bs) != 1 || bs[0].RoleID != "admin" {
		t.Errorf("bindings = %+v", bs)
	}
	if got := memberRole(t, s, "o", "acc"); got != "" {
		t.Errorf("members.role = %q", got)
	}
}

func TestSetMemberWritesTheOrgBinding(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := scopeAll(s, "o").SetBindings(ctx, "acc", []RoleBinding{{RoleID: "deployer", ScopeKind: "app", ScopeID: "x"}}); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "o").SetMember(ctx, "acc", "viewer", ""); err != nil {
		t.Fatal(err)
	}
	bs, err := scopeAll(s, "o").Bindings(ctx, "acc")
	if err != nil {
		t.Fatal(err)
	}
	if len(bs) != 1 || bs[0].RoleID != "viewer" || bs[0].ScopeKind != "org" || bs[0].ScopeID != "" {
		t.Errorf("bindings = %+v, want one viewer@org", bs)
	}
	if got := memberRole(t, s, "o", "acc"); got != "" {
		t.Errorf("members.role = %q", got)
	}
	// Another organisation's bindings are its own.
	if err := scopeAll(s, "p").SetMember(ctx, "acc", "owner", ""); err != nil {
		t.Fatal(err)
	}
	if bs, _ := scopeAll(s, "o").Bindings(ctx, "acc"); len(bs) != 1 || bs[0].RoleID != "viewer" {
		t.Errorf("o's bindings = %+v", bs)
	}
}

func TestRemoveMemberTakesItsBindings(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := scopeAll(s, "o").SetBindings(ctx, "acc", []RoleBinding{{RoleID: "viewer", ScopeKind: "org"}, {RoleID: "deployer", ScopeKind: "app", ScopeID: "x"}}); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "p").SetMember(ctx, "acc", "viewer", ""); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "o").RemoveMember(ctx, "acc"); err != nil {
		t.Fatal(err)
	}
	if bs, err := scopeAll(s, "o").Bindings(ctx, "acc"); err != nil || len(bs) != 0 {
		t.Errorf("bindings left = %+v, %v", bs, err)
	}
	if bs, _ := scopeAll(s, "p").Bindings(ctx, "acc"); len(bs) != 1 {
		t.Errorf("p's bindings = %+v", bs)
	}
	if err := scopeAll(s, "o").RemoveMember(ctx, "acc"); !errors.Is(err, ErrNotFound) {
		t.Errorf("remove again = %v", err)
	}
}

func TestEnsureAppStable(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a, err := scopeAll(s, "o").EnsureApp(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	b, err := scopeAll(s, "o").EnsureApp(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == "" || a.ID != b.ID || !a.CreatedAt.Equal(b.CreatedAt) || a.OrgID != "o" || a.Name != "web" {
		t.Errorf("first %+v, second %+v", a, b)
	}
	c, err := scopeAll(s, "p").EnsureApp(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	if c.ID == a.ID {
		t.Errorf("another org's web got the same id %q", c.ID)
	}
	if id, err := s.AppIDByName(ctx, "o", "web"); err != nil || id != a.ID {
		t.Errorf("AppIDByName = %q, %v", id, err)
	}
	if _, err := s.AppIDByName(ctx, "o", "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown app = %v", err)
	}
	if _, err := scopeAll(s, "o").EnsureApp(ctx, ""); err == nil {
		t.Error("an app with no name was made")
	}
}

// A limit with no app left loads as an empty, non-nil slice: nil would
// mean every app and widen the token or grant.
func TestAppLimitWithNoAppsLoadsEmptyNotNil(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	exp := time.Now().Add(time.Hour)

	if _, err := putToken(s, ctx, APIToken{Hash: "none", OrgID: "o", Kind: "personal", Scopes: []string{"read"}, Apps: []string{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := putToken(s, ctx, APIToken{Hash: "all", OrgID: "o", Kind: "personal", Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := putToken(s, ctx, APIToken{Hash: "two", OrgID: "o", Kind: "personal", Scopes: []string{"read"}, Apps: []string{"a1", "a2"}}); err != nil {
		t.Fatal(err)
	}
	check := func(what string, got []string, want []string) {
		t.Helper()
		if (got == nil) != (want == nil) || !slices.Equal(got, want) {
			t.Errorf("%s: apps = %#v, want %#v", what, got, want)
		}
	}
	for hash, want := range map[string][]string{"none": {}, "all": nil, "two": {"a1", "a2"}} {
		tok, err := s.APIToken(ctx, hash)
		if err != nil {
			t.Fatal(err)
		}
		check("token "+hash, tok.Apps, want)
	}
	toks, err := scopeAll(s, "o").APITokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var empty, every, two int
	for _, tok := range toks {
		switch {
		case tok.Apps == nil:
			every++
		case len(tok.Apps) == 0:
			empty++
		case slices.Equal(tok.Apps, []string{"a1", "a2"}):
			two++
		}
	}
	if len(toks) != 3 || empty != 1 || every != 1 || two != 1 {
		t.Errorf("listing apps: %d tokens, %d none, %d every, %d two", len(toks), empty, every, two)
	}
	// A limit whose rows were all taken away in SQL ('[]') is still none.
	if _, err := s.q.ExecContext(ctx, `UPDATE api_tokens SET apps='[]' WHERE hash='two'`); err != nil {
		t.Fatal(err)
	}
	tok, err := s.APIToken(ctx, "two")
	if err != nil {
		t.Fatal(err)
	}
	check("token two emptied", tok.Apps, []string{})
	if got, err := scopeAll(s, "o").APITokenByID(ctx, tok.ID); err != nil {
		t.Fatal(err)
	} else {
		check("token two by id", got.Apps, []string{})
	}

	if err := putGrant(s, ctx, AgentGrant{ID: "g", OrgID: "o", AccountID: "acc", ClientID: "c", Scopes: []string{"read"}, Apps: []string{}, ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	g, err := s.Grant(ctx, "g")
	if err != nil {
		t.Fatal(err)
	}
	check("grant", g.Apps, []string{})

	if err := s.PutCode(ctx, OAuthCode{Hash: "c", Kind: "code", ClientID: "c", State: "pending", Apps: []string{}, ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	c, err := s.CodeByHash(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	check("code", c.Apps, []string{})

	if err := putInvite(s, ctx, Invite{Hash: "i", OrgID: "o", Role: "viewer", CreatedBy: "acc", Apps: []string{}, ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	inv, err := s.TakeInvite(ctx, "i", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	check("invite", inv.Apps, []string{})

	// A value that does not parse fails closed, and its error names no value.
	if _, err := s.q.ExecContext(ctx, `UPDATE api_tokens SET apps='not json' WHERE hash='all'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.APIToken(ctx, "all"); err == nil {
		t.Error("a malformed app limit loaded")
	}
	if _, err := s.q.ExecContext(ctx, `UPDATE api_tokens SET apps='null' WHERE hash='all'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.APIToken(ctx, "all"); err == nil {
		t.Error("a null app limit loaded")
	}
}

func TestHoldKeepsItsApp(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	h := ApprovalHold{ID: "h1", OrgID: "o", GrantID: "g", AccountID: "acc", Method: "Deploy", RequestHash: "r",
		State: "pending", AppID: "app1", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := putHold(s, ctx, h); err != nil {
		t.Fatal(err)
	}
	h.ID = "h2"
	if ok, err := putHoldCapped(s, ctx, h, 5); err != nil || !ok {
		t.Fatalf("capped = %v, %v", ok, err)
	}
	for _, id := range []string{"h1", "h2"} {
		got, err := s.Hold(ctx, id)
		if err != nil || got.AppID != "app1" {
			t.Errorf("%s: app = %q, %v", id, got.AppID, err)
		}
	}
}

func TestDeleteOrgTakesAccessRecords(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	o, err := s.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.CreateOrg(ctx, "other", "Other")
	if err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{o.ID, other.ID} {
		if _, err := scopeAll(s, org).EnsureApp(ctx, "web"); err != nil {
			t.Fatal(err)
		}
		if err := scopeAll(s, org).SetMember(ctx, "acc", "owner", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := s.q.ExecContext(ctx, `INSERT INTO roles(id,org_id,name,created_at,created_by) VALUES(?,?,'ops',1,'acc')`, "r-"+org, org); err != nil {
			t.Fatal(err)
		}
		if _, err := s.q.ExecContext(ctx, `INSERT INTO role_permissions(role_id,permission) VALUES(?,'deploy')`, "r-"+org); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteOrg(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := s.q.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, table := range []string{"apps", "roles", "role_bindings"} {
		if n := count(`SELECT COUNT(*) FROM `+table+` WHERE org_id=?`, o.ID); n != 0 {
			t.Errorf("%s: %d rows left", table, n)
		}
		if n := count(`SELECT COUNT(*) FROM `+table+` WHERE org_id=?`, other.ID); n != 1 {
			t.Errorf("%s: other org has %d rows, want 1", table, n)
		}
	}
	if n := count(`SELECT COUNT(*) FROM role_permissions WHERE role_id=?`, "r-"+o.ID); n != 0 {
		t.Errorf("role_permissions: %d rows left", n)
	}
	if n := count(`SELECT COUNT(*) FROM role_permissions WHERE role_id=?`, "r-"+other.ID); n != 1 {
		t.Errorf("other org's role_permissions: %d rows", n)
	}
}
