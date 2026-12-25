package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// memberActor creates account name with role in org and returns it acting
// with its role's full perms.
func memberActor(t *testing.T, st *store.Store, org, name string, role Role) Actor {
	t.Helper()
	acc := putMember(t, st, org, name, role, false)
	return Actor{Org: org, Name: name, Account: acc.ID, Access: testAccess(org, acc.ID, role), Source: audit.SourceCLI}
}

// wantKind fails unless err is a ServiceError of kind k.
func wantKind(t *testing.T, what string, err error, k Kind) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: no error, want kind %d", what, k)
	}
	if got := kindOf(err); got != k {
		t.Fatalf("%s: err = %v (kind %d), want kind %d", what, err, got, k)
	}
}

// auditEntries returns the entries of org's log with action.
func auditEntries(t *testing.T, f *fixture, org, action string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, org), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Entry
	for _, e := range es {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func TestAdminCannotGrantOwner(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	memberActor(t, f.st, org, "olive", RoleOwner)
	admin := memberActor(t, f.st, org, "adam", RoleAdmin)
	memberActor(t, f.st, org, "vic", RoleViewer)
	// An admin lacks members.manage: no role change at all.
	wantKind(t, "admin sets owner", errOf(svc.SetMemberAccess(ctx, admin, "vic", AccessRequest{Role: RoleOwner})), KindForbidden)
	wantKind(t, "admin sets viewer", errOf(svc.SetMemberAccess(ctx, admin, "vic", AccessRequest{Role: RoleDeployer})), KindForbidden)
	// Nor may an admin invite an owner, though it may invite an admin.
	if _, err := svc.CreateInvite(ctx, admin, InviteRequest{Role: RoleOwner}); kindOf(err) != KindForbidden {
		t.Errorf("admin invites owner: %v", err)
	}
	if _, err := svc.CreateInvite(ctx, admin, InviteRequest{Role: RoleAdmin}); err != nil {
		t.Errorf("admin invites admin: %v", err)
	}
	// A deployer invites no one.
	dep := memberActor(t, f.st, org, "dee", RoleDeployer)
	if _, err := svc.CreateInvite(ctx, dep, InviteRequest{Role: RoleViewer}); kindOf(err) != KindForbidden {
		t.Errorf("deployer invites: %v", err)
	}
	if m, _ := svc.Members(ctx, admin); roleOf(m, "vic") != RoleViewer {
		t.Errorf("vic's role changed: %+v", m)
	}
}

func roleOf(ms []BindingView, name string) Role {
	for _, m := range ms {
		if m.Account == name && m.App == "" {
			return m.Role
		}
	}
	return ""
}

func TestLastOwnerCannotLeave(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := memberActor(t, f.st, org, "olive", RoleOwner)
	wantKind(t, "sole owner leaves", errOf(svc.RemoveMember(ctx, owner, "olive")), KindConflict)
	wantKind(t, "sole owner demoted", errOf(svc.SetMemberAccess(ctx, owner, "olive", AccessRequest{Role: RoleAdmin})), KindConflict)
	// With a second owner, the first may step down and the second leave.
	memberActor(t, f.st, org, "otto", RoleOwner)
	if err := errOf(svc.RemoveMember(ctx, owner, "otto")); err != nil {
		t.Fatalf("remove second owner: %v", err)
	}
	wantKind(t, "sole owner leaves again", errOf(svc.RemoveMember(ctx, owner, "olive")), KindConflict)
	m, err := svc.Members(ctx, owner)
	if err != nil || len(m) != 1 || m[0].Account != "olive" || m[0].Role != RoleOwner {
		t.Errorf("members = %+v, %v", m, err)
	}
	if len(auditEntries(t, f, org, "member.remove")) != 1 {
		t.Errorf("member.remove not audited once")
	}
}

func TestRoleChangeRevokesTokensAndSessions(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := memberActor(t, f.st, org, "olive", RoleOwner)
	dee := memberActor(t, f.st, org, "dee", RoleDeployer)
	tok := putToken(t, f.st, org, dee.Account, kindPersonal, "laptop", []string{"deploy"}, time.Time{})
	keep := putToken(t, f.st, "elsewhere", dee.Account, kindPersonal, "other", []string{"read"}, time.Time{})
	for _, o := range []string{org, "elsewhere"} {
		if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
			o, "sess-"+o, time.Now().UnixNano(), time.Now().UnixNano(), dee.Account); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewClient(f.http.URL, tok).Apps(ctx); err != nil {
		t.Fatalf("token before: %v", err)
	}
	if err := errOf(svc.SetMemberAccess(ctx, owner, "dee", AccessRequest{Role: RoleViewer})); err != nil {
		t.Fatal(err)
	}
	code, _ := postAs(t, f, http.MethodGet, "/v1/apps", tok, "")
	if code != http.StatusUnauthorized {
		t.Errorf("demoted member's old token = %d, want 401", code)
	}
	var n int
	if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE account_id=? AND org_id=?`, dee.Account, org).Scan(&n); err != nil || n != 0 {
		t.Errorf("sessions in org left = %d, %v", n, err)
	}
	if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE account_id=? AND org_id=?`, dee.Account, "elsewhere").Scan(&n); err != nil || n != 1 {
		t.Errorf("sessions elsewhere left = %d, %v", n, err)
	}
	if _, err := f.st.APIToken(ctx, hashToken(keep)); err != nil {
		t.Errorf("token in another org revoked: %v", err)
	}
	es := auditEntries(t, f, org, "member.access")
	if len(es) != 1 || es[0].Target != "dee" || es[0].Data["role"] != "viewer" {
		t.Errorf("member.access audit = %+v", es)
	}
	// Removal revokes too.
	tok2 := putToken(t, f.st, org, dee.Account, kindPersonal, "again", []string{"read"}, time.Time{})
	if err := errOf(svc.RemoveMember(ctx, owner, "dee")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.APIToken(ctx, hashToken(tok2)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("removed member's token stays: %v", err)
	}
}

func TestTokenAboveRoleRefused(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	dee := memberActor(t, f.st, org, "dee", RoleDeployer)
	adam := memberActor(t, f.st, org, "adam", RoleAdmin)
	// A deployer creates its own tokens within its role.
	if _, err := svc.CreateToken(ctx, dee, TokenRequest{Name: "ci", Scopes: []Scope{ScopeDeploy}}); err != nil {
		t.Errorf("deployer creates deploy token: %v", err)
	}
	_, err := svc.CreateToken(ctx, dee, TokenRequest{Name: "ci", Scopes: []Scope{ScopeSecrets}})
	wantKind(t, "deployer asks secrets", err, KindForbidden)
	// A scope beyond the calling token is refused, naming the scope.
	narrow := adam
	narrow.Access = testAccess(org, adam.Account, RoleAdmin, "read", "write")
	_, err = svc.CreateToken(ctx, narrow, TokenRequest{Name: "ci", Scopes: []Scope{ScopeWrite, ScopeSecrets}})
	wantKind(t, "narrow token asks secrets", err, KindForbidden)
	if !strings.Contains(err.Error(), "secrets") {
		t.Errorf("message %q does not name the scope", err)
	}
	_, err = svc.CreateToken(ctx, narrow, TokenRequest{Name: "ci", Scopes: []Scope{ScopeAdmin}})
	wantKind(t, "narrow token asks admin", err, KindForbidden)
	// No scopes, or a bad name, is invalid.
	_, err = svc.CreateToken(ctx, adam, TokenRequest{Name: "ci"})
	wantKind(t, "no scopes", err, KindInvalid)
	for _, name := range []string{"", "a,b", strings.Repeat("x", 65), "tab\there"} {
		_, err = svc.CreateToken(ctx, adam, TokenRequest{Name: name, Scopes: []Scope{ScopeRead}})
		wantKind(t, "name "+name, err, KindInvalid)
	}
	// Within the role it works, and the token authenticates as adam.
	tok, err := svc.CreateToken(ctx, adam, TokenRequest{Name: "mine", Scopes: []Scope{ScopeAdmin}})
	if err != nil {
		t.Fatalf("admin's admin-scoped token: %v", err)
	}
	got, err := svc.Authenticate(ctx, tok)
	if err != nil || got.Name != "adam" || orgSet(got.Access, org) != roleSet(RoleAdmin) {
		t.Errorf("token actor = %+v, %v", got, err)
	}
	itok, err := svc.CreateToken(ctx, adam, TokenRequest{Name: "deployer-bot", Scopes: []Scope{ScopeAdmin}, Integration: true, Expires: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ia, err := svc.Authenticate(ctx, itok)
	if err != nil || ia.Name != "token:deployer-bot" || ia.Holds(authz.MembersManage) || ia.Holds(authz.TokensManage) || ia.Account != "" {
		t.Errorf("integration actor = %+v, %v", ia, err)
	}
	st, _ := f.st.APIToken(ctx, hashToken(itok))
	if st.ExpiresAt.IsZero() || st.Kind != kindIntegration {
		t.Errorf("integration token stored = %+v", st)
	}
	// Listing: dee sees only its own; owners and admins every token of the
	// org, with who created it; no listing carries a token or hash.
	deeTok := putToken(t, f.st, org, dee.Account, kindPersonal, "laptop", []string{"deploy"}, time.Time{})
	dl, err := svc.Tokens(ctx, dee)
	if err != nil || len(dl) != 2 {
		t.Errorf("dee's tokens = %+v, %v", dl, err)
	}
	for _, who := range []Actor{olive, adam} {
		al, err := svc.Tokens(ctx, who)
		names := map[string]TokenView{}
		for _, v := range al {
			names[v.Name] = v
		}
		// The fixture's legacy owner token is the org's too.
		if err != nil || len(al) != 5 || names["laptop"].ID == "" || names["mine"].ID == "" || names["deployer-bot"].CreatedBy != "adam" {
			t.Errorf("%s's tokens = %+v, %v", who.Name, al, err)
		}
		raw, _ := json.Marshal(al)
		if strings.Contains(string(raw), itok) || strings.Contains(string(raw), hashToken(itok)) || strings.Contains(string(raw), deeTok) {
			t.Errorf("listing carries a token: %s", raw)
		}
	}
	al, _ := svc.Tokens(ctx, adam)
	var integ, deeView TokenView
	for _, v := range al {
		switch v.Name {
		case "deployer-bot":
			integ = v
		case "laptop":
			deeView = v
		}
	}
	// dee may not revoke adam's integration token (not found to dee); adam may.
	wantKind(t, "dee revokes integration", svc.RevokeToken(ctx, dee, integ.ID), KindNotFound)
	if err := svc.RevokeToken(ctx, adam, integ.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate(ctx, itok); !IsUnauthenticated(err) {
		t.Errorf("revoked token still works: %v", err)
	}
	if err := svc.RevokeToken(ctx, dee, deeView.ID); err != nil {
		t.Errorf("dee revokes own: %v", err)
	}
	for _, e := range auditEntries(t, f, org, "token.create") {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), tok) || strings.Contains(string(raw), itok) {
			t.Errorf("audit carries a token: %s", raw)
		}
	}
}

// The expiry of a token request is whole seconds on the wire.
func TestTokenRequestExpiresInSeconds(t *testing.T) {
	raw, err := json.Marshal(TokenRequest{Name: "ci", Scopes: []Scope{ScopeRead}, Expires: 90 * time.Minute})
	if err != nil || !strings.Contains(string(raw), `"expires_seconds":5400`) {
		t.Fatalf("marshal = %s, %v", raw, err)
	}
	var back TokenRequest
	if err := json.Unmarshal(raw, &back); err != nil || back.Expires != 90*time.Minute || back.Name != "ci" {
		t.Errorf("unmarshal = %+v, %v", back, err)
	}
	if err := json.Unmarshal([]byte(`{"name":"x","scopes":["read"],"expires":5}`), &back); err == nil {
		t.Error("unknown field accepted")
	}
}

// An owner's token narrower than the owner bounds what it may invite or
// grant.
func TestInviteAndRoleBoundByToken(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := memberActor(t, f.st, org, "olive", RoleOwner)
	memberActor(t, f.st, org, "vic", RoleViewer)
	w := owner
	w.Access = testAccess(org, owner.Account, RoleOwner, "read", "write")
	_, err := svc.CreateInvite(ctx, w, InviteRequest{Role: RoleOwner})
	wantKind(t, "write token invites owner", err, KindForbidden)
	wantKind(t, "write token raises to admin", errOf(svc.SetMemberAccess(ctx, w, "vic", AccessRequest{Role: RoleAdmin})), KindForbidden)
	m := owner
	m.Access = testAccess(org, owner.Account, RoleOwner)
	m.Access.Limits = []authz.Limit{{Perms: roleSet(RoleViewer) | authz.SetOf(authz.MembersManage)}}
	wantKind(t, "members token raises to admin", errOf(svc.SetMemberAccess(ctx, m, "vic", AccessRequest{Role: RoleAdmin})), KindForbidden)
	if err := errOf(svc.SetMemberAccess(ctx, m, "vic", AccessRequest{Role: RoleViewer})); err != nil {
		t.Errorf("members token keeps viewer: %v", err)
	}
	// Read|Write holds a viewer's read: allowed.
	if _, err := svc.CreateInvite(ctx, w, InviteRequest{Role: RoleViewer}); err != nil {
		t.Errorf("write token invites viewer: %v", err)
	}
}

// Removing or demoting a member revokes the integration tokens it made.
func TestRemovedAdminsIntegrationTokenRevoked(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := memberActor(t, f.st, org, "olive", RoleOwner)
	adam := memberActor(t, f.st, org, "adam", RoleAdmin)
	itok, err := svc.CreateToken(ctx, adam, TokenRequest{Name: "bot", Scopes: []Scope{ScopeDeploy}, Integration: true})
	if err != nil {
		t.Fatal(err)
	}
	keep, err := svc.CreateToken(ctx, owner, TokenRequest{Name: "olive-bot", Scopes: []Scope{ScopeRead}, Integration: true})
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := postAs(t, f, http.MethodGet, "/v1/apps", itok, ""); code != http.StatusOK {
		t.Fatalf("integration token before = %d", code)
	}
	if err := errOf(svc.RemoveMember(ctx, owner, "adam")); err != nil {
		t.Fatal(err)
	}
	if code, _ := postAs(t, f, http.MethodGet, "/v1/apps", itok, ""); code != http.StatusUnauthorized {
		t.Errorf("removed admin's integration token = %d, want 401", code)
	}
	if code, _ := postAs(t, f, http.MethodGet, "/v1/apps", keep, ""); code != http.StatusOK {
		t.Errorf("another's integration token = %d", code)
	}
	es := auditEntries(t, f, org, "member.remove")
	if len(es) != 1 || es[0].Data["tokens_revoked"] != float64(1) {
		t.Errorf("member.remove = %+v", es)
	}
	// Demoting an admin to deployer revokes them too; to owner does not.
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	t1, err := svc.CreateToken(ctx, ada, TokenRequest{Name: "b1", Scopes: []Scope{ScopeRead}, Integration: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := errOf(svc.SetMemberAccess(ctx, owner, "ada", AccessRequest{Role: RoleOwner})); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate(ctx, t1); err != nil {
		t.Errorf("promoted member's integration token: %v", err)
	}
	if err := errOf(svc.SetMemberAccess(ctx, owner, "ada", AccessRequest{Role: RoleDeployer})); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate(ctx, t1); !IsUnauthenticated(err) {
		t.Errorf("demoted member's integration token: %v", err)
	}
}

// A member may leave; the last owner may not.
func TestMemberLeaves(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := memberActor(t, f.st, org, "olive", RoleOwner)
	vic := memberActor(t, f.st, org, "vic", RoleViewer)
	vtok := putToken(t, f.st, org, vic.Account, kindPersonal, "t", []string{"read"}, time.Time{})
	if code, msg := postAs(t, f, http.MethodPost, "/v1/org/leave", vtok, ""); code != http.StatusOK {
		t.Fatalf("viewer leaves = %d %q", code, msg)
	}
	if _, err := allApps(f.st, org).Member(ctx, vic.Account); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("viewer still a member: %v", err)
	}
	if _, err := svc.Authenticate(ctx, vtok); !IsUnauthenticated(err) {
		t.Errorf("leaver's token: %v", err)
	}
	wantKind(t, "last owner leaves", errOf(svc.LeaveOrg(ctx, owner)), KindConflict)
	wantKind(t, "legacy owner leaves", errOf(svc.LeaveOrg(ctx, OwnerActor(org, audit.SourceCLI))), KindForbidden)
	if len(auditEntries(t, f, org, "member.leave")) != 1 {
		t.Error("leave not audited")
	}
}

func TestInviteLinkShownOnceNotAudited(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := memberActor(t, f.st, org, "olive", RoleOwner)
	code, err := svc.CreateInvite(ctx, owner, InviteRequest{Role: RoleDeployer})
	if err != nil {
		t.Fatal(err)
	}
	if len(code) < 40 {
		t.Fatalf("invite code %q too short", code)
	}
	inv, err := f.st.TakeInvite(ctx, hashToken(code), time.Now())
	if err != nil || inv.OrgID != org || inv.Role != "deployer" || inv.Operator {
		t.Fatalf("stored invite = %+v, %v", inv, err)
	}
	if d := time.Until(inv.ExpiresAt); d < 71*time.Hour || d > 73*time.Hour {
		t.Errorf("invite expires in %v, want 72h", d)
	}
	es := auditEntries(t, f, org, "invite.create")
	if len(es) != 1 || es[0].Data["role"] != "deployer" || es[0].Data["inviter"] != "olive" {
		t.Fatalf("invite.create = %+v", es)
	}
	all, err := f.log.List(ctx, allApps(f.st, org), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(all)
	if strings.Contains(string(raw), code) || strings.Contains(string(raw), hashToken(code)) {
		t.Errorf("audit log carries the invite code")
	}
	// Platform invites: operator only, in the platform log.
	if _, err := svc.CreatePlatformInvite(ctx, owner, "r"); kindOf(err) != KindForbidden {
		t.Errorf("non-operator platform invite: %v", err)
	}
	op := OwnerActor(org, audit.SourceCLI)
	pcode, err := svc.CreatePlatformInvite(ctx, op, "r")
	if err != nil {
		t.Fatal(err)
	}
	pinv, err := f.st.TakeInvite(ctx, hashToken(pcode), time.Now())
	if err != nil || !pinv.Operator || pinv.OrgID != "" {
		t.Errorf("platform invite = %+v, %v", pinv, err)
	}
	pes := auditEntries(t, f, "_platform", "invite.platform.create")
	if len(pes) != 1 {
		t.Fatalf("platform invite audit = %+v", pes)
	}
	raw, _ = json.Marshal(pes)
	if strings.Contains(string(raw), pcode) {
		t.Errorf("platform audit carries the code")
	}
	// Over HTTP the code is not cached.
	tok := putToken(t, f.st, org, owner.Account, kindPersonal, "t", []string{"admin"}, time.Time{})
	req, _ := http.NewRequest(http.MethodPost, f.http.URL+"/v1/org/invites", strings.NewReader(`{"role":"viewer"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("POST /v1/org/invites = %d, cache %q", res.StatusCode, res.Header.Get("Cache-Control"))
	}
}

func TestCreateRenameDeleteOrg(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	// The account-less legacy owner cannot create orgs.
	_, err := svc.CreateOrg(ctx, OwnerActor(org, audit.SourceCLI), "acme", "Acme")
	wantKind(t, "legacy owner creates", err, KindForbidden)
	if !strings.Contains(err.Error(), "claim-owner") {
		t.Errorf("message %q does not point at claim-owner", err)
	}
	// Creating an org needs write in the caller's org: a viewer creates none.
	vic := memberActor(t, f.st, org, "vic", RoleViewer)
	_, err = svc.CreateOrg(ctx, vic, "acme", "Acme")
	wantKind(t, "viewer creates", err, KindForbidden)
	ann := memberActor(t, f.st, org, "ann", RoleAdmin)
	_, err = svc.CreateOrg(ctx, ann, "Bad Slug", "x")
	wantKind(t, "bad slug", err, KindInvalid)
	o, err := svc.CreateOrg(ctx, ann, "acme", "Acme Ltd")
	if err != nil || o.Slug != "acme" || o.Name != "Acme Ltd" || o.ID == "" {
		t.Fatalf("create = %+v, %v", o, err)
	}
	_, err = svc.CreateOrg(ctx, ann, "acme", "again")
	wantKind(t, "taken slug", err, KindConflict)
	if got := bindingsIn(t, f.st, o.ID, ann.Account); !slices.Equal(got, []string{"owner@org"}) {
		t.Errorf("creator membership = %v", got)
	}
	if len(auditEntries(t, f, o.ID, "org.create")) != 1 {
		t.Errorf("org.create not in the new org's log")
	}
	acme := Actor{Org: o.ID, Name: "ann", Account: ann.Account, Access: testAccess(o.ID, ann.Account, RoleOwner), Source: audit.SourceCLI}
	if err := svc.RenameOrg(ctx, acme, "acme-co", "Acme Co"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.st.Org(ctx, o.ID); got.Slug != "acme-co" || got.Name != "Acme Co" {
		t.Errorf("renamed = %+v", got)
	}
	wantKind(t, "viewer renames", svc.RenameOrg(ctx, vic, "x", "y"), KindForbidden)
	// The server's default org is never deleted.
	dflt := memberActor(t, f.st, org, "olive", RoleOwner)
	err = svc.DeleteOrg(ctx, dflt)
	wantKind(t, "delete default org", err, KindConflict)
	if !strings.Contains(err.Error(), "default") {
		t.Errorf("message %q does not say why", err)
	}
	// Delete is refused while apps exist.
	if _, err := allApps(f.st, o.ID).PutSpec(ctx, "web", []byte("x")); err != nil {
		t.Fatal(err)
	}
	err = svc.DeleteOrg(ctx, acme)
	wantKind(t, "delete with apps", err, KindConflict)
	if !strings.Contains(err.Error(), "1 app") {
		t.Errorf("message %q does not name the count", err)
	}
	for _, table := range []string{"specs", "apps"} {
		if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DELETE FROM `+table+` WHERE org_id=?`, o.ID); err != nil {
			t.Fatal(err)
		}
	}
	// And while it has nodes.
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `INSERT INTO node_grants(node_id, org_id, created_at, created_by) VALUES('n1', ?, 0, 'test')`, o.ID); err != nil {
		t.Fatal(err)
	}
	err = svc.DeleteOrg(ctx, acme)
	wantKind(t, "delete with nodes", err, KindConflict)
	if !strings.Contains(err.Error(), "1 node") {
		t.Errorf("message %q does not name the nodes", err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DELETE FROM node_grants WHERE org_id=?`, o.ID); err != nil {
		t.Fatal(err)
	}
	admin := acme
	admin.Access = testAccess(o.ID, ann.Account, RoleAdmin)
	wantKind(t, "admin deletes", svc.DeleteOrg(ctx, admin), KindForbidden)
	// Its secrets, settings and tokens go with it.
	if err := f.vault.Set(ctx, allApps(f.st, o.ID), "web", "KEY", "s3cret-value", "ann"); err != nil {
		t.Fatal(err)
	}
	if err := storetest.Exec(ctx, f.st, `INSERT INTO settings(org_id, key, value, updated_at, updated_by) VALUES(?, 'domain', '"acme.test"', 1, 'ann')`, o.ID); err != nil {
		t.Fatal(err)
	}
	atok := putToken(t, f.st, o.ID, ann.Account, kindPersonal, "t", []string{"read"}, time.Time{})
	if _, err := svc.Authenticate(ctx, atok); err != nil {
		t.Fatalf("token before: %v", err)
	}
	if err := svc.DeleteOrg(ctx, acme); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Org(ctx, o.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("org stays: %v", err)
	}
	if _, err := allApps(f.st, o.ID).Member(ctx, ann.Account); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("membership stays: %v", err)
	}
	for _, from := range []string{"secrets WHERE", "settings WHERE", "data_keys WHERE purpose='vault' AND"} {
		var n int
		if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM `+from+` org_id=?`, o.ID).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s org_id=...: %d rows left, %v", from, n, err)
		}
	}
	if code, _ := postAs(t, f, http.MethodGet, "/v1/apps", atok, ""); code != http.StatusUnauthorized {
		t.Errorf("deleted org's token = %d, want 401", code)
	}
	if len(auditEntries(t, f, o.ID, "org.delete")) != 1 || len(auditEntries(t, f, "_platform", "org.delete")) != 1 {
		t.Error("org.delete not in both the org's and the platform log")
	}
}

// The new routes answer over HTTP through the client.
func TestOrgRoutesOverHTTP(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	owner := memberActor(t, f.st, org, "olive", RoleOwner)
	memberActor(t, f.st, org, "dee", RoleDeployer)
	tok := putToken(t, f.st, org, owner.Account, kindPersonal, "t", []string{"admin"}, time.Time{})
	cl := NewClient(f.http.URL, tok)
	ms, err := cl.Members(ctx)
	if err != nil || len(ms) != 2 {
		t.Fatalf("members = %+v, %v", ms, err)
	}
	if err := errOf(cl.SetMemberAccess(ctx, "dee", AccessRequest{Role: RoleViewer})); err != nil {
		t.Fatal(err)
	}
	if err := errOf(cl.SetMemberAccess(ctx, "dee", AccessRequest{Role: "boss"})); err == nil {
		t.Error("unknown role accepted")
	}
	nt, err := cl.CreateToken(ctx, TokenRequest{Name: "ci", Scopes: []Scope{ScopeRead}})
	if err != nil || nt == "" {
		t.Fatalf("create token = %q, %v", nt, err)
	}
	ts, err := cl.Tokens(ctx)
	if err != nil || len(ts) != 3 { // the fixture's legacy owner token, tok and ci
		t.Fatalf("tokens = %+v, %v", ts, err)
	}
	var id string
	for _, v := range ts {
		if v.Name == "ci" {
			id = v.ID
		}
	}
	if err := cl.RevokeToken(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(f.http.URL, nt).Apps(ctx); err == nil {
		t.Error("revoked token works")
	}
	if inv, err := cl.CreateInvite(ctx, InviteRequest{Role: RoleViewer}); err != nil || inv.Code == "" {
		t.Errorf("invite = %+v, %v", inv, err)
	}
	if _, err := cl.CreatePlatformInvite(ctx, "r"); err == nil {
		t.Error("non-operator platform invite accepted")
	}
	if err := errOf(cl.RemoveMember(ctx, "dee")); err != nil {
		t.Fatal(err)
	}
	if err := cl.RenameOrg(ctx, "", "Default Org"); err != nil {
		t.Fatal(err)
	}
	vic := memberActor(t, f.st, org, "vic", RoleViewer)
	vtok := putToken(t, f.st, org, vic.Account, kindPersonal, "t", []string{"read"}, time.Time{})
	if _, err := NewClient(f.http.URL, vtok).CreateOrg(ctx, "vics", "Vic's"); err == nil {
		t.Error("viewer created an org")
	}
	ann := memberActor(t, f.st, org, "ann", RoleAdmin)
	atok := putToken(t, f.st, org, ann.Account, kindPersonal, "t", []string{"write"}, time.Time{})
	o, err := NewClient(f.http.URL, atok).CreateOrg(ctx, "anns", "Ann's")
	if err != nil || o.Slug != "anns" {
		t.Fatalf("create org = %+v, %v", o, err)
	}
	if code, _ := postAs(t, f, http.MethodDelete, "/v1/org", vtok, ""); code != http.StatusForbidden {
		t.Errorf("viewer DELETE /v1/org = %d", code)
	}
}

// errOf drops a member change, keeping the error.
func errOf(_ MemberChange, err error) error { return err }

// A viewer creates its own read-scoped personal token, and no wider one.
func TestViewerCreatesReadToken(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	vic := memberActor(t, f.st, org, "vic", RoleViewer)
	vtok := putToken(t, f.st, org, vic.Account, kindPersonal, "t", []string{"read"}, time.Time{})
	cl := NewClient(f.http.URL, vtok)
	nt, err := cl.CreateToken(ctx, TokenRequest{Name: "ro", Scopes: []Scope{ScopeRead}})
	if err != nil || nt == "" {
		t.Fatalf("viewer read token = %q, %v", nt, err)
	}
	got, err := f.srv.Service().Authenticate(ctx, nt)
	if err != nil || got.Name != "vic" || orgSet(got.Access, org) != roleSet(RoleViewer) {
		t.Errorf("new token actor = %+v, %v", got, err)
	}
	_, err = cl.CreateToken(ctx, TokenRequest{Name: "dep", Scopes: []Scope{ScopeDeploy}})
	if err == nil || !strings.Contains(err.Error(), "deploy") {
		t.Errorf("viewer deploy token: %v", err)
	}
	if code, _ := postAs(t, f, http.MethodPost, "/v1/tokens", vtok, `{"name":"dep","scopes":["deploy"]}`); code != http.StatusForbidden {
		t.Errorf("viewer deploy token = %d, want 403", code)
	}
}

// A demotion that lands after CreateToken's or CreateInvite's checks
// began, but before its insert, is seen: the role is read in the insert's
// transaction, so nothing is granted at the old role.
func TestGrantsReadTheRoleInTheirTransaction(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	ann := memberActor(t, f.st, org, "ann", RoleAdmin)
	demote := func() {
		if err := allApps(f.st, org).SetMember(ctx, ann.Account, string(RoleViewer), ""); err != nil {
			t.Error(err)
		}
	}
	svc.beforeGrantTx.Store(&demote)
	t.Cleanup(func() { svc.beforeGrantTx.Store(nil) })
	if _, err := svc.CreateToken(ctx, ann, TokenRequest{Name: "ci", Scopes: []Scope{ScopeDeploy}, Integration: true}); kindOf(err) != KindForbidden {
		t.Errorf("integration token across a demotion: %v", err)
	}
	if _, err := svc.CreateToken(ctx, ann, TokenRequest{Name: "mine", Scopes: []Scope{ScopeDeploy}}); kindOf(err) != KindForbidden {
		t.Errorf("deploy token across a demotion: %v", err)
	}
	if _, err := svc.CreateInvite(ctx, ann, InviteRequest{Role: RoleDeployer}); kindOf(err) != KindForbidden {
		t.Errorf("invite across a demotion: %v", err)
	}
	ts, err := allApps(f.st, org).APITokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range ts {
		if tk.Name == "ci" || tk.Name == "mine" {
			t.Errorf("token %s was stored", tk.Name)
		}
	}
	// Still a viewer: a read token is granted.
	if _, err := svc.CreateToken(ctx, ann, TokenRequest{Name: "ro", Scopes: []Scope{ScopeRead}}); err != nil {
		t.Errorf("read token of a viewer: %v", err)
	}
}

// An invite whose session ended (an account's recovery, every session
// ended) after its checks began, but before its insert, is not stored: the
// recovery revoked the account's invites once, and this one would outlive it.
func TestInviteNotStoredAfterItsSessionEnded(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	ann := memberActor(t, f.st, org, "ann", RoleAdmin)
	now := time.Now()
	ann.SessionHash = "session-of-ann"
	if err := f.st.PutSession(ctx, org, ann.Account, ann.SessionHash, now, now.Add(-time.Hour), now.Add(-time.Hour), true); err != nil {
		t.Fatal(err)
	}
	end := func() {
		if err := f.st.DeleteAccountSessions(ctx, ann.Account); err != nil {
			t.Error(err)
		}
	}
	svc.beforeGrantTx.Store(&end)
	t.Cleanup(func() { svc.beforeGrantTx.Store(nil) })
	if _, err := svc.CreateInvite(ctx, ann, InviteRequest{Role: RoleViewer}); kindOf(err) != KindForbidden {
		t.Errorf("invite from a session ended meanwhile: %v", err)
	}
	if is, err := allApps(f.st, org).Invites(ctx, time.Time{}); err != nil || len(is) != 0 {
		t.Errorf("invites = %+v, %v", is, err)
	}
}

// A token whose session ended (an account's recovery ends every session
// and token of the account) after its checks began, but before its insert,
// is not stored: the recovery revoked the account's tokens once, and this
// one would outlive it.
func TestTokenNotStoredAfterItsSessionEnded(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	ann := memberActor(t, f.st, org, "ann", RoleAdmin)
	now := time.Now()
	ann.SessionHash = "session-of-ann"
	if err := f.st.PutSession(ctx, org, ann.Account, ann.SessionHash, now, now.Add(-time.Hour), now.Add(-time.Hour), true); err != nil {
		t.Fatal(err)
	}
	recovery := func() {
		if _, err := f.st.RevokeAccountTokens(ctx, ann.Account); err != nil {
			t.Error(err)
		}
		if _, err := f.st.RevokeAccountSessions(ctx, ann.Account); err != nil {
			t.Error(err)
		}
	}
	svc.beforeGrantTx.Store(&recovery)
	t.Cleanup(func() { svc.beforeGrantTx.Store(nil) })
	for _, req := range []TokenRequest{
		{Name: "mine", Scopes: []Scope{ScopeAdmin}},
		{Name: "ci", Scopes: []Scope{ScopeDeploy}, Integration: true},
	} {
		if _, err := svc.CreateToken(ctx, ann, req); kindOf(err) != KindForbidden || !strings.Contains(err.Error(), "session has ended") {
			t.Errorf("token %s from a session ended meanwhile: %v", req.Name, err)
		}
	}
	ts, err := allApps(f.st, org).APITokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range ts {
		if tk.Name == "mine" || tk.Name == "ci" {
			t.Errorf("token %s was stored", tk.Name)
		}
	}
}

// A token request with no apps carries no apps key, so a box that does not
// know the field yet still accepts it; one limited to no app at all
// carries "apps":[] (refused), never an absent key (every app).
func TestTokenRequestAppsOnTheWire(t *testing.T) {
	for _, c := range []struct {
		apps []string
		want string // "" for no apps key
	}{
		{nil, ""},
		{[]string{}, `"apps":[]`},
		{[]string{"shop"}, `"apps":["shop"]`},
	} {
		raw, err := json.Marshal(TokenRequest{Name: "ci", Scopes: []Scope{ScopeRead}, Apps: c.apps})
		if err != nil {
			t.Fatal(err)
		}
		if c.want == "" && strings.Contains(string(raw), `"apps"`) || c.want != "" && !strings.Contains(string(raw), c.want) {
			t.Errorf("apps %#v marshals as %s, want %q", c.apps, raw, c.want)
		}
		var back TokenRequest
		if err := json.Unmarshal(raw, &back); err != nil || (back.Apps == nil) != (c.apps == nil) || len(back.Apps) != len(c.apps) {
			t.Errorf("apps %#v round-trips as %#v, %v", c.apps, back.Apps, err)
		}
	}
}

// An existing account joins another organisation by taking its invite
// with its own sign-in: one account, a member of both, with the invite's
// access alone (here a role on one app), its membership and token in the
// first untouched; the invite is used. A second take, an agent's token, an
// operator invite and an invite to an organisation it is already in are
// refused, and the last three leave the invite unused.
func TestExistingAccountJoins(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	other, err := f.st.EnsureOrg(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	dee := putMember(t, f.st, other.ID, "dee", RoleDeployer, false)
	tok := putToken(t, f.st, other.ID, dee.ID, kindPersonal, "laptop", []string{"read", "deploy"}, time.Time{})
	ids := scopeApps(t, f.st, "x", "y")
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	invite := func(req InviteRequest) string {
		t.Helper()
		code, err := svc.CreateInvite(ctx, olive, req)
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	unused := func(what, code string) {
		t.Helper()
		if err := f.st.PeekInvite(ctx, hashToken(code), time.Now()); err != nil {
			t.Errorf("%s: the invite was taken: %v", what, err)
		}
	}
	accounts := func() int {
		t.Helper()
		as, err := f.st.Accounts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(as)
	}
	before := accounts()

	// An agent's token is refused, and so is the agent as a caller.
	code := invite(InviteRequest{Role: RoleDeployer, Apps: []string{"x"}})
	agent := putAgent(t, f.st, other.ID, dee.ID, []string{"read", "deploy", "write"}, time.Time{})
	body := `{"code":"` + code + `"}`
	if st, _, out := f.call(t, agent.Token, http.MethodPost, "/v1/account/join", body, nil); st != http.StatusForbidden || strings.Contains(out, code) {
		t.Errorf("agent token join = %d %s", st, out)
	}
	agentAs := Actor{Org: other.ID, Name: "dee", Account: dee.ID, TokenHash: "h", GrantID: agent.GrantID, Source: audit.SourceCLI}
	_, err = svc.JoinOrg(ctx, agentAs, code)
	wantRefusal(t, "agent joins", err, KindForbidden, "agents cannot accept an invitation")
	unused("agent", code)

	// The account's own token joins.
	st, _, out := f.call(t, tok, http.MethodPost, "/v1/account/join", body, nil)
	if st != http.StatusOK {
		t.Fatalf("join = %d %s", st, out)
	}
	var ov OrgView
	if err := json.Unmarshal([]byte(out), &ov); err != nil || ov.ID != org {
		t.Errorf("join answered %s (%v)", out, err)
	}
	if strings.Contains(out, code) {
		t.Error("the answer carries the code")
	}
	if n := accounts(); n != before {
		t.Errorf("accounts = %d, want %d: the join made an account", n, before)
	}
	if got := bindingsOf(t, f.st, "dee"); len(got) != 1 || got[0] != "deployer@"+ids["x"] {
		t.Errorf("dee in %s = %v, want deployer on x alone", org, got)
	}
	if got := bindingsIn(t, f.st, other.ID, dee.ID); !slices.Equal(got, []string{"deployer@org"}) {
		t.Errorf("dee in other = %v", got)
	}
	if ms, err := f.st.Memberships(ctx, dee.ID); err != nil || len(ms) != 2 {
		t.Errorf("memberships = %+v, %v", ms, err)
	}
	if st, _ := postAs(t, f, http.MethodGet, "/v1/apps", tok, ""); st != http.StatusOK {
		t.Errorf("dee's token in other after the join = %d", st)
	}
	if err := f.st.PeekInvite(ctx, hashToken(code), time.Now()); !errors.Is(err, store.ErrInviteUsed) {
		t.Errorf("invite after the join: %v, want used", err)
	}
	if es := auditEntries(t, f, org, "member.join"); len(es) != 1 || es[0].Actor != "dee" || es[0].Target != "dee" ||
		fmt.Sprint(es[0].Data["apps"]) != "[x]" {
		t.Errorf("member.join = %+v", es)
	}
	for _, e := range f.auditActions(t) {
		if strings.Contains(fmt.Sprint(e), code) {
			t.Errorf("an audit entry carries the code: %+v", e)
		}
	}

	// The same code again: the one answer for a bad invite.
	if st, _, out := f.call(t, tok, http.MethodPost, "/v1/account/join", body, nil); st != http.StatusBadRequest || !strings.Contains(out, "invalid invite") {
		t.Errorf("second join = %d %s", st, out)
	}

	// Already a member: refused, the invite stays unused.
	again := invite(InviteRequest{Role: RoleViewer})
	_, err = svc.JoinOrg(ctx, Actor{Org: other.ID, Name: "dee", Account: dee.ID, TokenHash: "h", Source: audit.SourceCLI}, again)
	wantRefusal(t, "member joins again", err, KindConflict, "you are already a member of default")
	unused("already a member", again)

	// An operator invite makes a new account: refused, unused.
	pcode, err := svc.CreatePlatformInvite(ctx, OwnerActor(org, audit.SourceCLI), "a new operator")
	if err != nil {
		t.Fatal(err)
	}
	gus := putMember(t, f.st, other.ID, "gus", RoleViewer, false)
	_, err = svc.JoinOrg(ctx, Actor{Org: other.ID, Name: "gus", Account: gus.ID, TokenHash: "h", Source: audit.SourceCLI}, pcode)
	wantRefusal(t, "operator invite", err, KindInvalid, "new operator account")
	unused("operator invite", pcode)

	// No own sign-in (an integration token's actor): refused.
	_, err = svc.JoinOrg(ctx, Actor{Org: other.ID, Name: "gus", Account: gus.ID, Source: audit.SourceCLI}, again)
	wantKind(t, "no own sign-in", err, KindForbidden)
	unused("no own sign-in", again)
}

// An organisation with an app that was never deployed isn't deleted, with
// its secrets; the refusal names the app and how to remove it, and then it
// goes.
func TestDeleteOrgCountsUndeployedApps(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	if _, err := f.st.EnsureOrg(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	acc := putMember(t, f.st, "acme", "olga", RoleOwner, false)
	a := Actor{Org: "acme", Name: "olga", Account: acc.ID, Source: SourceCLI, Access: testAccess("acme", acc.ID, RoleOwner)}
	if _, err := svc.SetSecret(ctx, a, "shpo", "API_KEY", "v4lue"); err != nil {
		t.Fatal(err)
	}
	err := svc.DeleteOrg(ctx, a)
	wantKind(t, "with an app that was never deployed", err, KindConflict)
	for _, want := range []string{"1 app", "shpo", "sheerglass apps remove"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q lacks %q", err, want)
		}
	}
	if v, err := f.vault.Resolve(ctx, allApps(f.st, "acme"), "shpo", "API_KEY"); err != nil || v != "v4lue" {
		t.Fatalf("its secret after the refusal: %v", err)
	}
	p, err := svc.PlanRemoveApp(ctx, a, "shpo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RemoveApp(ctx, a, "shpo", p.Digest); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteOrg(ctx, a); err != nil {
		t.Errorf("without apps: %v", err)
	}
}
