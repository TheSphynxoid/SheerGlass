package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// memberActor creates account name with role in org and returns it acting
// with its role's full perms.
func memberActor(t *testing.T, st *store.Store, org, name string, role Role) Actor {
	t.Helper()
	acc := putMember(t, st, org, name, role, false)
	return Actor{Org: org, Name: name, Account: acc.ID, Perms: role.Perms(), Source: audit.SourceCLI}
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
	es, err := f.log.List(context.Background(), org, audit.Filter{Action: action})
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
	// An admin lacks PermMembers: no role change at all.
	wantKind(t, "admin sets owner", svc.SetMemberRole(ctx, admin, "vic", RoleOwner), KindForbidden)
	wantKind(t, "admin sets viewer", svc.SetMemberRole(ctx, admin, "vic", RoleDeployer), KindForbidden)
	// Nor may an admin invite an owner, though it may invite an admin.
	if _, err := svc.CreateInvite(ctx, admin, RoleOwner); kindOf(err) != KindForbidden {
		t.Errorf("admin invites owner: %v", err)
	}
	if _, err := svc.CreateInvite(ctx, admin, RoleAdmin); err != nil {
		t.Errorf("admin invites admin: %v", err)
	}
	// A deployer invites no one.
	dep := memberActor(t, f.st, org, "dee", RoleDeployer)
	if _, err := svc.CreateInvite(ctx, dep, RoleViewer); kindOf(err) != KindForbidden {
		t.Errorf("deployer invites: %v", err)
	}
	if m, _ := svc.Members(ctx, admin); roleOf(m, "vic") != RoleViewer {
		t.Errorf("vic's role changed: %+v", m)
	}
}

func roleOf(ms []MemberView, name string) Role {
	for _, m := range ms {
		if m.Account == name {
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
	wantKind(t, "sole owner leaves", svc.RemoveMember(ctx, owner, "olive"), KindConflict)
	wantKind(t, "sole owner demoted", svc.SetMemberRole(ctx, owner, "olive", RoleAdmin), KindConflict)
	// With a second owner, the first may step down and the second leave.
	memberActor(t, f.st, org, "otto", RoleOwner)
	if err := svc.RemoveMember(ctx, owner, "otto"); err != nil {
		t.Fatalf("remove second owner: %v", err)
	}
	wantKind(t, "sole owner leaves again", svc.RemoveMember(ctx, owner, "olive"), KindConflict)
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
		if _, err := f.st.Q().ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
			o, "sess-"+o, time.Now().UnixNano(), time.Now().UnixNano(), dee.Account); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewClient(f.http.URL, tok).Apps(ctx); err != nil {
		t.Fatalf("token before: %v", err)
	}
	if err := svc.SetMemberRole(ctx, owner, "dee", RoleViewer); err != nil {
		t.Fatal(err)
	}
	code, _ := postAs(t, f, http.MethodGet, "/v1/apps", tok, "")
	if code != http.StatusUnauthorized {
		t.Errorf("demoted member's old token = %d, want 401", code)
	}
	var n int
	if err := f.st.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE account_id=? AND org_id=?`, dee.Account, org).Scan(&n); err != nil || n != 0 {
		t.Errorf("sessions in org left = %d, %v", n, err)
	}
	if err := f.st.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE account_id=? AND org_id=?`, dee.Account, "elsewhere").Scan(&n); err != nil || n != 1 {
		t.Errorf("sessions elsewhere left = %d, %v", n, err)
	}
	if _, err := f.st.APIToken(ctx, hashToken(keep)); err != nil {
		t.Errorf("token in another org revoked: %v", err)
	}
	es := auditEntries(t, f, org, "member.role")
	if len(es) != 1 || es[0].Target != "dee" || es[0].Data["role"] != "viewer" {
		t.Errorf("member.role audit = %+v", es)
	}
	// Removal revokes too.
	tok2 := putToken(t, f.st, org, dee.Account, kindPersonal, "again", []string{"read"}, time.Time{})
	if err := svc.RemoveMember(ctx, owner, "dee"); err != nil {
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
	dee := memberActor(t, f.st, org, "dee", RoleDeployer)
	_, err := svc.CreateToken(ctx, dee, TokenRequest{Name: "ci", Scopes: []Scope{ScopeDeploy, ScopeSecrets}})
	wantKind(t, "deployer asks secrets", err, KindForbidden)
	if !strings.Contains(err.Error(), "secrets") {
		t.Errorf("message %q does not name the scope", err)
	}
	_, err = svc.CreateToken(ctx, dee, TokenRequest{Name: "ci", Scopes: []Scope{ScopeAdmin}})
	wantKind(t, "deployer asks admin", err, KindForbidden)
	// Integration tokens need owner or admin.
	_, err = svc.CreateToken(ctx, dee, TokenRequest{Name: "ci", Scopes: []Scope{ScopeRead}, Integration: true})
	wantKind(t, "deployer integration", err, KindForbidden)
	// No scopes, or a bad name, is invalid.
	_, err = svc.CreateToken(ctx, dee, TokenRequest{Name: "ci"})
	wantKind(t, "no scopes", err, KindInvalid)
	for _, name := range []string{"", "a,b", strings.Repeat("x", 65), "tab\there"} {
		_, err = svc.CreateToken(ctx, dee, TokenRequest{Name: name, Scopes: []Scope{ScopeRead}})
		wantKind(t, "name "+name, err, KindInvalid)
	}
	// A token scoped to read may not mint a deploy token.
	readOnly := dee
	readOnly.Perms = PermRead
	_, err = svc.CreateToken(ctx, readOnly, TokenRequest{Name: "ci", Scopes: []Scope{ScopeDeploy}})
	wantKind(t, "read token mints deploy", err, KindForbidden)
	// Within the role it works, and the token authenticates as dee.
	tok, err := svc.CreateToken(ctx, dee, TokenRequest{Name: "ci", Scopes: []Scope{ScopeDeploy}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Authenticate(ctx, tok)
	if err != nil || got.Name != "dee" || got.Perms != PermRead|PermDeploy {
		t.Errorf("token actor = %+v, %v", got, err)
	}
	// An admin's admin-scoped token and integration token.
	adam := memberActor(t, f.st, org, "adam", RoleAdmin)
	if _, err := svc.CreateToken(ctx, adam, TokenRequest{Name: "mine", Scopes: []Scope{ScopeAdmin}}); err != nil {
		t.Errorf("admin's admin-scoped token: %v", err)
	}
	itok, err := svc.CreateToken(ctx, adam, TokenRequest{Name: "deployer-bot", Scopes: []Scope{ScopeAdmin}, Integration: true, Expires: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ia, err := svc.Authenticate(ctx, itok)
	if err != nil || ia.Name != "token:deployer-bot" || ia.Perms.Has(PermMembers) || ia.Account != "" {
		t.Errorf("integration actor = %+v, %v", ia, err)
	}
	st, _ := f.st.APIToken(ctx, hashToken(itok))
	if st.ExpiresAt.IsZero() || st.Kind != kindIntegration {
		t.Errorf("integration token stored = %+v", st)
	}
	// Listing: dee sees its own, adam its own and the integration token;
	// no listing carries a token or hash.
	dl, err := svc.Tokens(ctx, dee)
	if err != nil || len(dl) != 1 || dl[0].Name != "ci" {
		t.Errorf("dee's tokens = %+v, %v", dl, err)
	}
	al, err := svc.Tokens(ctx, adam)
	if err != nil || len(al) != 2 {
		t.Errorf("adam's tokens = %+v, %v", al, err)
	}
	raw, _ := json.Marshal(al)
	if strings.Contains(string(raw), itok) || strings.Contains(string(raw), hashToken(itok)) {
		t.Errorf("listing carries a token: %s", raw)
	}
	// dee may not revoke adam's integration token (not found to dee); adam may.
	var integ TokenView
	for _, v := range al {
		if v.Kind == kindIntegration {
			integ = v
		}
	}
	wantKind(t, "dee revokes integration", svc.RevokeToken(ctx, dee, integ.ID), KindNotFound)
	if err := svc.RevokeToken(ctx, adam, integ.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate(ctx, itok); !IsUnauthenticated(err) {
		t.Errorf("revoked token still works: %v", err)
	}
	if err := svc.RevokeToken(ctx, dee, dl[0].ID); err != nil {
		t.Errorf("dee revokes own: %v", err)
	}
	for _, e := range auditEntries(t, f, org, "token.create") {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), tok) || strings.Contains(string(raw), itok) {
			t.Errorf("audit carries a token: %s", raw)
		}
	}
}

func TestInviteLinkShownOnceNotAudited(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := memberActor(t, f.st, org, "olive", RoleOwner)
	code, err := svc.CreateInvite(ctx, owner, RoleDeployer)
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
	all, err := f.log.List(ctx, org, audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(all)
	if strings.Contains(string(raw), code) || strings.Contains(string(raw), hashToken(code)) {
		t.Errorf("audit log carries the invite code")
	}
	// Platform invites: operator only, in the platform log.
	if _, err := svc.CreatePlatformInvite(ctx, owner); kindOf(err) != KindForbidden {
		t.Errorf("non-operator platform invite: %v", err)
	}
	op := OwnerActor(org, audit.SourceCLI)
	pcode, err := svc.CreatePlatformInvite(ctx, op)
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
	vic := memberActor(t, f.st, org, "vic", RoleViewer)
	_, err = svc.CreateOrg(ctx, vic, "Bad Slug", "x")
	wantKind(t, "bad slug", err, KindInvalid)
	o, err := svc.CreateOrg(ctx, vic, "acme", "Acme Ltd")
	if err != nil || o.Slug != "acme" || o.Name != "Acme Ltd" || o.ID == "" {
		t.Fatalf("create = %+v, %v", o, err)
	}
	_, err = svc.CreateOrg(ctx, vic, "acme", "again")
	wantKind(t, "taken slug", err, KindConflict)
	if m, err := f.st.Member(ctx, o.ID, vic.Account); err != nil || m.Role != "owner" {
		t.Errorf("creator membership = %+v, %v", m, err)
	}
	if len(auditEntries(t, f, o.ID, "org.create")) != 1 {
		t.Errorf("org.create not in the new org's log")
	}
	acme := Actor{Org: o.ID, Name: "vic", Account: vic.Account, Perms: RoleOwner.Perms(), Source: audit.SourceCLI}
	if err := svc.RenameOrg(ctx, acme, "acme-co", "Acme Co"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.st.Org(ctx, o.ID); got.Slug != "acme-co" || got.Name != "Acme Co" {
		t.Errorf("renamed = %+v", got)
	}
	wantKind(t, "viewer renames", svc.RenameOrg(ctx, vic, "x", "y"), KindForbidden)
	// Delete is refused while apps exist.
	if _, err := f.st.PutSpec(ctx, o.ID, "web", []byte("x"), "d"); err != nil {
		t.Fatal(err)
	}
	err = svc.DeleteOrg(ctx, acme)
	wantKind(t, "delete with apps", err, KindConflict)
	if !strings.Contains(err.Error(), "1 app") {
		t.Errorf("message %q does not name the count", err)
	}
	if _, err := f.st.Q().ExecContext(ctx, `DELETE FROM specs WHERE org_id=?`, o.ID); err != nil {
		t.Fatal(err)
	}
	admin := acme
	admin.Perms = RoleAdmin.Perms()
	wantKind(t, "admin deletes", svc.DeleteOrg(ctx, admin), KindForbidden)
	if err := svc.DeleteOrg(ctx, acme); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Org(ctx, o.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("org stays: %v", err)
	}
	if _, err := f.st.Member(ctx, o.ID, vic.Account); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("membership stays: %v", err)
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
	if err := cl.SetMemberRole(ctx, "dee", RoleViewer); err != nil {
		t.Fatal(err)
	}
	if err := cl.SetMemberRole(ctx, "dee", "boss"); err == nil {
		t.Error("unknown role accepted")
	}
	nt, err := cl.CreateToken(ctx, TokenRequest{Name: "ci", Scopes: []Scope{ScopeRead}})
	if err != nil || nt == "" {
		t.Fatalf("create token = %q, %v", nt, err)
	}
	ts, err := cl.Tokens(ctx)
	if err != nil || len(ts) != 2 {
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
	if inv, err := cl.CreateInvite(ctx, RoleViewer); err != nil || inv.Code == "" {
		t.Errorf("invite = %+v, %v", inv, err)
	}
	if _, err := cl.CreatePlatformInvite(ctx); err == nil {
		t.Error("non-operator platform invite accepted")
	}
	if err := cl.RemoveMember(ctx, "dee"); err != nil {
		t.Fatal(err)
	}
	if err := cl.RenameOrg(ctx, "", "Default Org"); err != nil {
		t.Fatal(err)
	}
	vic := memberActor(t, f.st, org, "vic", RoleViewer)
	vtok := putToken(t, f.st, org, vic.Account, kindPersonal, "t", []string{"read"}, time.Time{})
	o, err := NewClient(f.http.URL, vtok).CreateOrg(ctx, "vics", "Vic's")
	if err != nil || o.Slug != "vics" {
		t.Fatalf("create org = %+v, %v", o, err)
	}
	if code, _ := postAs(t, f, http.MethodDelete, "/v1/org", vtok, ""); code != http.StatusForbidden {
		t.Errorf("viewer DELETE /v1/org = %d", code)
	}
}
