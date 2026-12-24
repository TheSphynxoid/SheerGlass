package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An invite gives what its maker could give, for as long as they can still
// give it: once the maker is removed, loses the role or permission it needed,
// or (an operator invite) the operator flag, the invite is void, whether the
// change came through the service (which deletes it) or not (acceptance
// checks the maker again). Who may invite lists the open invites and revokes
// them, and nobody accepts a revoked one.
func TestInvitesEndWithTheirMakersRights(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	n := 0
	accept := func(code string) error {
		n++
		_, _, err := svc.AcceptInvite(ctx, code, "newcomer"+string(rune('a'+n)), danaPassword, "")
		return err
	}
	invite := func(by Actor, r Role) string {
		t.Helper()
		code, err := svc.CreateInvite(ctx, by, InviteRequest{Role: r})
		if err != nil {
			t.Fatalf("%s invites as %s: %v", by.Name, r, err)
		}
		return code
	}
	void := func(what, code string) {
		t.Helper()
		if err := accept(code); !errors.Is(err, errBadInvite) {
			t.Errorf("%s: accept = %v, want the invite void", what, err)
		}
	}

	// Removed through the service, or behind its back.
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	removed, kept := invite(ada, RoleAdmin), invite(ada, RoleViewer)
	if ch, err := svc.RemoveMember(ctx, olive, "ada"); err != nil || ch.InvitesRevoked != 2 {
		t.Fatalf("remove ada: %+v, %v", ch, err)
	}
	void("the removed admin's admin invite", removed)
	void("the removed admin's viewer invite", kept)
	bea := memberActor(t, f.st, org, "bea", RoleAdmin)
	behind := invite(bea, RoleViewer)
	if err := allApps(f.st, org).RemoveMember(ctx, bea.Account); err != nil {
		t.Fatal(err)
	}
	void("an invite of a member removed in the store", behind)

	// Demoted: what it can no longer give is void, what it still can stands.
	cal := memberActor(t, f.st, org, "cal", RoleAdmin)
	admin, viewer := invite(cal, RoleAdmin), invite(cal, RoleViewer)
	if ch, err := svc.SetMemberAccess(ctx, olive, "cal", AccessRequest{Role: RoleViewer}); err != nil || ch.InvitesRevoked != 2 {
		t.Fatalf("demote cal: %+v, %v", ch, err)
	}
	void("a demoted admin's admin invite", admin)
	void("a demoted admin's viewer invite (a viewer invites nobody)", viewer)
	dot := memberActor(t, f.st, org, "dot", RoleAdmin)
	later := invite(dot, RoleAdmin)
	if err := allApps(f.st, org).SetMember(ctx, dot.Account, string(RoleViewer), "olive"); err != nil {
		t.Fatal(err)
	}
	void("an invite of a member demoted in the store", later)

	// Operators.
	opID, _ := operatorAccount(t, f, clock, "opal")
	op := opActor("opal", opID)
	op.Org = org
	newAccount(t, f, clock, "otto", danaPassword, RoleDeployer)
	if err := svc.SetOperator(ctx, op, "otto", true, reason); err != nil {
		t.Fatal(err)
	}
	otto, err := f.st.AccountByName(ctx, "otto")
	if err != nil {
		t.Fatal(err)
	}
	ottoOp := opActor("otto", otto.ID)
	ottoOp.Org = org
	pcode, err := svc.CreatePlatformInvite(ctx, ottoOp, reason)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SetOperator(ctx, op, "otto", false, reason); err != nil {
		t.Fatal(err)
	}
	void("an ex-operator's operator invite", pcode)
	if err := svc.SetOperator(ctx, op, "otto", true, reason); err != nil {
		t.Fatal(err)
	}
	pcode, err = svc.CreatePlatformInvite(ctx, ottoOp, reason)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetAccountOperator(ctx, otto.ID, false); err != nil {
		t.Fatal(err)
	}
	void("an operator invite whose maker lost the flag in the store", pcode)

	// Listing and revoking.
	eve := memberActor(t, f.st, org, "eve", RoleAdmin)
	revoked, open := invite(eve, RoleDeployer), invite(eve, RoleViewer)
	vs, err := svc.Invites(ctx, olive)
	if err != nil || len(vs) != 2 || vs[0].By != "eve" {
		t.Fatalf("Invites = %+v, %v", vs, err)
	}
	i := slices.IndexFunc(vs, func(v InviteView) bool { return v.Role == string(RoleDeployer) })
	if err := svc.RevokeInvite(ctx, olive, vs[i].ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.RevokeInvite(ctx, olive, vs[i].ID); kindOf(err) != KindNotFound {
		t.Errorf("revoked twice: %v", err)
	}
	void("a revoked invite", revoked)
	if es := auditEntries(t, f, org, "invite.revoke"); len(es) != 1 || es[0].Target != vs[i].ID {
		t.Errorf("invite.revoke entries: %+v", es)
	}
	viewerOnly := memberActor(t, f.st, org, "vic", RoleViewer)
	if _, err := svc.Invites(ctx, viewerOnly); kindOf(err) != KindForbidden {
		t.Errorf("a viewer lists invites: %v", err)
	}
	if err := accept(open); err != nil {
		t.Errorf("an admin's open invite: %v", err)
	}

	pcode, err = svc.CreatePlatformInvite(ctx, op, reason)
	if err != nil {
		t.Fatal(err)
	}
	pv, err := svc.PlatformInvites(ctx, op)
	if err != nil || len(pv) != 1 || !pv[0].Operator || pv[0].By != "opal" {
		t.Fatalf("PlatformInvites = %+v, %v", pv, err)
	}
	if err := svc.RevokePlatformInvite(ctx, op, pv[0].ID); err != nil {
		t.Fatal(err)
	}
	void("a revoked operator invite", pcode)
	if _, err := svc.PlatformInvites(ctx, olive); kindOf(err) != KindForbidden {
		t.Errorf("a non-operator lists operator invites: %v", err)
	}
	_ = store.Invite{}
}

// putInvitesOf gives account an open invite in org, one in a second
// organisation and an operator invite, and somebody else one in org.
func putInvitesOf(t *testing.T, st *store.Store, account string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	other, err := st.CreateOrg(ctx, "inv-"+account[:min(8, len(account))], "Invites")
	if err != nil {
		t.Fatal(err)
	}
	exp := now.Add(InviteTTL)
	for i, o := range []string{org, other.ID} {
		if err := allApps(st, o).PutInvite(ctx, store.Invite{Hash: fmt.Sprintf("h-%s-%d", account, i), OrgID: o, Role: string(RoleOwner), CreatedBy: account, ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PutPlatformInvite(ctx, store.Invite{Hash: "h-op-" + account, Operator: true, CreatedBy: account, ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	if err := allApps(st, org).PutInvite(ctx, store.Invite{Hash: "h-else-" + account, OrgID: org, Role: string(RoleViewer), CreatedBy: "somebody-else", ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
}

// openInvitesBy counts the unused invites by.
func openInvitesBy(t *testing.T, st *store.Store, by string) int {
	t.Helper()
	var n int
	if err := store.Unscoped(st, "test").QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM invites WHERE created_by=? AND used_at=0`, by).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Recovering an account ends every invite it made, in every organisation
// and of none: a reset of its authenticator, a rotation of it and a change of
// its password. Nobody else's goes.
func TestAccountRecoveryEndsItsInvites(t *testing.T) {
	ctx := context.Background()
	ended := func(what string, st *store.Store, account string) {
		t.Helper()
		if n := openInvitesBy(t, st, account); n != 0 {
			t.Errorf("%s: %d invites of the account still open", what, n)
		}
		if n := openInvitesBy(t, st, "somebody-else"); n != 1 {
			t.Errorf("%s: %d of somebody else's invites open, want 1", what, n)
		}
	}

	w := newRotateWorld(t)
	dana := w.f.mustAccountID(t, "dana")
	putInvitesOf(t, w.f.st, dana, w.clock.Now())
	if err := w.svc.ResetTOTP(ctx, OwnerActor(org, audit.SourceCLI), "dana", "lost phone"); err != nil {
		t.Fatal(err)
	}
	ended("a reset of the authenticator", w.f.st, dana)

	w = newRotateWorld(t)
	dana = w.f.mustAccountID(t, "dana")
	putInvitesOf(t, w.f.st, dana, w.clock.Now())
	next := w.startRotation(t, w.actorA)
	if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, totpAt(next, w.clock.Now())); err != nil {
		t.Fatal(err)
	}
	ended("a rotation of the authenticator", w.f.st, dana)

	p := newPasswordWorld(t)
	putInvitesOf(t, p.f.st, p.id, p.clock.Now())
	if _, err := p.change(p.actorUI, danaPassword, p.code(), "Tr0ub4dor&3-the-next-one"); err != nil {
		t.Fatal(err)
	}
	ended("a change of the password", p.f.st, p.id)
}
