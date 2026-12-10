package api

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// A UI session acts as its account with its role's perms in its
// organisation, read each time: an operator also holds the operator flag; a
// non-member, an unknown account and an org-less session are not valid.
func TestSessionActor(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	vid, _ := newAccount(t, f, clock, "vera", danaPassword, RoleViewer)
	aid, _ := newAccount(t, f, clock, "adam", danaPassword, RoleAdmin)
	oid, _ := operatorAccount(t, f, clock, "opal")

	a, err := svc.SessionActor(ctx, vid, org)
	if err != nil || a.Name != "vera" || a.Account != vid || a.Org != org || a.Source != SourceUI || orgSet(a.Access, org) != roleSet(RoleViewer) || a.Operator {
		t.Fatalf("viewer = %+v, %v", a, err)
	}
	if a, err := svc.SessionActor(ctx, aid, org); err != nil || orgSet(a.Access, org) != roleSet(RoleAdmin) || a.Holds(authz.MembersManage) {
		t.Errorf("admin = %+v, %v", a, err)
	}
	// An operator who is not a member of the org is refused: a session acts
	// in an organisation it belongs to.
	if _, err := svc.SessionActor(ctx, oid, org); !IsUnauthenticated(err) {
		t.Errorf("a non-member operator: err = %v", err)
	}
	if err := allApps(f.st, org).SetMember(ctx, oid, string(RoleViewer), ""); err != nil {
		t.Fatal(err)
	}
	if a, err := svc.SessionActor(ctx, oid, org); err != nil || !a.Holds(authz.OrgRead) || !a.Operator || a.Holds(authz.OrgWrite) {
		t.Errorf("a viewer operator = %+v, %v", a, err)
	}
	// The role is read at each call.
	if err := allApps(f.st, org).SetMember(ctx, vid, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	if a, err := svc.SessionActor(ctx, vid, org); err != nil || !a.Holds(authz.MembersManage) {
		t.Errorf("a promoted viewer = %+v, %v", a, err)
	}
	for name, c := range map[string][2]string{"unknown account": {"nobody", org}, "no account": {"", org}, "no org": {vid, ""}, "other org": {vid, "elsewhere"}} {
		if _, err := svc.SessionActor(ctx, c[0], c[1]); !IsUnauthenticated(err) {
			t.Errorf("%s: err = %v, want unauthenticated", name, err)
		}
	}
}

func TestAccountOrgsAndHasAccounts(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	if has, err := svc.HasAccounts(ctx); err != nil || has {
		t.Fatalf("HasAccounts on a box with none = %v, %v", has, err)
	}
	id, _ := newAccount(t, f, clock, "dana", danaPassword, RoleOwner)
	if has, err := svc.HasAccounts(ctx); err != nil || !has {
		t.Fatalf("HasAccounts = %v, %v", has, err)
	}
	orgs, err := svc.AccountOrgs(ctx, id)
	if err != nil || len(orgs) != 1 || orgs[0].ID != org {
		t.Fatalf("AccountOrgs = %+v, %v", orgs, err)
	}
	if orgs, err := svc.AccountOrgs(ctx, "nobody"); err != nil || len(orgs) != 0 {
		t.Errorf("AccountOrgs of nobody = %+v, %v", orgs, err)
	}
}

// ConfirmSignIn: the password and a code from the pending seed confirm it
// and sign in (audited); a wrong code is the one refusal; after a reset the
// password alone yields a new seed and no sign-in.
func TestConfirmSignIn(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	code, err := svc.CreateInvite(ctx, OwnerActor(org, audit.SourceCLI), InviteRequest{Role: RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	id, uri, err := svc.AcceptInvite(ctx, code, "dana", danaPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	secret := uriSecret(t, uri)
	req := SignInRequest{Account: "dana", Password: danaPassword, TOTP: "000000", Addr: addrA}
	if _, err := svc.ConfirmSignIn(ctx, req); !errors.Is(err, errNoToken) {
		t.Fatalf("a wrong code: err = %v", err)
	}
	// SignIn does not take a pending account.
	req.TOTP = totpAt(secret, clock.Now())
	if _, err := svc.SignIn(ctx, req); !errors.Is(err, errNoToken) {
		t.Fatalf("SignIn of a pending account: err = %v", err)
	}
	res, err := svc.ConfirmSignIn(ctx, req)
	if err != nil || res.AccountID != id || len(res.Orgs) != 1 || res.TOTPURI != "" {
		t.Fatalf("ConfirmSignIn = %+v, %v", res, err)
	}
	if es := platformEntries(t, f, "signin"); len(es) != 1 || es[0].Actor != "dana" {
		t.Errorf("signin entries = %+v", es)
	}
	// Confirmed now: it is a sign-in account, and ConfirmSignIn refuses it.
	clock.Add(30 * time.Second)
	req.TOTP = totpAt(secret, clock.Now())
	if _, err := svc.ConfirmSignIn(ctx, req); !errors.Is(err, errNoToken) {
		t.Errorf("ConfirmSignIn of a confirmed account: err = %v", err)
	}
	// An operator resets it: the password alone gives a new seed.
	op := OwnerActor(org, audit.SourceCLI)
	if err := svc.ResetTOTP(ctx, op, "dana", reason); err != nil {
		t.Fatal(err)
	}
	res, err = svc.ConfirmSignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, Addr: addrA})
	if err != nil || res.TOTPURI == "" || len(res.Orgs) != 0 {
		t.Fatalf("after a reset: %+v, %v", res, err)
	}
	if es := platformEntries(t, f, "signin"); len(es) != 1 {
		t.Errorf("a re-enrolment was audited as a sign-in: %d entries", len(es))
	}
}

// A session of PlatformSessionOrg is an operator's of no organisation: the
// actor has the operator flag alone and no org; an account that is not an
// operator is not valid there, and nor is one that stopped being one.
func TestSessionActorOfNoOrganisation(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	vid, _ := newAccount(t, f, clock, "vera", danaPassword, RoleViewer)
	oid, _ := operatorAccount(t, f, clock, "opal")
	a, err := svc.SessionActor(ctx, oid, PlatformSessionOrg)
	if err != nil || a.Org != "" || a.Name != "opal" || a.Account != oid || a.Source != SourceUI || a.Access.Member() || !a.Operator {
		t.Fatalf("an operator of no organisation = %+v, %v", a, err)
	}
	if _, err := svc.SessionActor(ctx, vid, PlatformSessionOrg); !IsUnauthenticated(err) {
		t.Errorf("a non-operator: err = %v, want unauthenticated", err)
	}
	if err := f.st.SetAccountOperator(ctx, oid, false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SessionActor(ctx, oid, PlatformSessionOrg); !IsUnauthenticated(err) {
		t.Errorf("a demoted operator: err = %v, want unauthenticated", err)
	}
}

// PendingInvites counts the unused, unexpired invites for an operator only;
// an operator invite's reason is checked and recorded when given.
func TestPendingInvitesAndPlatformInviteReason(t *testing.T) {
	f, _ := signInFixture(t)
	ctx := context.Background()
	svc := f.srv.Service()
	op := OwnerActor(org, audit.SourceCLI)
	before, err := svc.PendingInvites(ctx, op)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreatePlatformInvite(ctx, op, ""); kindOf(err) != KindInvalid {
		t.Errorf("no reason: err = %v", err)
	}
	if _, err := svc.CreatePlatformInvite(ctx, op, "two\nlines"); kindOf(err) != KindInvalid {
		t.Errorf("an unprintable reason: err = %v", err)
	}
	code, err := svc.CreatePlatformInvite(ctx, op, "a second operator")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := svc.PendingInvites(ctx, op); err != nil || n != before+1 {
		t.Errorf("PendingInvites = %d, %v; want %d", n, err, before+1)
	}
	es := platformEntries(t, f, "invite.platform.create")
	if last := es[len(es)-1]; last.Data["reason"] != "a second operator" {
		t.Errorf("the invite's entry: %+v", last)
	}
	if _, _, err := svc.AcceptInvite(ctx, code, "newop", danaPassword, ""); err != nil {
		t.Fatal(err)
	}
	if n, err := svc.PendingInvites(ctx, op); err != nil || n != before {
		t.Errorf("after accepting: PendingInvites = %d, %v; want %d", n, err, before)
	}
	viewer := Actor{Org: org, Name: "vera", Access: testAccess(org, "", RoleViewer)}
	if _, err := svc.PendingInvites(ctx, viewer); kindOf(err) != KindForbidden {
		t.Errorf("a viewer: err = %v, want forbidden", err)
	}
}
