package api

import (
	"context"
	"testing"
)

// Another organisation's answer says that updates are the default
// organisation's, and names it to who may switch to it: a member of it. An
// operator who isn't one learns that it is elsewhere; anyone else nothing.
func TestUpdateInfoSaysWhereUpdatesAre(t *testing.T) {
	u := newUpdateFixture(t, "v0.4.0", nil)
	ctx := context.Background()
	svc := u.srv.Service()
	acme, err := u.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	both := putMember(t, u.st, org, "dana", RoleOwner, false)
	if err := allApps(u.st, acme.ID).SetMember(ctx, both.ID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	op := putMember(t, u.st, acme.ID, "olga", RoleOwner, true)
	plain := putMember(t, u.st, acme.ID, "ida", RoleOwner, false)
	for _, c := range []struct {
		who       string
		account   string
		operator  bool
		elsewhere bool
		in        string
	}{
		{"a member of both", both.ID, false, true, "default"},
		{"an operator of acme alone", op.ID, true, true, ""},
		{"an owner of acme alone", plain.ID, false, false, ""},
	} {
		info, err := svc.UpdateInfo(ctx, Actor{Org: acme.ID, Name: c.who, Account: c.account, Source: SourceCLI, Operator: c.operator,
			Access: testAccess(acme.ID, c.account, RoleOwner)})
		if err != nil {
			t.Fatal(err)
		}
		if info.Elsewhere != c.elsewhere || info.ManagedIn != c.in {
			t.Errorf("%s: elsewhere %v in %q", c.who, info.Elsewhere, info.ManagedIn)
		}
	}
	if info, err := svc.UpdateInfo(ctx, OwnerActor(org, SourceCLI)); err != nil || info.Elsewhere || info.ManagedIn != "" {
		t.Errorf("the default organisation: %+v, %v", info, err)
	}
}
