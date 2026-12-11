package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestGrantsListAndRevoke(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	dee := memberActor(t, f.st, org, "dee", RoleDeployer)
	eli := memberActor(t, f.st, org, "eli", RoleDeployer)
	dc := putAgent(t, f.st, org, dee.Account, []string{"deploy"}, time.Time{})
	ec := putAgent(t, f.st, org, eli.Account, []string{"read"}, time.Time{})

	// A member sees its own grant, with the client's name, never a token.
	gs, err := svc.Grants(ctx, dee)
	if err != nil || len(gs) != 1 || gs[0].ID != dc.GrantID || gs[0].Client != "Claude Code" || gs[0].Account != "dee" ||
		len(gs[0].Scopes) != 1 || gs[0].Scopes[0] != "deploy" || gs[0].Expires.IsZero() || gs[0].Created.IsZero() {
		t.Fatalf("dee's grants = %+v, %v", gs, err)
	}
	raw, _ := json.Marshal(gs)
	if strings.Contains(string(raw), dc.Token) || strings.Contains(string(raw), dc.Refresh) {
		t.Errorf("listing carries a token: %s", raw)
	}
	// An owner sees the organisation's.
	if gs, err := svc.Grants(ctx, olive); err != nil || len(gs) != 2 {
		t.Errorf("olive's grants = %+v, %v", gs, err)
	}
	// Another member cannot revoke: the grant is not found to eli.
	wantKind(t, "eli revokes dee's grant", svc.RevokeGrant(ctx, eli, dc.GrantID), KindNotFound)
	if _, err := f.st.Grant(ctx, dc.GrantID); err != nil {
		t.Fatalf("grant after refused revoke: %v", err)
	}
	wantKind(t, "no such grant", svc.RevokeGrant(ctx, dee, "nope"), KindNotFound)
	// The person revokes its own: the grant, its tokens and refresh tokens go.
	if err := svc.RevokeGrant(ctx, dee, dc.GrantID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate(ctx, dc.Token); !IsUnauthenticated(err) {
		t.Errorf("token after revoke: %v", err)
	}
	if _, _, err := f.st.RefreshToken(ctx, dc.Refresh); err == nil {
		t.Error("refresh token survived the revoke")
	}
	es := auditEntries(t, f, org, "oauth.revoke")
	if len(es) != 1 || es[0].Actor != "dee" || es[0].Data["grant"] != dc.GrantID || es[0].Data["client_id"] != "client-1" {
		t.Errorf("audit = %+v", es)
	}
	// An owner revokes another's.
	if err := svc.RevokeGrant(ctx, olive, ec.GrantID); err != nil {
		t.Errorf("owner revokes: %v", err)
	}
	wantKind(t, "again", svc.RevokeGrant(ctx, olive, ec.GrantID), KindNotFound)
}

func TestTokensHidesAgentTokens(t *testing.T) {
	f := newFixture(t, time.Second)
	svc := f.srv.Service()
	olive := memberActor(t, f.st, org, "olive", RoleOwner)
	putAgent(t, f.st, org, olive.Account, []string{"read"}, time.Time{})
	ts, err := svc.Tokens(context.Background(), olive)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range ts {
		if v.Kind == kindAgent {
			t.Errorf("Tokens lists an agent token: %+v", v)
		}
	}
}

func TestNewConsentReplacesGrant(t *testing.T) {
	e := newOAuthEnv(t)
	ctx := context.Background()
	dana := putMember(t, e.f.st, org, "dana", RoleAdmin, false)
	eve := putMember(t, e.f.st, org, "eve", RoleAdmin, false)
	e.deviceTokens(t, dana.ID, "read")
	e.deviceTokens(t, eve.ID, "read")
	first, _ := allApps(e.f.st, org).Grants(ctx, dana.ID)
	if len(first) != 1 {
		t.Fatalf("grants = %d", len(first))
	}
	e.clk.Add(time.Minute)
	e.deviceTokens(t, dana.ID, "deploy")
	gs, _ := allApps(e.f.st, org).Grants(ctx, dana.ID)
	if len(gs) != 1 || gs[0].ID == first[0].ID || len(gs[0].Scopes) != 1 || gs[0].Scopes[0] != "deploy" {
		t.Fatalf("after a new consent: %+v", gs)
	}
	// The other person's grant is untouched.
	if gs, _ := allApps(e.f.st, org).Grants(ctx, eve.ID); len(gs) != 1 {
		t.Errorf("eve's grants = %d", len(gs))
	}
	es := auditEntries(t, e.f, org, "oauth.grant_replaced")
	if len(es) != 1 || es[0].Data["old_grant"] != first[0].ID || es[0].Data["grant"] != gs[0].ID {
		t.Errorf("audit = %+v", es)
	}
}
