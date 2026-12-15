package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// One revoke ends everything an access issued (I5): its access tokens,
// its refresh token and its holds, pending or approved; and so does each
// cascade that ends an access.
func TestOneRevokeEndsEverything(t *testing.T) {
	ctx := context.Background()
	type world struct {
		f      *fixture
		svc    *Service
		dana   store.Account
		oauth  agentCred
		pasted AgentTokenCreated
	}
	setup := func(t *testing.T, f *fixture, dana store.Account) world {
		t.Helper()
		w := world{f: f, svc: f.srv.Service(), dana: dana}
		w.oauth = putAgent(t, f.st, org, dana.ID, []string{"read"}, time.Time{})
		all := allApps(f.st, org)
		for _, h := range []store.ApprovalHold{
			{ID: "hold-pending", State: "pending"},
			{ID: "hold-approved", State: "approved", DecidedAt: time.Now().UTC(), TicketUntil: time.Now().Add(15 * time.Minute).UTC()},
		} {
			h.OrgID, h.GrantID, h.AccountID, h.Method, h.Pattern, h.Summary = org, w.oauth.GrantID, dana.ID, "Redeploy", "POST /v1/apps/{app}/redeploy", "redeploy"
			h.RequestHash, h.CreatedAt, h.ExpiresAt = "x", time.Now().UTC(), time.Now().Add(15*time.Minute).UTC()
			if err := all.PutHold(ctx, h); err != nil {
				t.Fatal(err)
			}
		}
		own := putToken(t, f.st, org, dana.ID, kindPersonal, "laptop", []string{"read", "admin"}, time.Time{})
		code, body := pasteToken(t, f, own, AgentTokenRequest{Label: "pasted", Scopes: []Scope{ScopeRead}, Lifetime: "8h"})
		if code != 200 {
			t.Fatalf("paste: %d %s", code, body)
		}
		if err := jsonInto(body, &w.pasted); err != nil {
			t.Fatal(err)
		}
		for _, tok := range []string{w.oauth.Token, w.pasted.Token} {
			if code, _, body := f.call(t, tok, "GET", "/v1/agent", "", nil); code != 200 {
				t.Fatalf("before: %d %s", code, body)
			}
		}
		return w
	}
	ended := func(t *testing.T, w world, pastedToo bool) {
		t.Helper()
		toks := []string{w.oauth.Token}
		if pastedToo {
			toks = append(toks, w.pasted.Token)
		}
		for _, tok := range toks {
			if code, _, _ := w.f.call(t, tok, "GET", "/v1/agent", "", nil); code != 401 {
				t.Errorf("a token after the end: %d, want 401", code)
			}
		}
		if _, err := w.svc.RefreshGrant(ctx, "client-1", "sgr_"+w.oauth.GrantID, ""); err == nil || !strings.Contains(err.Error(), "invalid_grant") {
			t.Errorf("refresh after the end: %v, want invalid_grant", err)
		}
		for _, id := range []string{"hold-pending", "hold-approved"} {
			h, err := w.f.st.Hold(ctx, id)
			if err != nil || h.State != "expired" {
				t.Errorf("%s after the end: %+v, %v, want expired", id, h.State, err)
			}
		}
	}
	owner := OwnerActor(org, audit.SourceCLI)

	t.Run("revoke", func(t *testing.T) {
		f := newFixture(t, time.Second)
		w := setup(t, f, putMember(t, f.st, org, "dana", RoleAdmin, false))
		if err := w.svc.RevokeGrant(ctx, owner, w.oauth.GrantID); err != nil {
			t.Fatal(err)
		}
		if err := w.svc.RevokeGrant(ctx, owner, w.pasted.GrantID); err != nil {
			t.Fatal(err)
		}
		ended(t, w, true)
	})
	t.Run("member removed", func(t *testing.T) {
		f := newFixture(t, time.Second)
		w := setup(t, f, putMember(t, f.st, org, "dana", RoleAdmin, false))
		if _, err := w.svc.RemoveMember(ctx, owner, "dana"); err != nil {
			t.Fatal(err)
		}
		ended(t, w, true)
	})
	t.Run("role lowered", func(t *testing.T) {
		f := newFixture(t, time.Second)
		w := setup(t, f, putMember(t, f.st, org, "dana", RoleAdmin, false))
		if _, err := w.svc.SetMemberAccess(ctx, owner, "dana", AccessRequest{Role: RoleViewer}); err != nil {
			t.Fatal(err)
		}
		ended(t, w, true)
	})
	t.Run("authenticator replaced", func(t *testing.T) {
		f, clock := signInFixture(t)
		opID, _ := operatorAccount(t, f, clock, "opal")
		id, _ := newAccount(t, f, clock, "dana", danaPassword, RoleAdmin)
		dana, err := f.st.Account(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		w := setup(t, f, dana)
		if err := w.svc.ResetTOTP(ctx, opActor("opal", opID), "dana", reason); err != nil {
			t.Fatal(err)
		}
		ended(t, w, true)
	})
	t.Run("swept past expiry", func(t *testing.T) {
		f := newFixture(t, time.Second)
		w := setup(t, f, putMember(t, f.st, org, "dana", RoleAdmin, false))
		if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE agent_access SET expires_at=? WHERE id IN (?,?)`,
			time.Now().Add(-time.Minute).UnixNano(), w.oauth.GrantID, w.pasted.GrantID); err != nil {
			t.Fatal(err)
		}
		if err := w.svc.SweepOAuth(ctx); err != nil {
			t.Fatal(err)
		}
		ended(t, w, true)
	})
}

func jsonInto(body string, v any) error { return json.Unmarshal([]byte(body), v) }
