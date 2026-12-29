package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// agentCred is what putAgent makes: a grant, its access token and refresh
// token hash.
type agentCred struct {
	Token, GrantID, Refresh string
}

// putAgent gives account a grant in org for scopes (ending at expires, or
// in a day when zero) and an agent access token and refresh token on it.
func putAgent(t *testing.T, st *store.Store, org, account string, scopes []string, expires time.Time) agentCred {
	t.Helper()
	ctx := context.Background()
	if err := st.PutOAuthClient(ctx, store.OAuthClient{ID: "client-1", Name: "Claude Code"}); err != nil && !errors.Is(err, store.ErrExists) {
		t.Fatal(err)
	}
	gid, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	if expires.IsZero() {
		expires = time.Now().Add(24 * time.Hour)
	}
	if err := allApps(st, org).PutGrant(ctx, store.AgentGrant{ID: gid, OrgID: org, AccountID: account, ClientID: "client-1",
		Scopes: scopes, ExpiresAt: expires.UTC()}); err != nil {
		t.Fatal(err)
	}
	tok, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	tok = "sga_" + tok
	if _, err := allApps(st, org).PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: org, AccountID: account, Kind: kindAgent,
		Name: "agent", Scopes: scopes, GrantID: gid, ExpiresAt: time.Now().Add(time.Hour).UTC()}); err != nil {
		t.Fatal(err)
	}
	refresh := hashToken("sgr_" + gid)
	if err := st.PutRefresh(ctx, refresh, gid); err != nil {
		t.Fatal(err)
	}
	return agentCred{Token: tok, GrantID: gid, Refresh: refresh}
}

func TestAgentTokenIsThePersonClamped(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	// An operator account that is an admin of the org.
	opie := putMember(t, f.st, org, "opie", RoleAdmin, true)
	for _, scopes := range [][]string{{"deploy"}, {"read"}, {"admin"}, {"deploy", "secrets"}} {
		c := putAgent(t, f.st, org, opie.ID, scopes, time.Time{})
		p, err := svc.authenticate(ctx, c.Token)
		if err != nil {
			t.Fatalf("%v: %v", scopes, err)
		}
		if want := authz.ScopeSet(scopes, false) & roleSet(RoleAdmin); orgSet(p.access, org) != want {
			t.Errorf("%v: holds %v, want admin's within the scopes = %v", scopes, orgSet(p.access, org).Names(), want.Names())
		}
		if p.operator || !p.access.Agent {
			t.Errorf("%v: an agent principal holds the operator flag, or is not marked an agent", scopes)
		}
		if p.tokenHash != "" {
			t.Errorf("%v: an agent principal carries a tokenHash", scopes)
		}
		if p.kind != kindAgent || p.name != "opie" || p.accountID != opie.ID || p.org != org {
			t.Errorf("%v: principal = %+v", scopes, p)
		}
		if p.grantID != c.GrantID || p.clientID != "client-1" || p.clientName != "Claude Code" {
			t.Errorf("%v: grant/client = %q %q %q", scopes, p.grantID, p.clientID, p.clientName)
		}
		a, err := svc.Authenticate(ctx, c.Token)
		if err != nil {
			t.Fatal(err)
		}
		if !a.IsAgent() || a.GrantID != c.GrantID || a.ClientName != "Claude Code" || a.Name != "opie" || a.Account != opie.ID ||
			a.TokenHash != "" || a.SessionHash != "" || a.Operator {
			t.Errorf("%v: actor = %+v", scopes, a)
		}
	}
	if (Actor{}).IsAgent() {
		t.Error("the zero Actor is an agent")
	}
	// The identity of the grant never leaves in JSON.
	b, _ := json.Marshal(Actor{GrantID: "gggg", ClientID: "cccc", ClientName: "nnnn"})
	for _, leak := range []string{"gggg", "cccc", "nnnn"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("Actor JSON leaks grant identity: %s", b)
		}
	}
}

func TestAgentTokenRefusedAfterGrantEnds(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	dana := putMember(t, f.st, org, "dana", RoleAdmin, false)

	// An expired grant.
	c := putAgent(t, f.st, org, dana.ID, []string{"read"}, time.Now().Add(-time.Minute))
	if _, err := svc.authenticate(ctx, c.Token); !errors.Is(err, errNoToken) {
		t.Errorf("expired grant: %v, want errNoToken", err)
	}
	// A deleted grant (the token row is orphaned, as if a delete missed it).
	c = putAgent(t, f.st, org, dana.ID, []string{"read"}, time.Time{})
	if _, err := svc.authenticate(ctx, c.Token); err != nil {
		t.Fatalf("live grant: %v", err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `DELETE FROM agent_grants WHERE id=?`, c.GrantID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.authenticate(ctx, c.Token); !errors.Is(err, errNoToken) {
		t.Errorf("deleted grant: %v, want errNoToken", err)
	}
	// A token and grant of different accounts.
	eve := putMember(t, f.st, org, "eve", RoleAdmin, false)
	c = putAgent(t, f.st, org, eve.ID, []string{"read"}, time.Time{})
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE api_tokens SET account_id=? WHERE grant_id=?`, dana.ID, c.GrantID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.authenticate(ctx, c.Token); !errors.Is(err, errNoToken) {
		t.Errorf("token and grant of different accounts: %v, want errNoToken", err)
	}
	// A grant with no expiry, and an agent token with no expiry, fail closed.
	c = putAgent(t, f.st, org, eve.ID, []string{"read"}, time.Time{})
	if _, err := svc.authenticate(ctx, c.Token); err != nil {
		t.Fatalf("live grant: %v", err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE agent_grants SET expires_at=0 WHERE id=?`, c.GrantID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.authenticate(ctx, c.Token); !errors.Is(err, errNoToken) {
		t.Errorf("grant with no expiry: %v, want errNoToken", err)
	}
	c = putAgent(t, f.st, org, eve.ID, []string{"read"}, time.Time{})
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE api_tokens SET expires_at=0 WHERE grant_id=?`, c.GrantID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.authenticate(ctx, c.Token); !errors.Is(err, errNoToken) {
		t.Errorf("agent token with no expiry: %v, want errNoToken", err)
	}
	// An agent token with no grant id.
	tok := putToken(t, f.st, org, eve.ID, kindAgent, "agent", []string{"read"}, time.Time{})
	if _, err := svc.authenticate(ctx, tok); !errors.Is(err, errNoToken) {
		t.Errorf("agent token with no grant: %v, want errNoToken", err)
	}
	// Over HTTP it is a 401.
	c = putAgent(t, f.st, org, eve.ID, []string{"read"}, time.Now().Add(-time.Second))
	req, _ := http.NewRequest(http.MethodGet, f.http.URL+"/v1/apps", nil)
	req.Header.Set("Authorization", "Bearer "+c.Token)
	resp, err := f.http.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expired grant over HTTP = %d, want 401", resp.StatusCode)
	}
	// A member removed from the org (the grant row is left behind).
	c = putAgent(t, f.st, org, dana.ID, []string{"read"}, time.Time{})
	if err := allApps(f.st, org).RemoveMember(ctx, dana.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.authenticate(ctx, c.Token); !errors.Is(err, errNoToken) {
		t.Errorf("removed member: %v, want errNoToken", err)
	}
}

func auditEntriesAll(t *testing.T, f *fixture, org string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, org), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestAgentAuditNamesAgent(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	dana := putMember(t, f.st, org, "dana", RoleAdmin, false)
	c := putAgent(t, f.st, org, dana.ID, []string{"deploy"}, time.Time{})
	if err := testClient(t, f.http.URL, c.Token).SetEnv(ctx, "plain", "web.WARN_DAYS", "45"); err != nil { // an app with no secrets: not held
		t.Fatal(err)
	}
	var es []audit.Entry
	for _, e := range auditEntriesAll(t, f, org) {
		if e.Actor == "dana" && e.Source == audit.SourceOAuth {
			es = append(es, e)
		}
	}
	if len(es) == 0 {
		t.Fatalf("no entry by dana with source oauth; log: %+v", auditEntriesAll(t, f, org))
	}
	for _, e := range es {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), c.Token) || strings.Contains(string(raw), hashToken(c.Token)) {
			t.Errorf("entry %s carries the token: %s", e.Action, raw)
		}
		if e.Data["client_name"] != "Claude Code" || e.Data["client_id"] != "client-1" || e.Data["grant"] != c.GrantID {
			t.Errorf("entry %s data = %v, want client_name, client_id and grant", e.Action, e.Data)
		}
	}
	// A person's own token on the same route has no agent data.
	own := putToken(t, f.st, org, dana.ID, kindPersonal, "laptop", []string{"deploy"}, time.Time{})
	if err := testClient(t, f.http.URL, own).SetEnv(ctx, "galerie", "api.WARN_DAYS", "46"); err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, e := range auditEntriesAll(t, f, org) {
		if e.Actor == "dana" && e.Source == audit.SourceCLI {
			seen = true
			if _, ok := e.Data["grant"]; ok {
				t.Errorf("a person's own entry carries a grant: %v", e.Data)
			}
		}
	}
	if !seen {
		t.Error("no entry by dana's own token with source cli")
	}
	if v, err := f.log.Verify(ctx, allApps(f.st, org)); err != nil || v.FirstBad != 0 {
		t.Errorf("verify = %+v, %v", v, err)
	}
}

// agentActor is an actor that reached a method as an agent, with every perm
// (the operator's included) so only the agent rule can refuse it.
func agentActor() Actor {
	return Actor{Org: org, Name: "dana", Account: "acc", Access: testAccess(org, "acc", RoleOwner), Operator: true, Source: audit.SourceOAuth,
		TokenHash: "x", SessionHash: "y", GrantID: "g1", ClientID: "c1", ClientName: "Claude Code"}
}

func TestNeverForAgents(t *testing.T) {
	ctx := context.Background()
	svc := newFixture(t, time.Second).srv.Service()
	a := agentActor()
	calls := map[string]func() error{
		"CreateToken": func() error {
			_, err := svc.CreateToken(ctx, a, TokenRequest{Name: "x", Scopes: []Scope{ScopeRead}})
			return err
		},
		"CreateInvite": func() error { _, err := svc.CreateInvite(ctx, a, InviteRequest{Role: RoleViewer}); return err },
		"CreatePlatformInvite": func() error {
			_, err := svc.CreatePlatformInvite(ctx, a, "reason")
			return err
		},
		"Invites":              func() error { _, err := svc.Invites(ctx, a); return err },
		"RevokeInvite":         func() error { return svc.RevokeInvite(ctx, a, "abc") },
		"PlatformInvites":      func() error { _, err := svc.PlatformInvites(ctx, a); return err },
		"RevokePlatformInvite": func() error { return svc.RevokePlatformInvite(ctx, a, "abc") },
		"RotateTOTP":           func() error { _, err := svc.RotateTOTP(ctx, a, "pw", "123456"); return err },
		"ConfirmRotateTOTP":    func() error { _, err := svc.ConfirmRotateTOTP(ctx, a, "123456"); return err },
		"ChangePassword": func() error {
			_, err := svc.ChangePassword(ctx, a, ChangePasswordBody{Password: "pw", TOTP: "123456", NewPassword: "a new password here"})
			return err
		},
		// AcceptInvite takes no Actor, so no agent can reach it as a
		// principal: its refusal is structural (checked below by its
		// signature), and it has no call here.
		"AcceptInvite": nil,
		// JoinOrg takes the account's own sign-in: never an agent's.
		"JoinOrg": func() error { _, err := svc.JoinOrg(ctx, a, "code"); return err },
		// SwitchOrg trades the account's own sign-in: never an agent's.
		"SwitchOrg": func() error { _, err := svc.SwitchOrg(ctx, a, "acme"); return err },
		// Consent: an agent can never grant itself (or another) access.
		"PendingCode": func() error { _, err := svc.PendingCode(ctx, a, "BCDF-GHJK"); return err },
		"PendingAuthorize": func() error {
			_, err := svc.PendingAuthorize(ctx, a, AuthorizeRequest{Issuer: "https://x.example.net", ClientID: cliClientID})
			return err
		},
		"ConsentDevice": func() error {
			return svc.ConsentDevice(ctx, a, "BCDF-GHJK", Consent{Org: org, Scopes: []Scope{ScopeRead}, Lifetime: 8 * time.Hour, Approve: true})
		},
		"RevokeGrant": func() error { return svc.RevokeGrant(ctx, a, "g1") },
		"Approvals": func() error {
			_, err := svc.Approvals(ctx, a)
			return err
		},
		"Reauthenticate": func() error { return svc.Reauthenticate(ctx, a, "sh", "123456") },
		"ProveOperator":  func() error { return svc.ProveOperator(ctx, a, "sh", "123456") },
		"ApproveHold":    func() error { return svc.ApproveHold(ctx, a, "sh", "h1") },
		"DenyHold":       func() error { return svc.DenyHold(ctx, a, "sh", "h1") },
		"FillSecret":     func() error { _, err := svc.FillSecret(ctx, a, "sh", "h1", "value"); return err },
		// Node grants: an operator's alone (the agent here holds the flag).
		"GrantNode":       func() error { return grantOnly(svc.GrantNode(ctx, a, "box", org)) },
		"RevokeNodeGrant": func() error { return svc.RevokeNodeGrant(ctx, a, "box", org) },
		"RequestCleanup":  func() error { _, err := svc.RequestCleanup(ctx, a, "box"); return err },
		"ReplaceVerifierKey": func() error {
			_, err := svc.ReplaceVerifierKey(ctx, a, "box")
			return err
		},
		// Host assignments: an operator's alone.
		"AcceptAuditBreak": func() error {
			_, err := svc.AcceptAuditBreak(ctx, a, PlatformAuditAcceptRequest{Reason: "why"})
			return err
		},
		"AssignHost": func() error {
			_, err := svc.AssignHost(ctx, a, "perline.example.net", HostAssignRequest{Org: "acme"})
			return err
		},
		"UnassignHost": func() error { return svc.UnassignHost(ctx, a, "perline.example.net") },
		// A move: an operator's who owns both organisations, never an agent's.
		"PlanMove": func() error {
			_, err := svc.PlanMove(ctx, a, "galerie", MoveRequest{To: "acme"})
			return err
		},
		"MoveApp": func() error {
			_, err := svc.MoveApp(ctx, a, "galerie", MoveRequest{To: "acme", Plan: "sha256:x"})
			return err
		},
		// A webhook's signing secret: minted only for a person.
		"RotateWebhookSecret": func() error { _, err := svc.RotateWebhookSecret(ctx, a, "hook"); return err },
		"SetAccountEmail": func() error {
			return svc.SetAccountEmail(ctx, a, EmailRequest{Email: "ada@example.net", Code: "123456"})
		},
		"VerifyAccountEmail":     func() error { return svc.VerifyAccountEmail(ctx, a, EmailVerifyRequest{Code: "123456"}) },
		"RotateBoxWebhookSecret": func() error { _, err := svc.RotateBoxWebhookSecret(ctx, a, "hook"); return err },
		// Consent to sealing secrets to a node's new key: the person's.
		"ApproveNodeKey": func() error { return svc.ApproveNodeKey(ctx, a, "box", "k") },
		// An agent would clear its own mark on an env variable it set.
		"ConfirmEnv": func() error {
			return svc.ConfirmEnv(ctx, a, "galerie", []EnvConfirmVar{{Name: "api.WARN_DAYS", ValueSHA256: valueSHA256("x")}})
		},
		"ConsentCode": func() error {
			_, err := svc.ConsentCode(ctx, a, AuthorizeRequest{Issuer: "https://x.example.net", ClientID: cliClientID},
				Consent{Org: org, Scopes: []Scope{ScopeRead}, Lifetime: 8 * time.Hour, Approve: true})
			return err
		},
	}
	typ := reflect.TypeOf(svc)
	for name := range neverForAgents {
		m, ok := typ.MethodByName(name)
		if !ok {
			t.Errorf("neverForAgents lists %q, which is not an exported *Service method", name)
			continue
		}
		if _, ok := neverForAgentsWhat[name]; !ok {
			t.Errorf("%s has no refusal text in neverForAgentsWhat", name)
		}
		call, listed := calls[name]
		if !listed {
			t.Errorf("TestNeverForAgents has no case for %s", name)
			continue
		}
		hasActor := slices.Contains(argTypes(m.Type), reflect.TypeOf(Actor{}))
		if call == nil {
			if hasActor {
				t.Errorf("%s takes an Actor but the test skips it", name)
			}
			continue
		}
		if !hasActor {
			t.Errorf("%s has a call case but takes no Actor", name)
		}
		err := call()
		wantKind(t, name+" as an agent", err, KindForbidden)
		if !strings.Contains(err.Error(), "agents cannot") || !strings.Contains(err.Error(), "ask the person") {
			t.Errorf("%s: message %q", name, err)
		}
	}
	for name := range neverForAgentsWhat {
		if !neverForAgents[name] {
			t.Errorf("neverForAgentsWhat has %q, which neverForAgents does not", name)
		}
	}
	for name := range calls {
		if !neverForAgents[name] {
			t.Errorf("TestNeverForAgents calls %s, which neverForAgents does not list", name)
		}
	}
	// A person's actor is not refused by the rule.
	if err := refuseAgent(Actor{Account: "acc"}, "CreateToken"); err != nil {
		t.Errorf("refuseAgent on a person = %v", err)
	}
}

func argTypes(t reflect.Type) []reflect.Type {
	var out []reflect.Type
	for i := 1; i < t.NumIn(); i++ { // 0 is the receiver
		out = append(out, t.In(i))
	}
	return out
}

func TestRevocationEndsGrants(t *testing.T) {
	ctx := context.Background()
	live := func(t *testing.T, st *store.Store, c agentCred) (grant, token, refresh int) {
		t.Helper()
		count := func(q string) int {
			var n int
			if err := store.Unscoped(st, "test").QueryRowContext(ctx, q, c.GrantID).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		return count(`SELECT COUNT(*) FROM agent_grants WHERE id=?`),
			count(`SELECT COUNT(*) FROM api_tokens WHERE grant_id=?`),
			count(`SELECT COUNT(*) FROM refresh_tokens WHERE grant_id=?`)
	}
	gone := func(t *testing.T, st *store.Store, c agentCred) {
		t.Helper()
		if g, k, r := live(t, st, c); g != 0 || k != 0 || r != 0 {
			t.Errorf("grants/tokens/refresh left = %d/%d/%d", g, k, r)
		}
	}
	had := func(t *testing.T, st *store.Store, c agentCred) {
		t.Helper()
		if g, k, r := live(t, st, c); g != 1 || k != 1 || r != 1 {
			t.Fatalf("grants/tokens/refresh = %d/%d/%d, want 1/1/1", g, k, r)
		}
	}

	t.Run("member removed", func(t *testing.T) {
		f := newFixture(t, time.Second)
		svc := f.srv.Service()
		dana := putMember(t, f.st, org, "dana", RoleDeployer, false)
		c := putAgent(t, f.st, org, dana.ID, []string{"read"}, time.Time{})
		had(t, f.st, c)
		mc, err := svc.RemoveMember(ctx, OwnerActor(org, audit.SourceCLI), "dana")
		if err != nil {
			t.Fatal(err)
		}
		gone(t, f.st, c)
		if mc.TokensRevoked != 1 {
			t.Errorf("tokens_revoked = %d, want 1 (the agent token counts)", mc.TokensRevoked)
		}
	})
	t.Run("role set", func(t *testing.T) {
		f := newFixture(t, time.Second)
		svc := f.srv.Service()
		dana := putMember(t, f.st, org, "dana", RoleAdmin, false)
		c := putAgent(t, f.st, org, dana.ID, []string{"read"}, time.Time{})
		had(t, f.st, c)
		mc, err := svc.SetMemberAccess(ctx, OwnerActor(org, audit.SourceCLI), "dana", AccessRequest{Role: RoleViewer})
		if err != nil {
			t.Fatal(err)
		}
		gone(t, f.st, c)
		if mc.TokensRevoked != 1 {
			t.Errorf("tokens_revoked = %d, want 1 (the agent token counts)", mc.TokensRevoked)
		}
	})
	t.Run("totp reset", func(t *testing.T) {
		f, clock := signInFixture(t)
		svc := f.srv.Service()
		opID, _ := operatorAccount(t, f, clock, "opal")
		id, _ := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
		c := putAgent(t, f.st, org, id, []string{"read"}, time.Time{})
		had(t, f.st, c)
		if err := svc.ResetTOTP(ctx, opActor("opal", opID), "dana", reason); err != nil {
			t.Fatal(err)
		}
		gone(t, f.st, c)
		es := auditEntries(t, f, platformOrg, "account.totp.reset")
		if len(es) != 1 || es[0].Data["tokens_revoked"] != float64(1) {
			t.Errorf("reset audit = %+v, want tokens_revoked 1 (the agent token counts)", es)
		}
	})
	t.Run("totp rotated", func(t *testing.T) {
		w := newRotateWorld(t)
		acc, err := w.f.st.AccountByName(ctx, "dana")
		if err != nil {
			t.Fatal(err)
		}
		c := putAgent(t, w.f.st, org, acc.ID, []string{"read"}, time.Time{})
		had(t, w.f.st, c)
		uri, err := w.svc.RotateTOTP(ctx, w.actorA, danaPassword, totpAt(w.secret, w.clock.Now()))
		if err != nil {
			t.Fatal(err)
		}
		// Starting a rotation changes nothing yet.
		had(t, w.f.st, c)
		w.next()
		if _, err := w.svc.ConfirmRotateTOTP(ctx, w.actorA, totpAt(uriSecret(t, uri), w.clock.Now())); err != nil {
			t.Fatal(err)
		}
		gone(t, w.f.st, c)
		// The caller's own token stays.
		if _, err := w.svc.authenticate(ctx, w.tokenA); err != nil {
			t.Errorf("the caller's own token after rotation: %v", err)
		}
	})
	t.Run("org deleted", func(t *testing.T) {
		f := newFixture(t, time.Second)
		svc := f.srv.Service()
		ann := memberActor(t, f.st, org, "ann", RoleAdmin)
		o, err := svc.CreateOrg(ctx, ann, "acme", "Acme")
		if err != nil {
			t.Fatal(err)
		}
		c := putAgent(t, f.st, o.ID, ann.Account, []string{"read"}, time.Time{})
		had(t, f.st, c)
		acme := Actor{Org: o.ID, Name: "ann", Account: ann.Account, Access: testAccess(o.ID, ann.Account, RoleOwner), Source: audit.SourceCLI}
		if err := svc.DeleteOrg(ctx, acme); err != nil {
			t.Fatal(err)
		}
		gone(t, f.st, c)
	})
	t.Run("another org's grant survives a removal here", func(t *testing.T) {
		f := newFixture(t, time.Second)
		svc := f.srv.Service()
		dana := putMember(t, f.st, org, "dana", RoleDeployer, false)
		if _, err := f.st.EnsureOrg(ctx, "other"); err != nil {
			t.Fatal(err)
		}
		if err := allApps(f.st, "other").SetMember(ctx, dana.ID, string(RoleViewer), ""); err != nil {
			t.Fatal(err)
		}
		here := putAgent(t, f.st, org, dana.ID, []string{"read"}, time.Time{})
		there := putAgent(t, f.st, "other", dana.ID, []string{"read"}, time.Time{})
		if _, err := svc.RemoveMember(ctx, OwnerActor(org, audit.SourceCLI), "dana"); err != nil {
			t.Fatal(err)
		}
		gone(t, f.st, here)
		had(t, f.st, there)
	})
}

// An agent's use of its access shows on its grant: Grants (the CLI's
// `grants`, the Tokens page) tells when it was last used, not "never".
func TestAgentUseShowsOnItsGrant(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	actor := memberActor(t, f.st, org, "dana", RoleDeployer)
	c := putAgent(t, f.st, org, actor.Account, []string{"db.read"}, time.Time{})
	before := time.Now()
	if _, err := svc.authenticate(ctx, c.Token); err != nil {
		t.Fatal(err)
	}
	gs, err := svc.Grants(ctx, actor)
	if err != nil {
		t.Fatal(err)
	}
	var used time.Time
	for _, g := range gs {
		if g.ID == c.GrantID {
			used = g.LastUsed
		}
	}
	if used.Before(before.Add(-time.Second)) {
		t.Errorf("the grant's last use is %v after a use at %v", used, before)
	}
}
