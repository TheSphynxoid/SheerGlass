package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func count(t *testing.T, s *Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.q.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func mkGrant(t *testing.T, s *Store, id, org, account, client string) AgentGrant {
	t.Helper()
	ctx := context.Background()
	if _, err := s.OAuthClient(ctx, client); errors.Is(err, ErrNotFound) {
		if err := s.PutOAuthClient(ctx, OAuthClient{ID: client, Name: client, RedirectURIs: []string{"http://127.0.0.1/cb"}, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	g := AgentGrant{ID: id, OrgID: org, AccountID: account, ClientID: client, Scopes: []string{"read", "deploy"},
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := putGrant(s, ctx, g); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestGrantDeleteTakesTokens(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mkGrant(t, s, "g1", "o1", "a1", "c1")
	mkGrant(t, s, "g2", "o1", "a1", "c1")
	if _, err := putToken(s, ctx, APIToken{Hash: "t1", OrgID: "o1", AccountID: "a1", Kind: "agent", GrantID: "g1", Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := putToken(s, ctx, APIToken{Hash: "t2", OrgID: "o1", AccountID: "a1", Kind: "agent", GrantID: "g2", Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"r1", "r2"} {
		if err := s.PutRefresh(ctx, h, "g1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutRefresh(ctx, "r3", "g2"); err != nil {
		t.Fatal(err)
	}
	if err := everyApp(s, "o1").DeleteGrant(ctx, "g1"); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM api_tokens WHERE grant_id='g1'`); n != 0 {
		t.Errorf("tokens left = %d", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM refresh_tokens WHERE grant_id='g1'`); n != 0 {
		t.Errorf("refresh left = %d", n)
	}
	if _, err := s.Grant(ctx, "g1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("grant = %v", err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM api_tokens`) + count(t, s, `SELECT COUNT(*) FROM refresh_tokens`); n != 2 {
		t.Errorf("other grant's rows = %d, want 2", n)
	}
	if err := everyApp(s, "o1").DeleteGrant(ctx, "g1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete = %v", err)
	}
	tok, err := s.APIToken(ctx, "t2")
	if err != nil || tok.GrantID != "g2" {
		t.Errorf("token = %+v, %v", tok, err)
	}
}

func TestRotateRefreshDetectsReuse(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mkGrant(t, s, "g1", "o1", "a1", "c1")
	if err := s.PutRefresh(ctx, "A", "g1"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	g, reused, err := s.RotateRefresh(ctx, "A", "B", now)
	if err != nil || reused || g != "g1" {
		t.Fatalf("rotate = %q %v %v", g, reused, err)
	}
	g, reused, err = s.RotateRefresh(ctx, "A", "C", now)
	if err != nil || !reused || g != "g1" {
		t.Fatalf("reuse = %q %v %v", g, reused, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM refresh_tokens WHERE hash='C'`); n != 0 {
		t.Error("reuse issued a token")
	}
	if _, _, err := s.RotateRefresh(ctx, "nope", "D", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
	if _, reused, err := s.RotateRefresh(ctx, "B", "E", now); err != nil || reused {
		t.Errorf("rotate B = %v %v", reused, err)
	}
}

func TestUseCodeOnce(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	c := OAuthCode{Hash: "h", Kind: "code", ClientID: "c1", OrgID: "o1", AccountID: "a1", Scopes: []string{"read"},
		RedirectURI: "http://127.0.0.1/cb", Challenge: "ch", Resource: "https://x", State: "approved", GrantID: "g1",
		ExpiresAt: time.Now().Add(time.Minute)}
	if err := s.PutCode(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.UseCode(ctx, "h")
	if err != nil || !ok || got.Challenge != "ch" || got.GrantID != "g1" || got.Scopes[0] != "read" {
		t.Fatalf("first use = %+v %v %v", got, ok, err)
	}
	got, ok, err = s.UseCode(ctx, "h")
	if err != nil || ok {
		t.Fatalf("second use = %v %v", ok, err)
	}
	if got.GrantID != "g1" {
		t.Errorf("reused code should still say what it issued: %+v", got)
	}
	if _, ok, err := s.UseCode(ctx, "none"); err != nil || ok {
		t.Errorf("unknown = %v %v", ok, err)
	}
}

func TestCodeStateAndLookup(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	c := OAuthCode{Hash: "d", Kind: "device", UserCodeHash: "u", ClientID: "c1", LifetimeS: 3600, State: "pending",
		ExpiresAt: time.Now().Add(time.Minute)}
	if err := s.PutCode(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got, err := s.CodeByUserCode(ctx, "u"); err != nil || got.Hash != "d" {
		t.Fatalf("by user code = %+v %v", got, err)
	}
	now := time.Now()
	if err := s.TouchCodePoll(ctx, "d", now); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCodeState(ctx, "d", "approved", "g9"); err != nil {
		t.Fatal(err)
	}
	got, err := s.CodeByHash(ctx, "d")
	if err != nil || got.State != "approved" || got.GrantID != "g9" || got.LastPoll.UnixNano() != now.UnixNano() {
		t.Fatalf("code = %+v %v", got, err)
	}
	if _, err := s.CodeByHash(ctx, "zz"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing = %v", err)
	}
}

func TestUseTicketBindsHashAndTime(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	put := func(id string) {
		if err := putHold(s, ctx, ApprovalHold{ID: id, OrgID: "o1", GrantID: "g1", AccountID: "a1", Method: "Deploy",
			RequestHash: "rh", MaskedRequest: []byte(`{"a":1}`), TargetGen: 4, State: "pending",
			CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	put("h1")
	if err := everyApp(s, "o1").DecideHold(ctx, "h1", "approved", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UseTicket(ctx, "h1", "other", now); err == nil {
		t.Error("wrong hash accepted")
	}
	if _, err := s.UseTicket(ctx, "h1", "rh", now.Add(6*time.Minute)); err == nil {
		t.Error("expired ticket accepted")
	}
	h, err := s.UseTicket(ctx, "h1", "rh", now.Add(time.Minute))
	if err != nil || h.TargetGen != 4 || string(h.MaskedRequest) != `{"a":1}` {
		t.Fatalf("use = %+v %v", h, err)
	}
	if _, err := s.UseTicket(ctx, "h1", "rh", now.Add(time.Minute)); err == nil {
		t.Error("second use accepted")
	}
	if got, _ := s.Hold(ctx, "h1"); got.State != "used" {
		t.Errorf("state = %q", got.State)
	}
	// Failed attempts leave a still-approved hold untouched.
	put("h2")
	if err := everyApp(s, "o1").DecideHold(ctx, "h2", "approved", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	_, _ = s.UseTicket(ctx, "h2", "bad", now)
	if got, _ := s.Hold(ctx, "h2"); got.State != "approved" {
		t.Errorf("h2 state = %q", got.State)
	}
	// A pending hold has no ticket.
	put("h3")
	if _, err := s.UseTicket(ctx, "h3", "rh", now); err == nil {
		t.Error("pending hold accepted")
	}
	// A decided hold cannot be decided again.
	if err := everyApp(s, "o1").DecideHold(ctx, "h1", "denied", time.Time{}); err == nil {
		t.Error("redecided")
	}
}

func TestHoldsListCountExpire(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	for i, id := range []string{"a", "b", "c"} {
		acct := "a1"
		if i == 2 {
			acct = "a2"
		}
		if err := putHold(s, ctx, ApprovalHold{ID: id, OrgID: "o1", GrantID: "g1", AccountID: acct, Method: "M", RequestHash: "x",
			State: "pending", CreatedAt: now.Add(time.Duration(i)), ExpiresAt: now.Add(time.Duration(i+1) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := everyApp(s, "o1").CountPendingHolds(ctx, "g1"); n != 3 {
		t.Errorf("pending = %d", n)
	}
	if hs, _ := scopeAll(s, "o1").Holds(ctx, "a1"); len(hs) != 2 {
		t.Errorf("a1 holds = %d", len(hs))
	}
	if hs, _ := scopeAll(s, "o1").Holds(ctx, ""); len(hs) != 3 {
		t.Errorf("all holds = %d", len(hs))
	}
	if n, err := s.ExpireHolds(ctx, now.Add(90*time.Second)); err != nil || n != 1 {
		t.Fatalf("expire = %d %v", n, err)
	}
	if hs, _ := scopeAll(s, "o1").Holds(ctx, "", "expired"); len(hs) != 1 || hs[0].ID != "a" {
		t.Errorf("expired = %+v", hs)
	}
	if hs, _ := scopeAll(s, "o1").Holds(ctx, "", "pending", "denied"); len(hs) != 2 {
		t.Errorf("pending+denied = %d", len(hs))
	}
}

// ExpireAppHolds expires the app's pending and approved holds, keeps a
// decided hold's decision time and gives a pending one at, and leaves
// every other hold (another app's, a used or denied one, another
// organisation's) as it was. An app outside the handle, or of another
// organisation, is not found and changes nothing.
func TestExpireAppHolds(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	ids := map[string]string{}
	for _, o := range []string{"o1", "o2"} {
		if _, err := s.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"galerie", "shop"} {
			a, err := everyApp(s, o).EnsureApp(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			ids[o+"/"+name] = a.ID
		}
	}
	decided := now.Add(-time.Minute)
	put := func(id, org, app, state string) {
		t.Helper()
		h := ApprovalHold{ID: id, OrgID: org, GrantID: "g", AccountID: "a", Method: "M", RequestHash: "x", State: state,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), AppID: ids[org+"/"+app]}
		if state != "pending" {
			h.DecidedAt, h.TicketUntil = decided, now.Add(time.Hour)
		}
		if err := putHold(s, ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	put("pending", "o1", "galerie", "pending")
	put("approved", "o1", "galerie", "approved")
	put("used", "o1", "galerie", "used")
	put("denied", "o1", "galerie", "denied")
	put("shop", "o1", "shop", "pending")
	put("other-org", "o2", "galerie", "pending")
	at := now.Add(time.Second)

	shopOnly := s.For(NewScope("o1", AppSet{IDs: []string{ids["o1/shop"]}}))
	for what, call := range map[string]func() (int, error){
		"another organisation's app": func() (int, error) { return everyApp(s, "o1").ExpireAppHolds(ctx, ids["o2/galerie"], at) },
		"an app outside the handle":  func() (int, error) { return shopOnly.ExpireAppHolds(ctx, ids["o1/galerie"], at) },
		"no app":                     func() (int, error) { return everyApp(s, "o1").ExpireAppHolds(ctx, "", at) },
	} {
		if n, err := call(); !errors.Is(err, ErrNotFound) || n != 0 {
			t.Errorf("%s: %d, %v; want not found", what, n, err)
		}
	}
	if n, err := everyApp(s, "o1").ExpireAppHolds(ctx, ids["o1/galerie"], at); err != nil || n != 2 {
		t.Fatalf("expire galerie's: %d, %v; want 2", n, err)
	}
	want := map[string]struct {
		state   string
		decided time.Time
	}{
		"pending": {"expired", at}, "approved": {"expired", decided}, "used": {"used", decided}, "denied": {"denied", decided},
		"shop": {"pending", time.Time{}}, "other-org": {"pending", time.Time{}},
	}
	for id, w := range want {
		h, err := s.Hold(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if h.State != w.state || !h.DecidedAt.Equal(w.decided) {
			t.Errorf("%s: %s decided %v, want %s decided %v", id, h.State, h.DecidedAt, w.state, w.decided)
		}
	}
	if _, err := s.UseTicket(ctx, "approved", "x", now); !errors.Is(err, ErrTicketRefused) {
		t.Errorf("the expired approval's ticket: %v, want refused", err)
	}
	if n, err := everyApp(s, "o1").ExpireAppHolds(ctx, ids["o1/galerie"], at); err != nil || n != 0 {
		t.Errorf("a second expiry: %d, %v; want none", n, err)
	}
}

func TestKnownCommand(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if ok, err := scopeAll(s, "o").KnownCommand(ctx, "a", "app", "h"); err != nil || ok {
		t.Fatal(ok, err)
	}
	for range 2 {
		if err := scopeAll(s, "o").RecordCommand(ctx, "a", "app", "h"); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _ := scopeAll(s, "o").KnownCommand(ctx, "a", "app", "h"); !ok {
		t.Error("not known")
	}
	if ok, _ := scopeAll(s, "o").KnownCommand(ctx, "b", "app", "h"); ok {
		t.Error("known for another account")
	}
}

func TestDeleteOrgTakesAgentTables(t *testing.T) {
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
		g := mkGrant(t, s, "g-"+org, org, "a1", "c1")
		if err := s.PutRefresh(ctx, "r-"+org, g.ID); err != nil {
			t.Fatal(err)
		}
		if err := s.PutCode(ctx, OAuthCode{Hash: "c-" + org, Kind: "code", ClientID: "c1", OrgID: org, State: "approved", GrantID: g.ID, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if err := putHold(s, ctx, ApprovalHold{ID: "h-" + org, OrgID: org, GrantID: g.ID, AccountID: "a1", Method: "M", RequestHash: "x", State: "pending",
			CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if err := scopeAll(s, org).RecordCommand(ctx, "a1", "app", "h"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteOrg(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"agent_grants", "oauth_codes", "approval_holds", "approved_commands"} {
		if n := count(t, s, `SELECT COUNT(*) FROM `+table+` WHERE org_id=?`, o.ID); n != 0 {
			t.Errorf("%s: %d rows left", table, n)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM `+table+` WHERE org_id=?`, other.ID); n != 1 {
			t.Errorf("%s: other org has %d rows", table, n)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM refresh_tokens WHERE grant_id=?`, "g-"+o.ID); n != 0 {
		t.Errorf("refresh tokens left = %d", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM refresh_tokens WHERE grant_id=?`, "g-"+other.ID); n != 1 {
		t.Errorf("other refresh tokens = %d", n)
	}
}

func TestRevokeAccountGrants(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mkGrant(t, s, "g1", "o1", "a1", "c1")
	mkGrant(t, s, "g2", "o2", "a1", "c1")
	mkGrant(t, s, "g3", "o1", "a2", "c1")
	for _, g := range []string{"g1", "g2", "g3"} {
		if err := s.PutRefresh(ctx, "r-"+g, g); err != nil {
			t.Fatal(err)
		}
		if _, err := putToken(s, ctx, APIToken{Hash: "t-" + g, OrgID: "o1", AccountID: "x", Kind: "agent", GrantID: g, Scopes: []string{"read"}}); err != nil {
			t.Fatal(err)
		}
	}
	if gs, _ := scopeAll(s, "o1").Grants(ctx, ""); len(gs) != 2 {
		t.Errorf("org grants = %d", len(gs))
	}
	if gs, _ := scopeAll(s, "o1").Grants(ctx, "a1"); len(gs) != 1 {
		t.Errorf("account grants = %d", len(gs))
	}
	if n, err := scopeAll(s, "o1").RevokeGrants(ctx, "a1"); err != nil || n != 1 {
		t.Fatalf("revoke grants = %d %v", n, err)
	}
	if n, err := s.RevokeAccountGrants(ctx, "a1"); err != nil || n != 1 {
		t.Fatalf("revoke account = %d %v", n, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM agent_grants`); n != 1 {
		t.Errorf("grants = %d", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM refresh_tokens`); n != 1 {
		t.Errorf("refresh = %d", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM api_tokens`); n != 1 {
		t.Errorf("tokens = %d", n)
	}
}

func TestPersonRevocationEndsGrants(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mkGrant(t, s, "g1", "o1", "a1", "c1")
	mkGrant(t, s, "g2", "o2", "a1", "c1")
	if err := s.PutRefresh(ctx, "r1", "g1"); err != nil {
		t.Fatal(err)
	}
	if _, err := scopeAll(s, "o1").RevokeTokens(ctx, "a1"); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM agent_grants`); n != 1 {
		t.Errorf("grants after RevokeTokens = %d", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM refresh_tokens`); n != 0 {
		t.Errorf("refresh = %d", n)
	}
	if _, err := s.RevokeAccountTokens(ctx, "a1"); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM agent_grants`); n != 0 {
		t.Errorf("grants after RevokeAccountTokens = %d", n)
	}
}

func TestStaleClientsSweep(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	old := time.Now().Add(-48 * time.Hour)
	for _, id := range []string{"stale", "granted", "fresh"} {
		at := old
		if id == "fresh" {
			at = time.Now()
		}
		if err := s.PutOAuthClient(ctx, OAuthClient{ID: id, Name: id, RedirectURIs: []string{"https://a.example/cb"}, CreatedAt: at, CreatedAddr: "1.2.3.4"}); err != nil {
			t.Fatal(err)
		}
	}
	mkGrant(t, s, "g1", "o1", "a1", "granted")
	c, err := s.OAuthClient(ctx, "sheerglass-cli")
	if err != nil || !c.FirstParty || len(c.RedirectURIs) != 0 {
		t.Fatalf("cli client = %+v %v", c, err)
	}
	if n, err := s.CountUngrantedClients(ctx); err != nil || n != 2 {
		t.Fatalf("ungranted = %d %v", n, err)
	}
	n, err := s.DeleteStaleClients(ctx, time.Now().Add(-24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("swept = %d %v", n, err)
	}
	for id, want := range map[string]bool{"stale": false, "granted": true, "fresh": true, "sheerglass-cli": true} {
		_, err := s.OAuthClient(ctx, id)
		if (err == nil) != want {
			t.Errorf("client %s present=%v want %v", id, err == nil, want)
		}
	}
	got, _ := s.OAuthClient(ctx, "fresh")
	if len(got.RedirectURIs) != 1 || got.RedirectURIs[0] != "https://a.example/cb" || got.CreatedAddr != "1.2.3.4" {
		t.Errorf("fresh = %+v", got)
	}
}

func TestSetReauth(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := s.q.ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES('o','sh',1,1,'a')`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.SessionReauth(ctx, "sh"); err != nil || !got.IsZero() {
		t.Errorf("before = %v, %v; want zero", got, err)
	}
	at := time.Now()
	if err := s.SetReauth(ctx, "sh", at); err != nil {
		t.Fatal(err)
	}
	if got, err := s.SessionReauth(ctx, "sh"); err != nil || !got.Equal(at) {
		t.Errorf("after = %v, %v; want %v", got, err, at)
	}
	if _, err := s.SessionReauth(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing session = %v", err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM sessions WHERE reauth_at=?`, at.UnixNano()); n != 1 {
		t.Error("reauth not stored")
	}
	if err := s.SetReauth(ctx, "missing", at); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing = %v", err)
	}
}

// Two device codes never share a user code: the second is ErrExists, so
// the caller draws again.
func TestUserCodeHashUnique(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	exp := time.Now().Add(time.Minute)
	if err := s.PutCode(ctx, OAuthCode{Hash: "d1", Kind: "device", UserCodeHash: "u", ClientID: "c", State: "pending", ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutCode(ctx, OAuthCode{Hash: "d2", Kind: "device", UserCodeHash: "u", ClientID: "c", State: "pending", ExpiresAt: exp}); !errors.Is(err, ErrExists) {
		t.Errorf("second code with the same user code: %v, want ErrExists", err)
	}
	// Authorisation codes have no user code: many may have "".
	for _, h := range []string{"a1", "a2"} {
		if err := s.PutCode(ctx, OAuthCode{Hash: h, Kind: "code", ClientID: "c", State: "approved", ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestApproveCode(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.PutCode(ctx, OAuthCode{Hash: "d", Kind: "device", UserCodeHash: "u", ClientID: "c", Scopes: []string{"deploy", "secrets"},
		State: "pending", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveCode(ctx, "d", "o1", "a1", []string{"deploy"}, []string{"app-x"}, 3600); err != nil {
		t.Fatal(err)
	}
	c, err := s.CodeByHash(ctx, "d")
	if err != nil || c.State != "approved" || c.OrgID != "o1" || c.AccountID != "a1" || len(c.Scopes) != 1 || c.Scopes[0] != "deploy" || c.LifetimeS != 3600 ||
		len(c.Apps) != 1 || c.Apps[0] != "app-x" {
		t.Fatalf("approved code = %+v %v", c, err)
	}
	// Approved with no app: every app is nil; a list of none stays empty,
	// never every app.
	for i, apps := range [][]string{nil, {}} {
		h := fmt.Sprintf("d-%d", i)
		if err := s.PutCode(ctx, OAuthCode{Hash: h, Kind: "device", UserCodeHash: "u-" + h, ClientID: "c", State: "pending",
			ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if err := s.ApproveCode(ctx, h, "o1", "a1", []string{"read"}, apps, 60); err != nil {
			t.Fatal(err)
		}
		got, err := s.CodeByHash(ctx, h)
		if err != nil || (got.Apps == nil) != (apps == nil) || len(got.Apps) != 0 {
			t.Errorf("approved with apps %#v: got %#v %v", apps, got.Apps, err)
		}
	}
	// Only a pending code is approved.
	if err := s.ApproveCode(ctx, "d", "o2", "a2", []string{"admin"}, nil, 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("approve twice: %v, want ErrNotFound", err)
	}
	if err := s.ApproveCode(ctx, "none", "o1", "a1", nil, nil, 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("approve unknown: %v, want ErrNotFound", err)
	}
}

func TestRefreshTokenLookup(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.PutRefresh(ctx, "r1", "g1"); err != nil {
		t.Fatal(err)
	}
	g, used, err := s.RefreshToken(ctx, "r1")
	if err != nil || g != "g1" || used {
		t.Fatalf("refresh = %q %v %v", g, used, err)
	}
	if _, _, err := s.RotateRefresh(ctx, "r1", "r2", time.Now()); err != nil {
		t.Fatal(err)
	}
	if g, used, err := s.RefreshToken(ctx, "r1"); err != nil || g != "g1" || !used {
		t.Errorf("rotated refresh = %q %v %v", g, used, err)
	}
	if _, _, err := s.RefreshToken(ctx, "zz"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown refresh: %v", err)
	}
}

// The sweep's store half: approved holds whose ticket time has passed
// expire, and codes an hour past their expiry are deleted.
func TestSweepTicketsAndCodes(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	for _, h := range []ApprovalHold{
		{ID: "late", State: "approved", TicketUntil: now.Add(-time.Second)},
		{ID: "live", State: "approved", TicketUntil: now.Add(time.Minute)},
		{ID: "used", State: "used", TicketUntil: now.Add(-time.Second)},
	} {
		h.OrgID, h.GrantID, h.AccountID, h.Method, h.RequestHash = "o1", "g1", "a1", "M", "x"
		h.CreatedAt, h.ExpiresAt = now.Add(-time.Hour), now.Add(time.Hour)
		if err := putHold(s, ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.ExpireTickets(ctx, now); err != nil || n != 1 {
		t.Fatalf("expire tickets = %d %v", n, err)
	}
	for id, want := range map[string]string{"late": "expired", "live": "approved", "used": "used"} {
		if h, _ := s.Hold(ctx, id); h.State != want {
			t.Errorf("hold %s = %s, want %s", id, h.State, want)
		}
	}
	for _, c := range []OAuthCode{
		{Hash: "old", ExpiresAt: now.Add(-2 * time.Hour)},
		{Hash: "oldused", ExpiresAt: now.Add(-2 * time.Hour), Used: true},
		{Hash: "recent", ExpiresAt: now.Add(-time.Minute), Used: true},
		{Hash: "live", ExpiresAt: now.Add(time.Minute)},
	} {
		c.Kind, c.ClientID, c.State = "code", "c", "approved"
		if err := s.PutCode(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.DeleteExpiredCodes(ctx, now.Add(-time.Hour)); err != nil || n != 2 {
		t.Fatalf("delete codes = %d %v", n, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM oauth_codes`); n != 2 {
		t.Errorf("codes left = %d, want 2", n)
	}
}

// Only unexpired, unused, pending device codes count toward the cap.
func TestCountPendingDeviceCodes(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	for _, c := range []OAuthCode{
		{Hash: "p1", Kind: "device", UserCodeHash: "u1", State: "pending", ExpiresAt: now.Add(time.Minute)},
		{Hash: "p2", Kind: "device", UserCodeHash: "u2", State: "pending", ExpiresAt: now.Add(time.Minute)},
		{Hash: "old", Kind: "device", UserCodeHash: "u3", State: "pending", ExpiresAt: now.Add(-time.Minute)},
		{Hash: "ok", Kind: "device", UserCodeHash: "u4", State: "approved", ExpiresAt: now.Add(time.Minute)},
		{Hash: "used", Kind: "device", UserCodeHash: "u5", State: "pending", Used: true, ExpiresAt: now.Add(time.Minute)},
		{Hash: "code", Kind: "code", State: "pending", ExpiresAt: now.Add(time.Minute)},
	} {
		c.ClientID = "c"
		if err := s.PutCode(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.CountPendingDeviceCodes(ctx, now); err != nil || n != 2 {
		t.Errorf("pending device codes = %d %v, want 2", n, err)
	}
}

// Expired grants go with everything they issued; expired agent tokens of
// a live grant go on their own.
func TestDeleteExpiredGrantsAndAgentTokens(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	old := mkGrant(t, s, "gold", "o1", "a1", "c1")
	live := mkGrant(t, s, "glive", "o1", "a1", "c1")
	if _, err := s.q.ExecContext(ctx, `UPDATE agent_grants SET expires_at=? WHERE id=?`, now.Add(-time.Second).UnixNano(), old.ID); err != nil {
		t.Fatal(err)
	}
	for i, tok := range []APIToken{
		{Hash: "t-old", GrantID: old.ID, ExpiresAt: now.Add(time.Hour)},
		{Hash: "t-live", GrantID: live.ID, ExpiresAt: now.Add(time.Hour)},
		{Hash: "t-spent", GrantID: live.ID, ExpiresAt: now.Add(-time.Second)},
		{Hash: "t-personal", Kind: "personal", ExpiresAt: now.Add(-time.Second)},
	} {
		tok.ID, tok.OrgID, tok.AccountID, tok.Name = fmt.Sprint("id", i), "o1", "a1", "t"
		if tok.Kind == "" {
			tok.Kind = "agent"
		}
		if _, err := putToken(s, ctx, tok); err != nil {
			t.Fatal(err)
		}
	}
	for h, g := range map[string]string{"r-old": old.ID, "r-live": live.ID} {
		if err := s.PutRefresh(ctx, h, g); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.DeleteExpiredGrants(ctx, now); err != nil || n != 1 {
		t.Fatalf("expired grants = %d %v", n, err)
	}
	if n, err := s.DeleteExpiredAgentTokens(ctx, now); err != nil || n != 1 {
		t.Fatalf("expired agent tokens = %d %v", n, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM agent_grants WHERE id=?`, old.ID) + count(t, s, `SELECT COUNT(*) FROM api_tokens WHERE grant_id=?`, old.ID) +
		count(t, s, `SELECT COUNT(*) FROM refresh_tokens WHERE grant_id=?`, old.ID); n != 0 {
		t.Errorf("rows left of the expired grant = %d", n)
	}
	for _, h := range []string{"t-live", "t-personal"} {
		if n := count(t, s, `SELECT COUNT(*) FROM api_tokens WHERE hash=?`, h); n != 1 {
			t.Errorf("token %s was swept", h)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM refresh_tokens WHERE grant_id=?`, live.ID); n != 1 {
		t.Error("the live grant's refresh token was swept")
	}
}

// Equal requests, and equal commands of two people or organisations, have
// unlike hashes: someone who reads the database can't compare one with a guess
// of their own. And a hash counts only at the place it was made for.
func TestKeyedHashIsBoundToItsPlace(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	hash := func(table, column, where string) string {
		t.Helper()
		var h string
		if err := s.db.QueryRow(`SELECT ` + column + ` FROM ` + table + ` WHERE ` + where).Scan(&h); err != nil {
			t.Fatalf("%s: %v", where, err)
		}
		return h
	}
	for _, c := range [][2]string{{"o1", "a"}, {"o1", "b"}, {"o2", "a"}} {
		if err := scopeAll(s, c[0]).RecordCommand(ctx, c[1], "app", "h"); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	for _, id := range []string{"h1", "h2"} {
		if err := putHold(s, ctx, ApprovalHold{ID: id, OrgID: "o1", GrantID: "g", AccountID: "a", Method: "M", RequestHash: "r", State: "approved",
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), TicketUntil: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	mine := hash("approved_commands", "argv_hash", "org_id='o1' AND account_id='a'")
	for _, where := range []string{"org_id='o1' AND account_id='b'", "org_id='o2' AND account_id='a'"} {
		if hash("approved_commands", "argv_hash", where) == mine {
			t.Errorf("the same command has the same hash where %s", where)
		}
	}
	if hash("approval_holds", "request_hash", "id='h1'") == hash("approval_holds", "request_hash", "id='h2'") {
		t.Error("the same request has the same hash in two holds")
	}
	// Put elsewhere, by hand, a command is asked about again.
	for _, c := range [][2]string{{"o3", "a"}, {"o1", "c"}} {
		mustExec(t, s.db, `INSERT INTO approved_commands(org_id,account_id,app,argv_hash) VALUES(?,?,'moved',?)`, c[0], c[1], mine)
		if ok, err := scopeAll(s, c[0]).KnownCommand(ctx, c[1], "moved", "h"); err != nil || ok {
			t.Errorf("a command put at %v is known: %v, %v", c, ok, err)
		}
	}
	mustExec(t, s.db, `UPDATE approval_holds SET request_hash=(SELECT request_hash FROM approval_holds WHERE id='h1') WHERE id='h2'`)
	if _, err := s.UseTicket(ctx, "h2", "r", now); !errors.Is(err, ErrTicketRefused) {
		t.Errorf("another hold's hash was taken: %v", err)
	}
	if _, err := s.UseTicket(ctx, "h1", "r", now); err != nil {
		t.Errorf("its own: %v", err)
	}
}
