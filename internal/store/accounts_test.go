package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTakeInviteSingleUse(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	if err := putInvite(s, ctx, Invite{Hash: "h1", OrgID: "o", Role: "admin", CreatedBy: "a", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	inv, err := s.TakeInvite(ctx, "h1", now)
	if err != nil || inv.Role != "admin" || inv.OrgID != "o" {
		t.Fatalf("take = %+v, %v", inv, err)
	}
	_, err = s.TakeInvite(ctx, "h1", now)
	if !errors.Is(err, ErrInviteUsed) {
		t.Errorf("second take = %v, want ErrInviteUsed", err)
	}
	if err := putInvite(s, ctx, Invite{Hash: "h2", OrgID: "", Operator: true, CreatedBy: "a", ExpiresAt: now.Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	_, err = s.TakeInvite(ctx, "h2", now)
	if !errors.Is(err, ErrInviteExpired) {
		t.Errorf("expired take = %v, want ErrInviteExpired", err)
	}
	_, err = s.TakeInvite(ctx, "nope", now)
	if !errors.Is(err, ErrInviteInvalid) {
		t.Errorf("unknown take = %v, want ErrInviteInvalid", err)
	}
	for _, e := range []error{ErrInviteUsed, ErrInviteExpired, ErrInviteInvalid} {
		if strings.Contains(e.Error(), "h1") {
			t.Errorf("error %q names a code", e)
		}
	}
}

func TestRevokeTokensScopedToOrg(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for i, org := range []string{"a", "b"} {
		_, err := putToken(s, ctx, APIToken{Hash: "hash" + org, OrgID: org, AccountID: "acc", Kind: "personal",
			Scopes: []string{"read"}, CreatedAt: time.Unix(int64(i+1), 0)})
		if err != nil {
			t.Fatal(err)
		}
	}
	n, err := scopeAll(s, "a").RevokeTokens(ctx, "acc")
	if err != nil || n != 1 {
		t.Fatalf("revoke = %d, %v", n, err)
	}
	if _, err := s.APIToken(ctx, "hasha"); !errors.Is(err, ErrNotFound) {
		t.Errorf("org a token: %v", err)
	}
	if _, err := s.APIToken(ctx, "hashb"); err != nil {
		t.Errorf("org b token: %v", err)
	}
}

func TestAccountsOrgsAndMembers(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	o, err := s.CreateOrg(ctx, "acme", "Acme")
	if err != nil || len(o.Prefix) != 6 || len(o.ID) != 16 {
		t.Fatalf("org = %+v, %v", o, err)
	}
	if _, err := s.CreateOrg(ctx, "acme", "Again"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate slug = %v", err)
	}
	if g, err := s.Org(ctx, o.ID); err != nil || g != o {
		t.Errorf("Org = %+v, %v", g, err)
	}
	a, err := s.CreateAccount(ctx, "ann", "pwhash", true)
	if err != nil || len(a.ID) != 16 || !a.Operator || a.TOTP != 0 {
		t.Fatalf("account = %+v, %v", a, err)
	}
	if _, err := s.CreateAccount(ctx, "ann", "x", false); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate name = %v", err)
	}
	if g, err := s.AccountByName(ctx, "ann"); err != nil || g.ID != a.ID || g.Password != "pwhash" {
		t.Errorf("AccountByName = %+v, %v", g, err)
	}
	if _, err := s.Account(ctx, "zzz"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing account = %v", err)
	}
	if err := scopeAll(s, o.ID).SetMember(ctx, a.ID, "admin", ""); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, o.ID).SetMember(ctx, a.ID, "viewer", ""); err != nil {
		t.Fatal(err)
	}
	ms, err := scopeAll(s, o.ID).Members(ctx)
	if err != nil || len(ms) != 1 || ms[0].AccountID != a.ID {
		t.Errorf("members = %+v, %v", ms, err)
	}
	if ms, err := s.Memberships(ctx, a.ID); err != nil || len(ms) != 1 || ms[0].OrgID != o.ID {
		t.Errorf("memberships = %+v, %v", ms, err)
	}
	if err := scopeAll(s, o.ID).RemoveMember(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, o.ID).RemoveMember(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second remove = %v", err)
	}
}

func TestLoginFailures(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	for want := 1; want <= 3; want++ {
		n, err := s.RecordLoginFailure(ctx, "k", now, time.Minute)
		if err != nil || n != want {
			t.Fatalf("failure = %d, %v, want %d", n, err, want)
		}
	}
	if n, _ := s.RecordLoginFailure(ctx, "k", now.Add(2*time.Minute), time.Minute); n != 1 {
		t.Errorf("after window = %d, want 1", n)
	}
	if err := s.ClearLoginFailures(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.RecordLoginFailure(ctx, "k", now, time.Minute); n != 1 {
		t.Errorf("after clear = %d, want 1", n)
	}
}

func TestEnsureOrg(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	o, err := s.EnsureOrg(ctx, "default")
	if err != nil || o.ID != "default" || o.Slug != "default" || o.Name != "default" || len(o.Prefix) != 6 {
		t.Fatalf("ensure = %+v, %v", o, err)
	}
	again, err := s.EnsureOrg(ctx, "default")
	if err != nil || again.Prefix != o.Prefix || !again.CreatedAt.Equal(o.CreatedAt) {
		t.Errorf("second ensure = %+v, %v; want %+v", again, err, o)
	}
	err = s.Tx(ctx, func(tx *Store) error {
		_, err := tx.EnsureOrg(ctx, "other")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Org(ctx, "other"); err != nil {
		t.Errorf("org created in a transaction: %v", err)
	}
}

func TestMember(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := scopeAll(s, "o").SetMember(ctx, "a", "deployer", ""); err != nil {
		t.Fatal(err)
	}
	m, err := scopeAll(s, "o").Member(ctx, "a")
	if err != nil || m != (Member{OrgID: "o", AccountID: "a"}) {
		t.Errorf("member = %+v, %v", m, err)
	}
	if _, err := scopeAll(s, "p").Member(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("not a member: %v", err)
	}
}

func TestPutInviteNeedsExpiry(t *testing.T) {
	s := openTest(t)
	if err := putInvite(s, context.Background(), Invite{Hash: "h", OrgID: "o", Role: "viewer", CreatedBy: "a"}); err == nil {
		t.Error("an invite with no expiry was stored")
	}
}

func TestAPITokensListAndDelete(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a, err := putToken(s, ctx, APIToken{Hash: "ha", OrgID: "o", AccountID: "acc", Kind: "personal", Name: "a", Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := putToken(s, ctx, APIToken{Hash: "hb", OrgID: "other", Kind: "integration", Name: "b", Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	ts, err := scopeAll(s, "o").APITokens(ctx)
	if err != nil || len(ts) != 1 || ts[0].ID != a.ID || ts[0].Hash != "" || ts[0].Scopes[0] != "read" {
		t.Fatalf("tokens = %+v, %v", ts, err)
	}
	if got, err := scopeAll(s, "o").APITokenByID(ctx, a.ID); err != nil || got.Name != "a" || got.Hash != "" {
		t.Errorf("by id = %+v, %v", got, err)
	}
	if _, err := scopeAll(s, "other").APITokenByID(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("by id in another org = %v", err)
	}
	if err := scopeAll(s, "other").DeleteAPIToken(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete in another org = %v", err)
	}
	if err := scopeAll(s, "o").DeleteAPIToken(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.APIToken(ctx, "ha"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted token: %v", err)
	}
}

func TestRenameAndDeleteOrg(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	o, err := s.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateOrg(ctx, "taken", "T"); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameOrg(ctx, o.ID, "taken", "x"); !errors.Is(err, ErrExists) {
		t.Errorf("rename to a taken slug = %v", err)
	}
	if err := s.RenameOrg(ctx, o.ID, "acme-co", "Acme Co"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Org(ctx, o.ID); got.Slug != "acme-co" || got.Name != "Acme Co" {
		t.Errorf("renamed = %+v", got)
	}
	if err := s.RenameOrg(ctx, "nope", "n", "n"); !errors.Is(err, ErrNotFound) {
		t.Errorf("rename missing = %v", err)
	}
	if n, err := scopeAll(s, o.ID).AppCount(ctx); err != nil || n != 0 {
		t.Errorf("apps = %d, %v", n, err)
	}
	if _, err := scopeAll(s, o.ID).PutSpec(ctx, "web", []byte("x"), "d"); err != nil {
		t.Fatal(err)
	}
	if _, err := scopeAll(s, o.ID).PutSpec(ctx, "web", []byte("y"), "e"); err != nil {
		t.Fatal(err)
	}
	if n, err := scopeAll(s, o.ID).AppCount(ctx); err != nil || n != 1 {
		t.Errorf("apps = %d, %v", n, err)
	}
	if err := scopeAll(s, o.ID).SetMember(ctx, "acc", "owner", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := putToken(s, ctx, APIToken{Hash: "h", OrgID: o.ID, AccountID: "acc", Kind: "personal", Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.q.ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		o.ID, "s1", 1, 1, "acc"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.RevokeSessions(ctx, o.ID, "acc"); err != nil || n != 1 {
		t.Errorf("revoke sessions = %d, %v", n, err)
	}
	if n, err := s.NodeCount(ctx, o.ID); err != nil || n != 0 {
		t.Errorf("nodes = %d, %v", n, err)
	}
	for _, q := range []string{
		`INSERT INTO settings(org_id, key, value, updated_at, updated_by) VALUES(?, 'domain', '"x"', 1, 'a')`,
		`INSERT INTO secrets(org_id, app, name, ciphertext, source, set_by, set_at) VALUES(?, 'web', 'K', x'00', 'cli', 'a', 1)`,
	} {
		if err := execPlain(s, q, o.ID); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := s.DeleteOrg(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"settings", "secrets", "sessions"} {
		var n int
		if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE org_id=?`, o.ID).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s rows left = %d, %v", table, n, err)
		}
	}
	// The specs of its deleted app are still there, and so is their key.
	var keys string
	if err := s.q.QueryRowContext(ctx, `SELECT group_concat(purpose) FROM data_keys WHERE org_id=?`, o.ID).Scan(&keys); err != nil || keys != "records" {
		t.Errorf("keys left = %q, %v; want the records key alone", keys, err)
	}
	if _, err := s.Org(ctx, o.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("org stays: %v", err)
	}
	if ms, _ := scopeAll(s, o.ID).Members(ctx); len(ms) != 0 {
		t.Errorf("members stay: %+v", ms)
	}
	if _, err := s.APIToken(ctx, "h"); !errors.Is(err, ErrNotFound) {
		t.Errorf("token stays: %v", err)
	}
	if err := s.DeleteOrg(ctx, o.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete again = %v", err)
	}
}

func TestRevokeIntegrationTokens(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, tk := range []APIToken{
		{Hash: "i1", OrgID: "o", Kind: "integration", CreatedBy: "acc", Scopes: []string{"read"}},
		{Hash: "i2", OrgID: "other", Kind: "integration", CreatedBy: "acc", Scopes: []string{"read"}},
		{Hash: "i3", OrgID: "o", Kind: "integration", CreatedBy: "else", Scopes: []string{"read"}},
		{Hash: "p1", OrgID: "o", AccountID: "x", Kind: "personal", CreatedBy: "acc", Scopes: []string{"read"}},
	} {
		if _, err := putToken(s, ctx, tk); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := scopeAll(s, "o").RevokeIntegrationTokens(ctx, "acc"); err != nil || n != 1 {
		t.Fatalf("revoked %d, %v", n, err)
	}
	for h, gone := range map[string]bool{"i1": true, "i2": false, "i3": false, "p1": false} {
		if _, err := s.APIToken(ctx, h); errors.Is(err, ErrNotFound) != gone {
			t.Errorf("%s: %v", h, err)
		}
	}
}

func TestReserveLoginAttempt(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	for want := 1; want <= 4; want++ {
		if n, err := s.ReserveLoginAttempt(ctx, "k", now, time.Minute, 3); err != nil || n != want {
			t.Fatalf("attempt %d: %d, %v", want, n, err)
		}
	}
	// The third attempt (the limit) restarted the window at its time.
	later := now.Add(50 * time.Second)
	if n, _ := s.ReserveLoginAttempt(ctx, "k", later, time.Minute, 3); n != 5 {
		t.Errorf("within the window = %d, want 5", n)
	}
	if n, _ := s.ReserveLoginAttempt(ctx, "k", now.Add(time.Minute), time.Minute, 3); n != 1 {
		t.Errorf("after the window = %d, want 1", n)
	}
	if err := s.ReleaseLoginAttempt(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.ReserveLoginAttempt(ctx, "k", now.Add(time.Minute), time.Minute, 3); n != 1 {
		t.Errorf("after a release = %d, want 1", n)
	}
	// The attempt reaching the limit restarts the window: a key limited
	// late in a window stays limited for a whole window from then.
	for _, d := range []time.Duration{0, 0, 50 * time.Second} {
		_, _ = s.ReserveLoginAttempt(ctx, "r", now.Add(d), time.Minute, 3)
	}
	if n, _ := s.ReserveLoginAttempt(ctx, "r", now.Add(70*time.Second), time.Minute, 3); n != 4 {
		t.Errorf("after the first window, within the restarted one = %d, want 4", n)
	}
}

func TestPeekInvite(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	if err := putInvite(s, ctx, Invite{Hash: "h", OrgID: "o", Role: "viewer", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.PeekInvite(ctx, "h", now); err != nil {
		t.Fatalf("peek = %v", err)
	}
	if err := s.PeekInvite(ctx, "h", now.Add(2*time.Hour)); !errors.Is(err, ErrInviteExpired) {
		t.Errorf("expired = %v", err)
	}
	if err := s.PeekInvite(ctx, "nope", now); !errors.Is(err, ErrInviteInvalid) {
		t.Errorf("unknown = %v", err)
	}
	if _, err := s.TakeInvite(ctx, "h", now); err != nil {
		t.Fatal(err)
	}
	if err := s.PeekInvite(ctx, "h", now); !errors.Is(err, ErrInviteUsed) {
		t.Errorf("used = %v", err)
	}
}

func TestAccountTOTPAndLock(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a, err := s.CreateAccount(ctx, "dana", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetAccountTOTP(ctx, a.ID, 1); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.UseTOTPStep(ctx, a.ID, 2, 10); err != nil || ok {
		t.Errorf("use from the wrong state = %v, %v", ok, err)
	}
	if ok, err := s.UseTOTPStep(ctx, a.ID, 1, 10); err != nil || !ok {
		t.Fatalf("confirm = %v, %v", ok, err)
	}
	for _, step := range []int64{10, 9} {
		if ok, _ := s.UseTOTPStep(ctx, a.ID, 2, step); ok {
			t.Errorf("step %d accepted after 10", step)
		}
	}
	if ok, _ := s.UseTOTPStep(ctx, a.ID, 2, 11); !ok {
		t.Error("step 11 refused")
	}
	until := time.Now().Add(time.Hour).UTC()
	if err := s.LockAccount(ctx, a.ID, until); err != nil {
		t.Fatal(err)
	}
	got, err := s.Account(ctx, a.ID)
	if err != nil || got.TOTP != 2 || got.TOTPLastStep != 11 || !got.LockedUntil.Equal(until) {
		t.Errorf("account = %+v, %v", got, err)
	}
	if err := s.LockAccount(ctx, "nope", until); !errors.Is(err, ErrNotFound) {
		t.Errorf("lock unknown = %v", err)
	}
	if as, err := s.Accounts(ctx); err != nil || len(as) != 1 || as[0].Name != "dana" {
		t.Errorf("accounts = %+v, %v", as, err)
	}
}

// Every member, binding, token, grant and hold statement on the handle
// sees only its organisation's rows.
func TestAccessRecordsStayInScope(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	_, every := scopedPair(t, s)
	for _, org := range []string{"o1", "o2"} {
		h := scopeAll(s, org)
		if err := h.SetMember(ctx, "acc", "deployer", "boss-"+org); err != nil {
			t.Fatal(err)
		}
		if _, err := putToken(s, ctx, APIToken{ID: "t-" + org, Hash: "h-" + org, OrgID: org, AccountID: "acc", Kind: "personal", Name: org}); err != nil {
			t.Fatal(err)
		}
		if _, err := putToken(s, ctx, APIToken{ID: "i-" + org, Hash: "hi-" + org, OrgID: org, Kind: "integration", CreatedBy: "acc", Name: org}); err != nil {
			t.Fatal(err)
		}
		mkGrant(t, s, "g-"+org, org, "acc", "c1")
		if err := s.PutRefresh(ctx, "rt-"+org, "g-"+org); err != nil {
			t.Fatal(err)
		}
		if _, err := putToken(s, ctx, APIToken{ID: "ag-" + org, Hash: "hag-" + org, OrgID: org, AccountID: "acc", Kind: "agent", GrantID: "g-" + org}); err != nil {
			t.Fatal(err)
		}
		if err := putHold(s, ctx, ApprovalHold{ID: "hold-" + org, OrgID: org, GrantID: "g-" + org, AccountID: "acc", State: "pending",
			CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if m, err := every.Member(ctx, "acc"); err != nil || m.OrgID != "o1" || m.AccountID != "acc" {
		t.Errorf("Member = %+v, %v", m, err)
	}
	if ms, err := every.Members(ctx); err != nil || len(ms) != 1 || ms[0].OrgID != "o1" {
		t.Errorf("Members = %+v, %v", ms, err)
	}
	if bs, err := every.Bindings(ctx, "acc"); err != nil || len(bs) != 1 || bs[0].OrgID != "o1" || bs[0].CreatedBy != "boss-o1" {
		t.Errorf("Bindings = %+v, %v", bs, err)
	}
	if ts, err := every.APITokens(ctx); err != nil || len(ts) != 3 {
		t.Errorf("APITokens = %+v, %v", ts, err)
	} else {
		for _, tk := range ts {
			if tk.OrgID != "o1" || tk.Hash != "" {
				t.Errorf("APITokens holds %+v", tk)
			}
		}
	}
	if _, err := every.APITokenByID(ctx, "t-o2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("APITokenByID(o2's): err = %v", err)
	}
	if err := every.DeleteAPIToken(ctx, "t-o2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteAPIToken(o2's): err = %v", err)
	}
	if gs, err := every.Grants(ctx, ""); err != nil || len(gs) != 1 || gs[0].ID != "g-o1" {
		t.Errorf("Grants = %+v, %v", gs, err)
	}
	if hs, err := every.Holds(ctx, "acc", "pending"); err != nil || len(hs) != 1 || hs[0].ID != "hold-o1" {
		t.Errorf("Holds = %+v, %v", hs, err)
	}
	if hs, err := every.Holds(ctx, ""); err != nil || len(hs) != 1 {
		t.Errorf("Holds(any) = %+v, %v", hs, err)
	}
	if hs, err := every.Holds(ctx, "", "approved"); err != nil || len(hs) != 0 {
		t.Errorf("Holds(approved) = %+v, %v", hs, err)
	}
	// o1's revocations and removals leave o2's rows.
	if n, err := every.RevokeIntegrationTokens(ctx, "acc"); err != nil || n != 1 {
		t.Errorf("RevokeIntegrationTokens = %d, %v", n, err)
	}
	if n, err := every.RevokeTokens(ctx, "acc"); err != nil || n != 2 {
		t.Errorf("RevokeTokens = %d, %v", n, err)
	}
	if err := every.SetBindings(ctx, "acc", []RoleBinding{{RoleID: "viewer", ScopeKind: ScopeKindOrg}}); err != nil {
		t.Fatal(err)
	}
	if err := every.RemoveMember(ctx, "acc"); err != nil {
		t.Fatal(err)
	}
	o2 := scopeAll(s, "o2")
	if m, err := o2.Member(ctx, "acc"); err != nil || m.OrgID != "o2" {
		t.Errorf("o2 Member = %+v, %v", m, err)
	}
	if bs, err := o2.Bindings(ctx, "acc"); err != nil || len(bs) != 1 || bs[0].RoleID != "deployer" {
		t.Errorf("o2 Bindings = %+v, %v", bs, err)
	}
	if ts, err := o2.APITokens(ctx); err != nil || len(ts) != 3 {
		t.Errorf("o2 APITokens = %+v, %v", ts, err)
	}
	if gs, err := o2.Grants(ctx, "acc"); err != nil || len(gs) != 1 {
		t.Errorf("o2 Grants = %+v, %v", gs, err)
	}
	if hs, err := o2.Holds(ctx, "", "pending"); err != nil || len(hs) != 1 {
		t.Errorf("o2 Holds = %+v, %v", hs, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM refresh_tokens WHERE hash='rt-o2'`); n != 1 {
		t.Errorf("o2's refresh token went with o1's grant: %d left", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM refresh_tokens WHERE hash='rt-o1'`); n != 0 {
		t.Errorf("o1's refresh token outlived its grant: %d left", n)
	}
	if hs, err := every.Holds(ctx, "", "expired"); err != nil || len(hs) != 1 {
		t.Errorf("o1 hold not expired with its grant: %+v, %v", hs, err)
	}
	if n, err := every.RevokeGrants(ctx, "acc"); err != nil || n != 0 {
		t.Errorf("RevokeGrants after RevokeTokens = %d, %v", n, err)
	}
}

// An invite's stored app list never loads as nil (which reads as the whole
// organisation): an invite made with apps loads them, an empty list loads
// empty and non-nil, and any other stored value is an error. Only an
// invite stored with no list (an empty column) loads nil.
func TestInviteAppsNeverLoadAsEveryApp(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	exp := time.Now().Add(time.Hour)
	if err := putInvite(s, ctx, Invite{Hash: "made", OrgID: "o", Role: "viewer", CreatedBy: "acc", Apps: []string{"a1", "a2"}, ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	inv, err := s.TakeInvite(ctx, "made", time.Now())
	if err != nil || inv.Apps == nil || strings.Join(inv.Apps, ",") != "a1,a2" {
		t.Fatalf("an invite made with apps = %#v, %v", inv.Apps, err)
	}
	for i, raw := range []string{"[]", " [] ", "null", " null", "NULL", " ", "x", "{}", `"a1"`, "[1]", `["a1"`, "[null]x"} {
		hash := "raw-" + string(rune('a'+i))
		if err := putInvite(s, ctx, Invite{Hash: hash, OrgID: "o", Role: "viewer", CreatedBy: "acc", Apps: []string{"a1"}, ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.q.ExecContext(ctx, `UPDATE invites SET apps=? WHERE hash=?`, raw, hash); err != nil {
			t.Fatal(err)
		}
		inv, err := s.TakeInvite(ctx, hash, time.Now())
		if err == nil && inv.Apps == nil {
			t.Errorf("stored apps %q loads as nil: every app", raw)
		}
		if err == nil && len(inv.Apps) != 0 {
			t.Errorf("stored apps %q loads as %#v", raw, inv.Apps)
		}
	}
	if err := putInvite(s, ctx, Invite{Hash: "org", OrgID: "o", Role: "viewer", CreatedBy: "acc", ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	if inv, err := s.TakeInvite(ctx, "org", time.Now()); err != nil || inv.Apps != nil {
		t.Errorf("an organisation invite = %#v, %v", inv.Apps, err)
	}
}

// TestPrefixNeverMatchesALegacyName: a prefix p is never given while an
// app is called p-<x>: its legacy names (sg-p-x-...) would read as p's.
func TestPrefixNeverMatchesALegacyName(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := scopeAll(s, "default").PutSpec(ctx, "abc123-x", []byte("a"), "d"); err != nil {
		t.Fatal(err)
	}
	old := newPrefix
	t.Cleanup(func() { newPrefix = old })
	seq := []string{"abc123", "zzz999"}
	newPrefix = func() (string, error) {
		p := seq[0]
		seq = seq[1:]
		return p, nil
	}
	o, err := s.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if o.Prefix != "zzz999" {
		t.Errorf("prefix = %q, want zzz999", o.Prefix)
	}
}

// TestPrefixNeverMatchesARecordedName: nor while a recorded object's name
// starts sg-p-.
func TestPrefixNeverMatchesARecordedName(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := scopeAll(s, "default").EnsureApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "default").RecordObjects(ctx, "shop", []Object{{Kind: "volume", Ref: "x", Name: "sg-abc123-shop-x"}}); err != nil {
		t.Fatal(err)
	}
	old := newPrefix
	t.Cleanup(func() { newPrefix = old })
	seq := []string{"abc123", "zzz999"}
	newPrefix = func() (string, error) {
		p := seq[0]
		seq = seq[1:]
		return p, nil
	}
	o, err := s.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if o.Prefix != "zzz999" {
		t.Errorf("prefix = %q, want zzz999", o.Prefix)
	}
}
