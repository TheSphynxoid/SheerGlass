package session

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

const org = "default"

// clock is a settable time source.
type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func newStore(t *testing.T) (*Store, *store.Store, *audit.Log, *clock) {
	t.Helper()
	st, err := storetest.Open(t, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	s := New(st, log)
	s.Now = c.now
	return s, st, log, c
}

func rows(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	if err := store.Unscoped(st, "test").QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func lastSeen(t *testing.T, st *store.Store) int64 {
	t.Helper()
	var v int64
	if err := store.Unscoped(st, "test").QueryRowContext(context.Background(), `SELECT last_seen FROM sessions`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCreateLookupDelete(t *testing.T) {
	s, st, log, _ := newStore(t)
	ctx := context.Background()
	cookie, err := s.Create(ctx, org, "acc-dana", "dana")
	if err != nil {
		t.Fatal(err)
	}
	if len(cookie) != 43 { // 32 bytes, base64url without padding
		t.Errorf("cookie length = %d, want 43", len(cookie))
	}
	sess, err := s.Lookup(ctx, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Org != org || len(sess.IDHash) != 64 {
		t.Errorf("session = org %q, hash length %d", sess.Org, len(sess.IDHash))
	}
	if _, err := s.Lookup(ctx, cookie+"x"); !errors.Is(err, ErrNoSession) {
		t.Errorf("unknown cookie: err = %v, want ErrNoSession", err)
	}
	if _, err := s.Lookup(ctx, ""); !errors.Is(err, ErrNoSession) {
		t.Errorf("empty cookie: err = %v, want ErrNoSession", err)
	}
	if err := s.Delete(ctx, cookie); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lookup(ctx, cookie); !errors.Is(err, ErrNoSession) {
		t.Errorf("after Delete: err = %v, want ErrNoSession", err)
	}
	if n := rows(t, st); n != 0 {
		t.Errorf("%d rows after Delete", n)
	}
	es, err := log.List(ctx, st.For(store.NewScope(org, store.AppSet{All: true})), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range es {
		if e.Source != audit.SourceUI {
			t.Errorf("%s: source %q, want ui", e.Action, e.Source)
		}
		got = append(got, e.Action)
	}
	if len(got) != 2 || got[0] != "ui.sign_in" || got[1] != "ui.sign_out" {
		t.Errorf("audit actions = %v", got)
	}
}

func TestSessionIdleExpiry(t *testing.T) {
	s, st, _, c := newStore(t)
	ctx := context.Background()
	cookie, err := s.Create(ctx, org, "acc-dana", "dana")
	if err != nil {
		t.Fatal(err)
	}
	// Activity keeps it alive past one idle period in total.
	c.add(IdleTimeout - time.Minute)
	if _, err := s.Lookup(ctx, cookie); err != nil {
		t.Fatalf("within idle timeout: %v", err)
	}
	c.add(IdleTimeout - time.Minute)
	if _, err := s.Lookup(ctx, cookie); err != nil {
		t.Fatalf("active session expired: %v", err)
	}
	c.add(IdleTimeout + time.Second)
	if _, err := s.Lookup(ctx, cookie); !errors.Is(err, ErrExpired) {
		t.Fatalf("idle session: err = %v, want ErrExpired", err)
	}
	if n := rows(t, st); n != 0 {
		t.Errorf("expired session not deleted: %d rows", n)
	}
	if _, err := s.Lookup(ctx, cookie); !errors.Is(err, ErrNoSession) {
		t.Errorf("second lookup: err = %v, want ErrNoSession", err)
	}
}

func TestSessionMaxAge(t *testing.T) {
	s, st, _, c := newStore(t)
	ctx := context.Background()
	cookie, err := s.Create(ctx, org, "acc-dana", "dana")
	if err != nil {
		t.Fatal(err)
	}
	// Used every few hours, never idle, but older than MaxAge in the end.
	for elapsed := time.Duration(0); elapsed < MaxAge-6*time.Hour; elapsed += 6 * time.Hour {
		c.add(6 * time.Hour)
		if _, err := s.Lookup(ctx, cookie); err != nil {
			t.Fatalf("at %v: %v", elapsed+6*time.Hour, err)
		}
	}
	c.add(6*time.Hour + time.Second)
	if _, err := s.Lookup(ctx, cookie); !errors.Is(err, ErrExpired) {
		t.Fatalf("past MaxAge: err = %v, want ErrExpired", err)
	}
	if n := rows(t, st); n != 0 {
		t.Errorf("expired session not deleted: %d rows", n)
	}
}

// Create sweeps sessions past IdleTimeout or MaxAge, of every org.
func TestCreateSweepsExpired(t *testing.T) {
	s, st, _, c := newStore(t)
	ctx := context.Background()
	if _, err := s.Create(ctx, org, "acc-dana", "dana"); err != nil { // goes idle
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, "other", "acc-dana", "dana"); err != nil { // goes idle, other org
		t.Fatal(err)
	}
	c.add(IdleTimeout + time.Second)
	// Active (last_seen now) but older than MaxAge.
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `INSERT INTO sessions(org_id, id_hash, created_at, last_seen) VALUES(?,?,?,?)`,
		org, "deadbeef", c.t.Add(-MaxAge-time.Minute).UnixNano(), c.t.UnixNano()); err != nil {
		t.Fatal(err)
	}
	fresh := c.t.Add(-time.Hour).UnixNano()
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `INSERT INTO sessions(org_id, id_hash, created_at, last_seen) VALUES(?,?,?,?)`,
		org, "cafef00d", fresh, fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, org, "acc-dana", "dana"); err != nil {
		t.Fatal(err)
	}
	var left []string
	r, err := store.Unscoped(st, "test").QueryContext(context.Background(), `SELECT id_hash FROM sessions WHERE id_hash IN ('deadbeef', 'cafef00d')`)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for r.Next() {
		var h string
		if err := r.Scan(&h); err != nil {
			t.Fatal(err)
		}
		left = append(left, h)
	}
	if len(left) != 1 || left[0] != "cafef00d" {
		t.Errorf("planted rows left = %v, want only the live one", left)
	}
	// The two idle sessions and the old one are gone: the fresh planted
	// row and the new session remain.
	if n := rows(t, st); n != 2 {
		t.Errorf("%d rows after the sweep, want 2", n)
	}
}

// last_seen is written at most once a minute per session.
func TestLookupWritesLastSeenAtMostOncePerMinute(t *testing.T) {
	s, st, _, c := newStore(t)
	ctx := context.Background()
	cookie, err := s.Create(ctx, org, "acc-dana", "dana")
	if err != nil {
		t.Fatal(err)
	}
	created := lastSeen(t, st)
	c.add(30 * time.Second)
	if _, err := s.Lookup(ctx, cookie); err != nil {
		t.Fatal(err)
	}
	if got := lastSeen(t, st); got != created {
		t.Errorf("a lookup within a minute wrote last_seen (%d -> %d)", created, got)
	}
	c.add(29 * time.Second)
	if _, err := s.Lookup(ctx, cookie); err != nil {
		t.Fatal(err)
	}
	if got := lastSeen(t, st); got != created {
		t.Errorf("a lookup at 59s wrote last_seen")
	}
	c.add(2 * time.Second)
	if _, err := s.Lookup(ctx, cookie); err != nil {
		t.Fatal(err)
	}
	if got := lastSeen(t, st); got != c.t.UnixNano() {
		t.Errorf("a lookup after a minute did not write last_seen: %d, want %d", got, c.t.UnixNano())
	}
}

// DeleteAll ends every session of one account, whatever the organisation,
// and no one else's; it is audited in the organisation the caller acts in.
func TestDeleteAll(t *testing.T) {
	s, st, log, _ := newStore(t)
	ctx := context.Background()
	a, _ := s.Create(ctx, org, "acc-dana", "dana")
	b, _ := s.Create(ctx, "other", "acc-dana", "dana")
	someone, err := s.Create(ctx, org, "acc-eli", "eli")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAll(ctx, org, "acc-dana", "dana"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{a, b} {
		if _, err := s.Lookup(ctx, c); !errors.Is(err, ErrNoSession) {
			t.Errorf("a session of the account survived DeleteAll: %v", err)
		}
	}
	if _, err := s.Lookup(ctx, someone); err != nil {
		t.Errorf("another account's session was deleted: %v", err)
	}
	if n := rows(t, st); n != 1 {
		t.Errorf("%d rows, want 1", n)
	}
	es, err := log.List(ctx, st.For(store.NewScope(org, store.AppSet{All: true})), audit.Filter{Action: "ui.sign_out_all"})
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 1 || es[0].Source != audit.SourceUI || es[0].Actor != "dana" {
		t.Errorf("ui.sign_out_all entries = %+v", es)
	}
	if es, err := log.List(ctx, st.For(store.NewScope("other", store.AppSet{All: true})), audit.Filter{Action: "ui.sign_out_all"}); err != nil || len(es) != 1 || es[0].Data["sessions"] != float64(1) {
		t.Errorf("the other organisation's ui.sign_out_all = %+v, %v", es, err)
	}
	if err := s.DeleteAll(ctx, org, "", "dana"); err == nil {
		t.Error("DeleteAll without an account succeeded")
	}
}

// "Sign out everywhere" also denies the codes the account approved and no
// agent redeemed yet, as a password change does: they would become grants
// after it. Another account's stay approved.
func TestDeleteAllDeniesApprovedCodes(t *testing.T) {
	s, st, log, _ := newStore(t)
	ctx := context.Background()
	if _, err := s.Create(ctx, org, "acc-dana", "dana"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutOAuthClient(ctx, store.OAuthClient{ID: "client-1", Name: "Claude Code"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ hash, account string }{{"code-dana", "acc-dana"}, {"code-eli", "acc-eli"}} {
		if err := st.PutCode(ctx, store.OAuthCode{Hash: c.hash, Kind: "code", ClientID: "client-1", OrgID: org, AccountID: c.account,
			Scopes: []string{"read"}, State: "approved", LifetimeS: 3600, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteAll(ctx, org, "acc-dana", "dana"); err != nil {
		t.Fatal(err)
	}
	for h, want := range map[string]string{"code-dana": "denied", "code-eli": "approved"} {
		if c, err := st.CodeByHash(ctx, h); err != nil || c.State != want {
			t.Errorf("%s: state %q (%v), want %q", h, c.State, err, want)
		}
	}
	es, err := log.List(ctx, st.For(store.NewScope(org, store.AppSet{All: true})), audit.Filter{Action: "ui.sign_out_all"})
	if err != nil || len(es) != 1 || es[0].Data["approvals_denied"] != float64(1) {
		t.Errorf("ui.sign_out_all entries = %+v, %v", es, err)
	}
}

// A session carries its account; Create refuses one without.
func TestSessionCarriesAccount(t *testing.T) {
	s, st, log, _ := newStore(t)
	ctx := context.Background()
	if _, err := s.Create(ctx, org, "", "dana"); err == nil {
		t.Error("a session without an account was created")
	}
	cookie, err := s.Create(ctx, org, "acc-dana", "dana")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := s.Lookup(ctx, cookie)
	if err != nil || sess.AccountID != "acc-dana" || sess.Org != org {
		t.Fatalf("session = %+v, %v", sess, err)
	}
	es, err := log.List(ctx, st.For(store.NewScope(org, store.AppSet{All: true})), audit.Filter{Action: "ui.sign_in"})
	if err != nil || len(es) != 1 || es[0].Actor != "dana" {
		t.Errorf("ui.sign_in entries = %+v, %v", es, err)
	}
}

// SetOrg moves the session and audits it in the new organisation; an
// unknown cookie is ErrNoSession and nothing is audited.
func TestSetOrg(t *testing.T) {
	s, st, log, _ := newStore(t)
	ctx := context.Background()
	cookie, err := s.Create(ctx, org, "acc-dana", "dana")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetOrg(ctx, cookie, "other", "dana"); err != nil {
		t.Fatal(err)
	}
	sess, err := s.Lookup(ctx, cookie)
	if err != nil || sess.Org != "other" || sess.AccountID != "acc-dana" {
		t.Fatalf("session = %+v, %v", sess, err)
	}
	es, err := log.List(ctx, st.For(store.NewScope("other", store.AppSet{All: true})), audit.Filter{Action: "ui.switch_org"})
	if err != nil || len(es) != 1 || es[0].Actor != "dana" || es[0].Source != audit.SourceUI {
		t.Errorf("ui.switch_org entries = %+v, %v", es, err)
	}
	if err := s.SetOrg(ctx, cookie+"x", "other", "dana"); !errors.Is(err, ErrNoSession) {
		t.Errorf("unknown cookie: err = %v, want ErrNoSession", err)
	}
}

func TestCSRFToken(t *testing.T) {
	a, b := CSRFToken("cookie-a", "o1"), CSRFToken("cookie-b", "o1")
	if a == "" || a == b || a != CSRFToken("cookie-a", "o1") {
		t.Errorf("CSRFToken not a deterministic per-cookie value")
	}
	if a == CSRFToken("cookie-a", "o2") || CSRFToken("cookie-a", "") == CSRFToken("cookie-a", "o2") {
		t.Errorf("CSRFToken is the same in two organisations")
	}
	if a == "cookie-a" || len(a) != 43 {
		t.Errorf("CSRFToken length %d, want 43 (base64url sha256)", len(a))
	}
}

// End audits ui.session_ended, not a sign-out.
func TestEndIsNotASignOut(t *testing.T) {
	s, st, log, _ := newStore(t)
	ctx := context.Background()
	cookie, err := s.Create(ctx, org, "acc-dana", "dana")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.End(ctx, cookie); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lookup(ctx, cookie); !errors.Is(err, ErrNoSession) {
		t.Errorf("the session survived End: %v", err)
	}
	if es, _ := log.List(ctx, st.For(store.NewScope(org, store.AppSet{All: true})), audit.Filter{Action: "ui.session_ended"}); len(es) != 1 || es[0].Actor != legacyActor { // no accounts row in this store
		t.Errorf("ui.session_ended = %+v", es)
	}
	if es, _ := log.List(ctx, st.For(store.NewScope(org, store.AppSet{All: true})), audit.Filter{Action: "ui.sign_out"}); len(es) != 0 {
		t.Errorf("End was audited as a sign-out: %+v", es)
	}
}

// DeleteAll audits in the caller's organisation even when the account held
// no session there (with 0), and each other organisation gets its own
// count, never another's.
func TestDeleteAllCountsPerOrganisation(t *testing.T) {
	s, st, log, _ := newStore(t)
	ctx := context.Background()
	for _, o := range []string{"other", "other", "third"} {
		if _, err := s.Create(ctx, o, "acc-dana", "dana"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteAll(ctx, org, "acc-dana", "dana"); err != nil {
		t.Fatal(err)
	}
	for o, want := range map[string]float64{org: 0, "other": 2, "third": 1} {
		es, err := log.List(ctx, st.For(store.NewScope(o, store.AppSet{All: true})), audit.Filter{Action: "ui.sign_out_all"})
		if err != nil || len(es) != 1 || es[0].Data["sessions"] != want {
			t.Errorf("%s ui.sign_out_all = %+v, %v; want sessions %v", o, es, err, want)
		}
	}
}

// A session a sign-in made has proved its person now; one Create made (a
// switch of organisation) has not.
func TestSignedInIsProved(t *testing.T) {
	s, _, _, c := newStore(t)
	ctx := context.Background()
	signed, err := s.SignedIn(ctx, org, "acc-dana", "dana")
	if err != nil {
		t.Fatal(err)
	}
	switched, err := s.Create(ctx, org, "acc-dana", "dana")
	if err != nil {
		t.Fatal(err)
	}
	if sess, err := s.Lookup(ctx, signed); err != nil || !sess.ProvedAt.Equal(c.now()) {
		t.Errorf("signed-in session = %+v, %v; want proved at %s", sess, err, c.now())
	}
	if sess, err := s.Lookup(ctx, switched); err != nil || !sess.ProvedAt.IsZero() {
		t.Errorf("switched session = %+v, %v; want never proved", sess, err)
	}
}

// Moving a session to another organisation ends its proof: the session has
// proved nothing there yet.
func TestSwitchEndsTheProof(t *testing.T) {
	s, _, _, _ := newStore(t)
	ctx := context.Background()
	cookie, err := s.SignedIn(ctx, org, "acc-dana", "dana")
	if err != nil {
		t.Fatal(err)
	}
	if sess, err := s.Lookup(ctx, cookie); err != nil || sess.ProvedAt.IsZero() {
		t.Fatalf("signed-in session = %+v, %v; want proved", sess, err)
	}
	if err := s.SetOrg(ctx, cookie, "other", "dana"); err != nil {
		t.Fatal(err)
	}
	sess, err := s.Lookup(ctx, cookie)
	if err != nil || sess.Org != "other" || !sess.ProvedAt.IsZero() || !sess.ReauthAt.IsZero() {
		t.Errorf("switched session = %+v, %v; want in other and never proved", sess, err)
	}
}

// Signing out everywhere ends the invites the account made, in every
// organisation and of none, and nobody else's.
func TestDeleteAllEndsTheAccountsInvites(t *testing.T) {
	s, st, _, _ := newStore(t)
	ctx := context.Background()
	if _, err := s.Create(ctx, org, "acc-dana", "dana"); err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour)
	for _, inv := range []store.Invite{
		{Hash: "h1", OrgID: org, Role: "owner", CreatedBy: "acc-dana", ExpiresAt: exp},
		{Hash: "h2", OrgID: org, Role: "viewer", CreatedBy: "acc-eli", ExpiresAt: exp},
	} {
		if err := st.For(store.NewScope(org, store.AppSet{All: true})).PutInvite(ctx, inv); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PutPlatformInvite(ctx, store.Invite{Hash: "h3", Operator: true, CreatedBy: "acc-dana", ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAll(ctx, org, "acc-dana", "dana"); err != nil {
		t.Fatal(err)
	}
	count := func(by string) int {
		var n int
		if err := store.Unscoped(st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM invites WHERE created_by=?`, by).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("acc-dana"); n != 0 {
		t.Errorf("%d invites of the account outlived signing out everywhere", n)
	}
	if n := count("acc-eli"); n != 1 {
		t.Errorf("somebody else's invites: %d, want 1", n)
	}
}
