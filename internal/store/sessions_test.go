package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSessionStatementsMoved: the UI's session package holds no SQL of its
// own; its statements are the named operations in sessions.go, and none of
// its sites is on the transitional list.
func TestSessionStatementsMoved(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	vs, err := scanModule(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		if strings.HasPrefix(v.file, "internal/ui/session/") {
			t.Errorf("%s %s: %s", v.file, v.fn, v.detail)
		}
	}
	for _, s := range transitional {
		if strings.HasPrefix(s.file, "internal/ui/session/") {
			t.Errorf("transitional still lists %s %s", s.file, s.fn)
		}
	}
	for _, a := range storeExceptions {
		if a.file == "internal/store/sessions.go" {
			t.Errorf("storeExceptions lists %s: sessions is an exception table, its operations name no owned table", a.fn)
		}
	}
}

// sessionWorld is two organisations, each with an account holding a
// session, and a third session of the first account in the second
// organisation. Each operation must touch only the row (or account) it
// names.
type sessionWorld struct {
	s                *Store
	ann, bob         Account
	now              time.Time
	annA, annB, bobB string // id hashes: ann in org-a, ann in org-b, bob in org-b
}

func newSessionWorld(t *testing.T) sessionWorld {
	t.Helper()
	s := openTest(t)
	ctx := context.Background()
	ann, err := s.CreateAccount(ctx, "ann", "", false)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := s.CreateAccount(ctx, "bob", "", false)
	if err != nil {
		t.Fatal(err)
	}
	w := sessionWorld{s: s, ann: ann, bob: bob, now: time.Unix(1_800_000_000, 0),
		annA: "hash-ann-a", annB: "hash-ann-b", bobB: "hash-bob-b"}
	for _, r := range []struct{ org, account, h string }{
		{"org-a", ann.ID, w.annA}, {"org-b", ann.ID, w.annB}, {"org-b", bob.ID, w.bobB},
	} {
		if err := s.PutSession(ctx, r.org, r.account, r.h, w.now, w.now.Add(-time.Hour), w.now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

func (w sessionWorld) has(t *testing.T, h string) bool {
	t.Helper()
	return count(t, w.s, `SELECT COUNT(*) FROM sessions WHERE id_hash=?`, h) == 1
}

func TestSessionByHash(t *testing.T) {
	w := newSessionWorld(t)
	ctx := context.Background()
	r, err := w.s.SessionByHash(ctx, w.bobB)
	if err != nil {
		t.Fatal(err)
	}
	if r.Org != "org-b" || r.AccountID != w.bob.ID || r.IDHash != w.bobB ||
		!r.CreatedAt.Equal(w.now) || !r.LastSeen.Equal(w.now) || !r.ReauthAt.IsZero() {
		t.Errorf("row = %+v", r)
	}
	if err := w.s.SetReauth(ctx, w.annA, w.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if r, err := w.s.SessionByHash(ctx, w.annA); err != nil || r.Org != "org-a" || !r.ReauthAt.Equal(w.now.Add(time.Minute)) {
		t.Errorf("ann's org-a row = %+v, %v", r, err)
	}
	if _, err := w.s.SessionByHash(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing = %v, want ErrNotFound", err)
	}
}

// PutSession's sweep removes expired rows of every organisation, and only
// those.
func TestPutSessionSweeps(t *testing.T) {
	w := newSessionWorld(t)
	ctx := context.Background()
	if _, err := w.s.Q().ExecContext(ctx, `UPDATE sessions SET last_seen=? WHERE id_hash=?`, w.now.Add(-2*time.Hour).UnixNano(), w.annA); err != nil {
		t.Fatal(err)
	}
	if _, err := w.s.Q().ExecContext(ctx, `UPDATE sessions SET created_at=? WHERE id_hash=?`, w.now.Add(-3*time.Hour).UnixNano(), w.bobB); err != nil {
		t.Fatal(err)
	}
	later := w.now.Add(time.Minute)
	if err := w.s.PutSession(ctx, "org-a", w.bob.ID, "hash-new", later, w.now.Add(-time.Hour), w.now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if w.has(t, w.annA) || w.has(t, w.bobB) {
		t.Error("an idle or too old session survived the sweep")
	}
	if !w.has(t, w.annB) || !w.has(t, "hash-new") {
		t.Error("the sweep took a live session, or the new one is missing")
	}
	if r, err := w.s.SessionByHash(ctx, "hash-new"); err != nil || r.Org != "org-a" || r.AccountID != w.bob.ID || !r.CreatedAt.Equal(later) {
		t.Errorf("new row = %+v, %v", r, err)
	}
}

func TestDeleteAndTouchSession(t *testing.T) {
	w := newSessionWorld(t)
	ctx := context.Background()
	at := w.now.Add(5 * time.Minute)
	if err := w.s.TouchSession(ctx, w.annB, at); err != nil {
		t.Fatal(err)
	}
	for h, want := range map[string]time.Time{w.annA: w.now, w.annB: at, w.bobB: w.now} {
		if r, err := w.s.SessionByHash(ctx, h); err != nil || !r.LastSeen.Equal(want) {
			t.Errorf("%s last seen = %v, %v; want %v", h, r.LastSeen, err, want)
		}
	}
	if err := w.s.TouchSession(ctx, "missing", at); err != nil {
		t.Errorf("touch of a missing session = %v", err)
	}
	if err := w.s.DeleteSession(ctx, w.annB); err != nil {
		t.Fatal(err)
	}
	if w.has(t, w.annB) || !w.has(t, w.annA) || !w.has(t, w.bobB) {
		t.Error("DeleteSession took the wrong rows")
	}
	if err := w.s.DeleteSession(ctx, "missing"); err != nil {
		t.Errorf("delete of a missing session = %v", err)
	}
}

func TestEndSession(t *testing.T) {
	w := newSessionWorld(t)
	ctx := context.Background()
	org, actor, err := w.s.EndSession(ctx, w.bobB)
	if err != nil || org != "org-b" || actor != "bob" {
		t.Errorf("EndSession = %q, %q, %v", org, actor, err)
	}
	if w.has(t, w.bobB) || !w.has(t, w.annA) || !w.has(t, w.annB) {
		t.Error("EndSession took the wrong rows")
	}
	if _, _, err := w.s.EndSession(ctx, w.bobB); !errors.Is(err, ErrNotFound) {
		t.Errorf("ended twice = %v, want ErrNotFound", err)
	}
	// A session no account owns names no actor.
	if _, err := w.s.Q().ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen) VALUES('org-a','legacy',1,1)`); err != nil {
		t.Fatal(err)
	}
	if org, actor, err := w.s.EndSession(ctx, "legacy"); err != nil || org != "org-a" || actor != "" {
		t.Errorf("legacy EndSession = %q, %q, %v", org, actor, err)
	}
}

func TestSessionCountsAndDeleteAccountSessions(t *testing.T) {
	w := newSessionWorld(t)
	ctx := context.Background()
	counts, err := w.s.SessionCounts(ctx, w.ann.ID)
	if err != nil || len(counts) != 2 || counts["org-a"] != 1 || counts["org-b"] != 1 {
		t.Errorf("ann's counts = %v, %v", counts, err)
	}
	if counts, err := w.s.SessionCounts(ctx, w.bob.ID); err != nil || len(counts) != 1 || counts["org-b"] != 1 {
		t.Errorf("bob's counts = %v, %v", counts, err)
	}
	if counts, err := w.s.SessionCounts(ctx, "nobody"); err != nil || len(counts) != 0 {
		t.Errorf("nobody's counts = %v, %v", counts, err)
	}
	if err := w.s.DeleteAccountSessions(ctx, w.ann.ID); err != nil {
		t.Fatal(err)
	}
	if w.has(t, w.annA) || w.has(t, w.annB) || !w.has(t, w.bobB) {
		t.Error("DeleteAccountSessions took the wrong rows")
	}
}

func TestSetSessionOrg(t *testing.T) {
	w := newSessionWorld(t)
	ctx := context.Background()
	if ok, err := w.s.SetSessionOrg(ctx, w.annA, "org-b"); err != nil || !ok {
		t.Fatalf("SetSessionOrg = %v, %v", ok, err)
	}
	for h, want := range map[string]string{w.annA: "org-b", w.annB: "org-b", w.bobB: "org-b"} {
		if r, err := w.s.SessionByHash(ctx, h); err != nil || r.Org != want {
			t.Errorf("%s org = %q, %v; want %q", h, r.Org, err, want)
		}
	}
	if ok, err := w.s.SetSessionOrg(ctx, w.bobB, "org-a"); err != nil || !ok {
		t.Fatalf("SetSessionOrg = %v, %v", ok, err)
	}
	if r, _ := w.s.SessionByHash(ctx, w.annB); r.Org != "org-b" {
		t.Errorf("moving bob's session moved ann's: %q", r.Org)
	}
	if ok, err := w.s.SetSessionOrg(ctx, "missing", "org-a"); err != nil || ok {
		t.Errorf("missing = %v, %v; want false", ok, err)
	}
}
