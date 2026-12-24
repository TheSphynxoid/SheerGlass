package store

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// A rotation of the master key (RenewKeys) makes a new hash key and new data
// keys, wrapped with the new master key, in one transaction. Every keyed hash
// stored before it is still found and still matches: a known command, an
// approval's ticket, a device's user code, an email code. New ones are made
// with the new key. The old hash key is no rotation of the data keys': none
// counts it or deletes it. RenewKeys refuses while a rotation of the data keys
// is unfinished, and changes nothing the second time.
func TestRenewKeysKeepsEveryHashFound(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	sc := everyApp(s, "o1")
	if err := sc.RecordCommand(ctx, "a1", "shop", "argv"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"h1", "h2"} {
		if err := putHold(s, ctx, ApprovalHold{ID: id, OrgID: "o1", GrantID: "g1", AccountID: "a1", Method: "Deploy",
			RequestHash: "rh", MaskedRequest: []byte(`{"a":1}`), State: "pending", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if err := sc.DecideHold(ctx, id, "approved", now.Add(5*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutCode(ctx, OAuthCode{Hash: "d", Kind: "device", UserCodeHash: "u", ClientID: "c1", LifetimeS: 3600, State: "pending",
		ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	a, err := s.CreateAccount(ctx, "ada", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.PutEmailVerification(ctx, EmailVerification{AccountID: a.ID, Email: "ada@example.net", TokenHash: "t1", CodeHash: "c1", ExpiresAt: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.HashKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	next := bytes.Repeat([]byte{9}, 32)
	if err := s.RenewKeys(ctx, next); err == nil {
		t.Fatal("renewed while a rotation of the data keys was unfinished")
	}
	finish := func() {
		t.Helper()
		for left := int64(1); left > 0; {
			if left, err = s.RotateStep(ctx, 50); err != nil {
				t.Fatal(err)
			}
		}
	}
	finish()
	if err := s.RenewKeys(ctx, next); err != nil {
		t.Fatal(err)
	}
	if st, err := s.RotationState(ctx); err != nil || st.Rotated == 0 {
		t.Fatalf("no rotation of the data keys started: %+v, %v", st, err)
	}
	finish()
	if st, err := s.RotationState(ctx); err != nil || st.Rotated != 0 {
		t.Fatalf("the rotation didn't end: %+v, %v", st, err)
	}
	if wrapped, err := s.KeysWrappedBy(ctx, next); err != nil || !wrapped {
		t.Fatalf("not every key is under the new master key: %v", err)
	}
	cur, err := s.HashKey(ctx)
	if err != nil || cur.ID() == old.ID() {
		t.Fatalf("the hash key is the old one: %v", err)
	}
	ks, err := s.HashKeys(ctx)
	if err != nil || len(ks) != 2 || ks[1].ID() != old.ID() {
		t.Fatalf("hash keys %d, %v", len(ks), err)
	}
	// Found and matched, whichever key made them.
	if known, err := sc.KnownCommand(ctx, "a1", "shop", "argv"); err != nil || !known {
		t.Errorf("the command recorded before isn't known: %v", err)
	}
	if _, err := s.UseTicket(ctx, "h1", "rh", now.Add(time.Minute)); err != nil {
		t.Errorf("the ticket approved before doesn't go through: %v", err)
	}
	if got, err := s.CodeByUserCode(ctx, "u"); err != nil || got.Hash != "d" {
		t.Errorf("the user code from before: %+v, %v", got, err)
	}
	for stored, text := range map[string]string{v.TokenHash: "t1", v.CodeHash: "c1"} {
		if ok, err := s.EmailHashMatches(ctx, stored, text); err != nil || !ok {
			t.Errorf("an email code from before doesn't match: %v", err)
		}
	}
	if err := sc.RecordCommand(ctx, "a1", "shop", "argv2"); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := s.q.QueryRowContext(ctx, `SELECT argv_hash FROM approved_commands WHERE rowid=(SELECT max(rowid) FROM approved_commands)`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains([]byte(stored), []byte(cur.ID().String())) {
		t.Errorf("a new hash isn't the new key's: %s", stored)
	}
	// Nothing to do the second time.
	if err := s.RenewKeys(ctx, next); err != nil {
		t.Fatal(err)
	}
	if again, err := s.HashKey(ctx); err != nil || again.ID() != cur.ID() {
		t.Errorf("the second run made another hash key: %v", err)
	}
	if _, err := s.UseTicket(ctx, "h2", "rh", now.Add(time.Minute)); err != nil {
		t.Errorf("the second ticket: %v", err)
	}
}
