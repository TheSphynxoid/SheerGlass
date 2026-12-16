package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
)

func testPeriod(n int64) AuditPeriod {
	fill := func(size int, b byte) []byte { return slices.Repeat([]byte{b}, size) }
	return AuditPeriod{Number: n, Kind: "next", PublicKey: fill(32, byte(n)), PrevHash: fill(32, 2), LogsHash: fill(32, 3), Signature: fill(64, 4), Started: "5"}
}

// AuditHeads is each log's newest head up to a period, whatever came after.
func TestAuditHeadsUpToAPeriod(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for n := int64(1); n <= 4; n++ {
		if err := s.AddAuditPeriod(ctx, testPeriod(n)); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range []AuditHead{{"b", 1, 5, "b1", nil}, {"a", 1, 1, "a1", nil}, {"a", 3, 2, "a3", nil}, {"c", 3, 1, "c3", nil}, {"b", 4, 6, "b4", nil}} {
		h.Signature = make([]byte, 64)
		sc := s.For(NewScope(h.Org, AppSet{All: true}))
		for range 2 { // the second replaces the first
			if err := sc.PutAuditHead(ctx, h); err != nil {
				t.Fatal(err)
			}
		}
	}
	for upTo, want := range map[int64]string{0: "", 1: "a1 b1 ", 2: "a1 b1 ", 3: "a3 b1 c3 ", 4: "a3 b4 c3 ", 9: "a3 b4 c3 "} {
		hs, err := s.AuditHeads(ctx, upTo)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, h := range hs {
			got += h.Hash + " "
		}
		if got != want {
			t.Errorf("up to %d: %q, want %q", upTo, got, want)
		}
	}
	if p, ok, err := s.AuditPeriod(ctx, 0); err != nil || !ok || p.Number != 4 || fmt.Sprint(p) != fmt.Sprint(testPeriod(4)) {
		t.Errorf("the newest period: %+v, %v, %v", p, ok, err)
	}
	if p, ok, err := s.AuditPeriod(ctx, 2); err != nil || !ok || p.Number != 2 {
		t.Errorf("period 2: %+v, %v, %v", p, ok, err)
	}
	if _, ok, err := s.AuditPeriod(ctx, 7); err != nil || ok {
		t.Errorf("period 7: %v, %v", ok, err)
	}
	st, err := s.AuditState(ctx)
	if err != nil || len(st.Periods) != 4 || len(st.Heads) != 5 {
		t.Errorf("AuditState: %d periods, %d heads, %v", len(st.Periods), len(st.Heads), err)
	}
}

// Reading the state holds up no write, and a durable transaction that fails
// leaves nothing and gives its connection back as it was.
func TestAuditStateAndDurableTx(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.Tx(ctx, func(tx *Store) error {
		if err := tx.AddAuditPeriod(ctx, testPeriod(1)); err != nil {
			return err
		}
		// Another connection reads meanwhile, and sees what is committed.
		st, err := s.AuditState(ctx)
		if err != nil || len(st.Periods) != 0 {
			t.Errorf("AuditState during a write: %d periods, %v", len(st.Periods), err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	if err := s.DurableTx(ctx, func(tx *Store) error {
		if err := tx.AddAuditPeriod(ctx, testPeriod(2)); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("DurableTx = %v", err)
	}
	if p, _, err := s.AuditPeriod(ctx, 0); err != nil || p.Number != 1 {
		t.Errorf("after a failed one: period %d, %v", p.Number, err)
	}
	for range 8 { // every connection of the pool
		conn, err := s.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		var n int
		if err := conn.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&n); err != nil || n != 1 {
			t.Errorf("synchronous = %d, %v, want 1", n, err)
		}
	}
}
