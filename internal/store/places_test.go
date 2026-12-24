package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A place is known to its account alone, for placeTTL, stored keyed; an
// account keeps its newest maxAccountPlaces.
func TestAccountPlaces(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	if err := s.NotePlace(ctx, "acc-a", "192.0.2.7", now); err != nil {
		t.Fatal(err)
	}
	if err := s.NotePlace(ctx, "acc-a", "192.0.2.7", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	known := func(acc, place string, at time.Time) bool {
		t.Helper()
		ok, err := s.KnownPlace(ctx, acc, place, at)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !known("acc-a", "192.0.2.7", now.Add(2*time.Hour)) {
		t.Error("the account's own place is not known")
	}
	if known("acc-b", "192.0.2.7", now) || known("acc-a", "192.0.2.8", now) {
		t.Error("a place is known to another account, or another place to it")
	}
	if known("acc-a", "192.0.2.7", now.Add(time.Hour+placeTTL)) {
		t.Error("a place is known after placeTTL")
	}
	var rows int
	var stored string
	if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*), MAX(place) FROM account_places`).Scan(&rows, &stored); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || strings.Contains(stored, "192.0.2") || !strings.HasPrefix(stored, "h1.") {
		t.Errorf("%d rows, stored %q: want one keyed hash", rows, stored)
	}
	for i := range maxAccountPlaces + 3 {
		if err := s.NotePlace(ctx, "acc-a", "198.51.100."+string(rune('a'+i)), now.Add(time.Duration(i+2)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_places WHERE account_id='acc-a'`).Scan(&rows); err != nil || rows != maxAccountPlaces {
		t.Errorf("%d places kept (%v), want %d", rows, err, maxAccountPlaces)
	}
	if known("acc-a", "192.0.2.7", now.Add(48*time.Hour)) {
		t.Error("the place used longest ago is still kept")
	}
}
