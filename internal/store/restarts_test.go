package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBumpRestartCountsPerService(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.EnsureOrg(ctx, "o"); err != nil {
		t.Fatal(err)
	}
	sc := scopeAll(s, "o")
	for _, app := range []string{"a", "b"} {
		if _, err := sc.EnsureApp(ctx, app); err != nil {
			t.Fatal(err)
		}
	}
	aID, _ := sc.AppIDByName(ctx, "a")
	at := time.Unix(1_800_000_000, 0)
	for want := int64(1); want <= 2; want++ {
		g, err := sc.BumpRestart(ctx, aID, "web", "ada", at)
		if err != nil || g != want {
			t.Fatalf("bump %d: gen %d, %v", want, g, err)
		}
	}
	if g, err := sc.BumpRestart(ctx, aID, "worker", "ada", at); err != nil || g != 1 {
		t.Fatalf("worker: %d, %v", g, err)
	}
	gens, err := sc.RestartGens(ctx, aID)
	if err != nil || len(gens) != 2 || gens["web"] != 2 || gens["worker"] != 1 {
		t.Fatalf("gens = %v, %v", gens, err)
	}
	bID, _ := sc.AppIDByName(ctx, "b")
	if gens, err := sc.RestartGens(ctx, bID); err != nil || len(gens) != 0 {
		t.Fatalf("b gens = %v, %v", gens, err)
	}
	if _, err := sc.BumpRestart(ctx, "no-such-app", "web", "ada", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown app: %v", err)
	}
	if _, err := scopeAll(s, "other").BumpRestart(ctx, aID, "web", "ada", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other org: %v", err)
	}
}
