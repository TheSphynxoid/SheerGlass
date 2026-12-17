package settings

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// damage makes key's stored value of org one that can't be opened.
func damage(t *testing.T, st *store.Store, org, key string) {
	t.Helper()
	if _, err := store.Unscoped(st, "a test damages a setting").ExecContext(context.Background(),
		`UPDATE settings SET value_enc=CAST(x'534701' || randomblob(60) AS BLOB) WHERE org_id=? AND key=?`, org, key); err != nil {
		t.Fatal(err)
	}
}

// A damaged setting is named and can be cleared, to its default; one that
// opens, or none stored, is refused and nothing changes.
func TestClearDamaged(t *testing.T) {
	f := newStoreFixture(t)
	ctx := context.Background()
	sc := allApps(f.st, "default")
	if _, _, err := f.s.Commit(ctx, "owner", sc, vals(t, "domain", "example.net", "registry", "ghcr.io/example")); err != nil {
		t.Fatal(err)
	}
	if d, err := f.s.Damaged(ctx, sc); err != nil || len(d) != 0 {
		t.Fatalf("damaged before = %v %v", d, err)
	}
	damage(t, f.st, "default", "domain")
	if _, _, err := f.s.Load(ctx, sc); err == nil {
		t.Fatal("a damaged setting loads")
	}
	d, err := f.s.Damaged(ctx, sc)
	if err != nil || !slices.Equal(d, []string{"domain"}) {
		t.Fatalf("damaged = %v %v, want [domain]", d, err)
	}
	if err := f.s.ClearDamaged(ctx, sc, "registry"); !errors.Is(err, ErrNotDamaged) {
		t.Errorf("clearing a setting that opens: %v", err)
	}
	if err := f.s.ClearDamaged(ctx, sc, "telemetry.node"); !errors.Is(err, ErrNotDamaged) {
		t.Errorf("clearing a setting not stored: %v", err)
	}
	if err := f.s.ClearDamaged(ctx, sc, "domain"); err != nil {
		t.Fatal(err)
	}
	snap, rows, err := f.s.Load(ctx, sc)
	if err != nil {
		t.Fatalf("after the clear: %v", err)
	}
	if _, ok := rows["domain"]; ok || snap.Domain != "" || rows["registry"].Value == nil {
		t.Errorf("after the clear: domain %q, rows %v", snap.Domain, rows)
	}
}
