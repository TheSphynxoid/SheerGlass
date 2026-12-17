package secrets

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// Somebody who saw the old master key and holds a copy of the database from
// before a rotation of the master key, and then gets the database as it is
// after it: put the old copy's keys into it, they open nothing written after
// the rotation, and can test no guess against a keyed hash made after it. On
// the box, every value and every hash from before still opens or matches.
func TestOldMasterOpensNothingAfterRenewal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, old, stolen := filepath.Join(dir, "state.db"), filepath.Join(dir, "old-copy.db"), filepath.Join(dir, "stolen.db")
	st, err := storetest.Open(t, path)
	if err != nil {
		t.Fatal(err)
	}
	all := func(s *store.Store) *store.Scoped { return s.For(store.NewScope("default", store.AppSet{All: true})) }
	if err := New(audit.New(st)).Set(ctx, all(st), "shop", "BEFORE", "before-rotation", "owner"); err != nil {
		t.Fatal(err)
	}
	hk, err := st.HashKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hashBefore := hk.Hash("probe", "a guess")
	if err := st.Backup(ctx, old); err != nil {
		t.Fatal(err)
	}
	next := bytes.Repeat([]byte{9}, 32)
	if err := st.RenewKeys(ctx, next); err != nil {
		t.Fatal(err)
	}
	for {
		left, err := st.RotateStep(ctx, 50)
		if err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			break
		}
	}
	st.Close()
	st, err = store.Open(path, store.Options{Master: next})
	if err != nil {
		t.Fatal(err)
	}
	if err := New(audit.New(st)).Set(ctx, all(st), "shop", "AFTER", "written-after-rotation", "owner"); err != nil {
		t.Fatal(err)
	}
	hk, err = st.HashKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hashAfter := hk.Hash("probe", "a guess")
	// On the box: everything opens and matches.
	for name, want := range map[string]string{"BEFORE": "before-rotation", "AFTER": "written-after-rotation"} {
		if got, err := New(audit.New(st)).Resolve(ctx, all(st), "shop", name); err != nil || got != want {
			t.Errorf("on the box, %s = %q, %v", name, got, err)
		}
	}
	ks, err := st.HashKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !ks.HashMatches("probe", hashBefore, "a guess") || !ks.HashMatches("probe", hashAfter, "a guess") {
		t.Error("on the box, a keyed hash from before or after doesn't match")
	}
	if err := st.Backup(ctx, stolen); err != nil {
		t.Fatal(err)
	}
	st.Close()

	// The thief: the old master key, the old copy's keys, the new file.
	db, err := sql.Open("sqlite", stolen)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ATTACH DATABASE '` + filepath.ToSlash(old) + `' AS o`, `DELETE FROM data_keys`,
		`INSERT INTO data_keys SELECT * FROM o.data_keys`, `DETACH DATABASE o`} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	db.Close()
	th, err := store.Open(stolen, store.Options{Master: storetest.Master})
	if err != nil {
		t.Fatalf("open with the old key: %v", err)
	}
	defer th.Close()
	for _, name := range []string{"AFTER", "BEFORE"} {
		if got, err := New(audit.New(th)).Resolve(ctx, all(th), "shop", name); err == nil || got != "" {
			t.Errorf("the thief opened %s, sealed again after the rotation: %q", name, got)
		}
	}
	tks, err := th.HashKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if tks.HashMatches("probe", hashAfter, "a guess") {
		t.Error("the thief tested a guess against a hash made after the rotation")
	}
}
