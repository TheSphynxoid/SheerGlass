package store

import (
	"context"
	"database/sql"
	"testing"
)

// Every connection, the server's and the read-only ones root makes, parses the
// file as SQLite does for a file it doesn't trust: no function with an effect
// in the schema, every cell's size checked, no memory map; a read-only one
// writes nothing at all.
func TestEveryConnectionIsDefensive(t *testing.T) {
	ctx := context.Background()
	s, path := testStoreAt(t)
	pragma := func(t *testing.T, db *sql.DB, name string) int {
		t.Helper()
		var v int
		if err := db.QueryRowContext(ctx, `PRAGMA `+name).Scan(&v); err != nil {
			t.Fatalf("PRAGMA %s: %v", name, err)
		}
		return v
	}
	ro, err := openReadOnly(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	for what, db := range map[string]*sql.DB{"the server's": s.db, "a read-only one": ro} {
		if v := pragma(t, db, "trusted_schema"); v != 0 {
			t.Errorf("%s: trusted_schema = %d", what, v)
		}
		if v := pragma(t, db, "cell_size_check"); v != 1 {
			t.Errorf("%s: cell_size_check = %d", what, v)
		}
		if v := pragma(t, db, "mmap_size"); v != 0 {
			t.Errorf("%s: mmap_size = %d", what, v)
		}
	}
	if v := pragma(t, ro, "query_only"); v != 1 {
		t.Errorf("a read-only one: query_only = %d", v)
	}
	// A snapshot is made all the same.
	if err := Snapshot(ctx, path, path+".copy"); err != nil {
		t.Errorf("Snapshot: %v", err)
	}
}
