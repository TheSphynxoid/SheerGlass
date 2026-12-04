package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestSchemaVersionAndSnapshot(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db := filepath.Join(dir, "state.db")
	st, err := Open(db)
	if err != nil {
		t.Fatal(err)
	}
	latest, err := LatestMigration()
	if err != nil || latest < 12 {
		t.Fatalf("LatestMigration = %d, %v", latest, err)
	}
	got, err := SchemaVersion(ctx, db)
	if err != nil || got != latest {
		t.Fatalf("SchemaVersion = %d, %v; want %d", got, err, latest)
	}
	if _, err := st.Q().ExecContext(ctx, `INSERT INTO schema_migrations(version,name,applied_at) VALUES(999,'future',0)`); err != nil {
		t.Fatal(err)
	}
	// The snapshot is taken while the store is still open (as during an upgrade).
	snap := filepath.Join(dir, "snap.db")
	if err := Snapshot(ctx, db, snap); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if v, err := SchemaVersion(ctx, snap); err != nil || v != 999 {
		t.Fatalf("snapshot version = %d, %v", v, err)
	}
	if err := Snapshot(ctx, db, snap); err == nil {
		t.Fatal("snapshot over an existing file accepted")
	}
}

func TestSchemaVersionOfEmptyDatabase(t *testing.T) {
	db := filepath.Join(t.TempDir(), "empty.db")
	raw, err := openReadOnly(db)
	if err == nil {
		raw.Close()
	}
	if _, err := SchemaVersion(context.Background(), db); err == nil {
		t.Fatal("missing database accepted")
	}
}
