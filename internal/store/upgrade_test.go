package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestSchemaVersionAndSnapshot(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db := filepath.Join(dir, "state.db")
	st, err := Open(db, testOptions)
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
	if _, err := st.q.ExecContext(ctx, `INSERT INTO schema_migrations(version,name,applied_at) VALUES(999,'future',0)`); err != nil {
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
	raw, err := openReadOnly(db, false)
	if err == nil {
		raw.Close()
	}
	if _, err := SchemaVersion(context.Background(), db); err == nil {
		t.Fatal("missing database accepted")
	}
}

// OpenCurrent opens a database at this build's schema and refuses, without
// migrating, an older one.
func TestOpenCurrentRefusesAnotherSchema(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(p, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := OpenCurrent(context.Background(), p, testOptions)
	if err != nil {
		t.Fatalf("OpenCurrent at the latest schema: %v", err)
	}
	cur.Close()
	latest, _ := LatestMigration()
	if _, err := s.db.Exec(`DELETE FROM schema_migrations WHERE version=?`, latest); err != nil {
		t.Fatal(err)
	}
	s.Close()
	_, err = OpenCurrent(context.Background(), p, testOptions)
	var mm *SchemaMismatchError
	if !errors.As(err, &mm) || mm.Have != latest-1 || mm.Want != latest {
		t.Fatalf("OpenCurrent on an older schema: %v", err)
	}
	if v, err := SchemaVersion(ctx, p); err != nil || v != latest-1 {
		t.Errorf("schema after the refusal = %d, %v", v, err)
	}
	if _, err := OpenCurrent(context.Background(), filepath.Join(t.TempDir(), "missing.db"), testOptions); err == nil {
		t.Error("OpenCurrent made a missing database")
	}
}
