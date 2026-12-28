package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A database that was upgraded from any release has exactly the schema of a new
// one: the comparison must not cry wolf.
func TestUpgradedSchemaIsTheMadeOne(t *testing.T) {
	ctx := context.Background()
	made := map[string]string{}
	for _, release := range []string{"v0_15_3", "v0_17_4", "v0_18_0", "v0_20_5", "v0_20_5_direct"} { // in use
		made[release] = fixtureCopy(t, release)
	}
	// New ones, each made by that release's own code and driver.
	files, err := filepath.Glob("testdata/releases/*.db.gz")
	if err != nil || len(files) < 8 {
		t.Fatalf("%d databases of releases, %v", len(files), err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		z, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if raw, err = io.ReadAll(z); err != nil {
			t.Fatal(err)
		}
		made[f] = filepath.Join(t.TempDir(), "state.db")
		if err := os.WriteFile(made[f], raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for release, p := range made {
		for range 2 { // upgraded, and opened again
			s, err := Open(p, fixtureOptions)
			if err != nil {
				t.Fatal(err)
			}
			changes, err := s.SchemaChanges(ctx)
			if err != nil || len(changes) != 0 {
				t.Errorf("%s: %v, %v", release, changes, err)
			}
			// Neither do ANALYZE and VACUUM change it.
			if _, err := s.db.Exec(`ANALYZE; VACUUM`); err != nil {
				t.Fatal(err)
			}
			if ok, err := s.IndexesFit(ctx); err != nil || !ok {
				t.Errorf("%s: IndexesFit = %v, %v", release, ok, err)
			}
			s.Close()
		}
	}
}

// A trigger and a view in the file have no effect on the server's connections,
// and nothing can write to the schema's own table.
func TestSwitchedOff(t *testing.T) {
	s := openTest(t)
	onFile(t, pathOf(t, s), func(db *sql.DB) {
		mustExec(t, db, `CREATE TABLE seen (x); CREATE TRIGGER a AFTER INSERT ON seen BEGIN DELETE FROM seen; END; CREATE VIEW v AS SELECT 1 x`)
	})
	if _, err := s.db.Exec(`INSERT INTO seen VALUES(1)`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM seen`).Scan(&n); err != nil || n != 1 {
		t.Errorf("the trigger ran: %d rows, %v", n, err)
	}
	if err := s.db.QueryRow(`SELECT x FROM v`).Scan(&n); err == nil {
		t.Error("the view answers")
	}
	if _, err := s.db.Exec(`PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql=sql`); err == nil {
		t.Error("the schema's table can be written to")
	}
	changes, err := s.SchemaChanges(context.Background())
	if err != nil || len(changes) != 3 {
		t.Errorf("SchemaChanges = %v, %v", changes, err)
	}
	if err := s.Tx(context.Background(), func(tx *Store) error { return tx.RestoreSchema(context.Background()) }); err != nil {
		t.Errorf("RestoreSchema: %v", err)
	}
	if changes, err = s.SchemaChanges(context.Background()); err != nil || len(changes) != 0 {
		t.Errorf("after it: %v, %v", changes, err)
	}
}

// What is left for after the commit is done only after one.
func TestAfterCommit(t *testing.T) {
	s, ctx := openTest(t), context.Background()
	var did []string
	say := func(what string) func() { return func() { did = append(did, what) } }
	_ = s.Tx(ctx, func(tx *Store) error {
		tx.AfterCommit(say("inner"))
		if len(did) != 0 {
			t.Error("done before the commit")
		}
		return tx.Tx(ctx, func(tx *Store) error { tx.AfterCommit(say("nested")); return nil })
	})
	_ = s.Tx(ctx, func(tx *Store) error { tx.AfterCommit(say("rolled back")); return ErrNotFound })
	_ = s.DurableTx(ctx, func(tx *Store) error { tx.AfterCommit(say("durable")); return nil })
	s.AfterCommit(say("at once"))
	if got := strings.Join(did, ","); got != "inner,nested,durable,at once" {
		t.Errorf("done: %s", got)
	}
}

// pathOf is the file of an open database.
func pathOf(t *testing.T, s *Store) string {
	t.Helper()
	var p string
	if err := s.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&p); err != nil {
		t.Fatal(err)
	}
	return p
}
