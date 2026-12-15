package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

// testOptions opens this package's test databases; otherOptions has another
// master key. storetest.Master is the same for every other package.
var (
	testOptions  = Options{Master: bytes.Repeat([]byte{7}, 32)}
	otherOptions = Options{Master: bytes.Repeat([]byte{8}, 32)}
)

// useMigrations replaces the migrations and the Go steps for the test.
func useMigrations(t *testing.T, files map[string]string, steps map[string]goStep) {
	t.Helper()
	oldFS, oldSteps := migrationFS, goSteps
	t.Cleanup(func() { migrationFS, goSteps = oldFS, oldSteps })
	m := fstest.MapFS{}
	for name, body := range files {
		m["migrations/"+name] = &fstest.MapFile{Data: []byte(body)}
	}
	migrationFS, goSteps = m, steps
}

// schemaOf is the names in the database at path's schema, read raw.
func schemaOf(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var names sql.NullString
	if err := db.QueryRow(`SELECT group_concat(name, ' ') FROM (SELECT name FROM sqlite_master WHERE type='table' ORDER BY name)`).Scan(&names); err != nil {
		t.Fatal(err)
	}
	return names.String
}

func TestGoStepRunsAtItsMarker(t *testing.T) {
	ctx := context.Background()
	// Open also reads these tables once the migrations ran.
	const base = `CREATE TABLE orgs (id TEXT PRIMARY KEY, slug TEXT, name TEXT, prefix TEXT, created_at INTEGER);
		CREATE TABLE apps (org_id TEXT, name TEXT);
		CREATE TABLE plain (v TEXT);
		INSERT INTO plain VALUES('one'),('two');`
	const two = "CREATE TABLE coded (v TEXT);\n-- sheerglass:go code_it\n-- the old table goes\nDROP TABLE plain;\n"
	step := func(ctx context.Context, tx *sql.Tx, o Options) error {
		if !bytes.Equal(o.Master, testOptions.Master) {
			return errors.New("the step got another key")
		}
		o.Progress("code", 0, 2) // set even when the caller gave none
		_, err := tx.ExecContext(ctx, `INSERT INTO coded SELECT 'coded ' || v FROM plain`)
		return err
	}

	for name, body := range map[string]string{
		"unix lines":    two,
		"windows lines": strings.ReplaceAll(two, "\n", "\r\n"),
		"marker last":   "CREATE TABLE coded (v TEXT);\n-- sheerglass:go code_it",
	} {
		t.Run(name, func(t *testing.T) {
			useMigrations(t, map[string]string{"0001_base.sql": base, "0002_code.sql": body}, map[string]goStep{"code_it": step})
			s, err := Open(filepath.Join(t.TempDir(), "state.db"), testOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var got string
			if err := s.db.QueryRowContext(ctx, `SELECT group_concat(v, ',') FROM coded`).Scan(&got); err != nil || got != "coded one,coded two" {
				t.Errorf("coded = %q, %v", got, err)
			}
		})
	}

	t.Run("not run again", func(t *testing.T) {
		runs := 0
		useMigrations(t, map[string]string{"0001_base.sql": base, "0002_code.sql": two},
			map[string]goStep{"code_it": func(ctx context.Context, tx *sql.Tx, o Options) error { runs++; return step(ctx, tx, o) }})
		path := filepath.Join(t.TempDir(), "state.db")
		for range 2 {
			s, err := Open(path, testOptions)
			if err != nil {
				t.Fatal(err)
			}
			s.Close()
		}
		if runs != 1 {
			t.Errorf("the step ran %d times, want once", runs)
		}
	})

	// The step, the SQL before it and the SQL after it are one transaction.
	boom := errors.New("boom")
	for name, c := range map[string]struct {
		body string
		step goStep
		want string
	}{
		"the step fails": {two, func(ctx context.Context, tx *sql.Tx, o Options) error {
			if err := step(ctx, tx, o); err != nil {
				return err
			}
			return boom
		}, "boom"},
		"the SQL after it fails": {two + "DROP TABLE no_such_table;\n", step, "no_such_table"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.db")
			useMigrations(t, map[string]string{"0001_base.sql": base}, nil)
			s, err := Open(path, testOptions)
			if err != nil {
				t.Fatal(err)
			}
			s.Close()
			useMigrations(t, map[string]string{"0001_base.sql": base, "0002_code.sql": c.body}, map[string]goStep{"code_it": c.step})
			_, err = Open(path, testOptions)
			if err == nil || !strings.Contains(err.Error(), "0002_code.sql") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Open = %v", err)
			}
			if got := schemaOf(t, path); got != "apps orgs plain schema_migrations" {
				t.Errorf("tables after the failure: %s", got)
			}
			if v, err := SchemaVersion(ctx, path); err != nil || v != 1 {
				t.Errorf("schema after the failure = %d, %v", v, err)
			}
		})
	}

	// A marker that names no step, or that would be read as a comment, is
	// refused before anything runs: the SQL after it drops what the step
	// was to convert.
	for name, c := range map[string]struct {
		body  string
		steps map[string]goStep
	}{
		"an unknown step":           {"-- sheerglass:go code_it\n", nil},
		"a misspelt marker":         {"--sheerglass:go code_it\n", map[string]goStep{"code_it": step}},
		"an indented marker":        {"  -- sheerglass:go code_it\n", map[string]goStep{"code_it": step}},
		"a capital in the marker":   {"-- SheerGlass:go code_it\n", map[string]goStep{"code_it": step}},
		"words after the name":      {"-- sheerglass:go code_it now\n", map[string]goStep{"code_it": step}},
		"no name":                   {"-- sheerglass:go\n", map[string]goStep{"code_it": step}},
		"two markers":               {"-- sheerglass:go code_it\n-- sheerglass:go code_it\n", map[string]goStep{"code_it": step}},
		"a step no migration names": {"SELECT 1;", map[string]goStep{"code_it": step}},
	} {
		t.Run(name, func(t *testing.T) {
			useMigrations(t, map[string]string{"0001_base.sql": base, "0002_code.sql": c.body}, c.steps)
			path := filepath.Join(t.TempDir(), "state.db")
			s, err := Open(path, testOptions)
			if err == nil {
				s.Close()
				t.Fatal("opened")
			}
			if !strings.Contains(err.Error(), "sheerglass:go") && !strings.Contains(err.Error(), "code_it") {
				t.Errorf("the error names neither the marker nor the step: %v", err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the database was made: %v", err)
			}
		})
	}
}

// A key that can't be one is refused before the database is made or
// changed, and the error doesn't show it.
func TestOpenNeedsAMasterKey(t *testing.T) {
	ctx := context.Background()
	good := testOptions.Master
	for name, o := range map[string]Options{
		"none":              {},
		"short":             {Master: []byte("made-up-key")},
		"long":              {Master: append(bytes.Clone(good), 'x')},
		"a short next key":  {Master: good, MasterNext: []byte("made-up-key")},
		"an empty next key": {Master: good, MasterNext: []byte{}},
	} {
		t.Run(name, func(t *testing.T) {
			refused := func(what string, s *Store, err error) {
				t.Helper()
				if err == nil {
					s.Close()
					t.Fatalf("%s opened it", what)
				}
				if !strings.Contains(err.Error(), "master key") || !strings.Contains(err.Error(), "32") {
					t.Errorf("%s: %v", what, err)
				}
				for _, v := range []string{"made-up", fmt.Sprint(good), string(good)} {
					if strings.Contains(err.Error(), v) {
						t.Errorf("%s: the error shows the key", what)
					}
				}
			}
			dir := t.TempDir()
			s, err := Open(filepath.Join(dir, "state.db"), o)
			refused("Open with no database", s, err)
			if es, _ := os.ReadDir(dir); len(es) != 0 {
				t.Errorf("files made: %v", es)
			}
			newerDB(t, nil, func(t *testing.T, dir, path string) {
				before := dirBytes(t, dir)
				s, err := Open(path, o)
				refused("Open", s, err)
				s, err = OpenCurrent(ctx, path, o)
				refused("OpenCurrent", s, err)
				sameFiles(t, before, dirBytes(t, dir))
			})
		})
	}
}

// An older database is refused without one byte or file of it changing: a
// WAL file made by root would lock the server out of its own database.
func TestOpenCurrentChangesNothingOfAnOlderDatabase(t *testing.T) {
	latest, err := LatestMigration()
	if err != nil {
		t.Fatal(err)
	}
	newerDB(t, []string{fmt.Sprintf(`DELETE FROM schema_migrations WHERE version=%d`, latest)}, func(t *testing.T, dir, path string) {
		before := dirBytes(t, dir)
		_, err := OpenCurrent(context.Background(), path, testOptions)
		var mm *SchemaMismatchError
		if !errors.As(err, &mm) || mm.Have != latest-1 || !strings.Contains(err.Error(), "start sheerglassd first") {
			t.Fatalf("OpenCurrent = %v", err)
		}
		sameFiles(t, before, dirBytes(t, dir))
		_, shm := os.Stat(path + "-shm")
		if _, wal := before["state.db-wal"]; !wal && !errors.Is(shm, os.ErrNotExist) {
			t.Errorf("a -shm was made: %v", shm)
		}
	})
}

// Every connection of the pool overwrites what it deletes with zeros.
func TestDeletedContentIsOverwritten(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cur, err := OpenCurrent(ctx, path, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer cur.Close()
	for name, db := range map[string]*sql.DB{"Open": s.db, "OpenCurrent": cur.db} {
		for i := range 4 { // held, so each is another connection
			c, err := db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			var on int
			if err := c.QueryRowContext(ctx, `PRAGMA secure_delete`).Scan(&on); err != nil || on != 1 {
				t.Errorf("%s, connection %d: secure_delete = %d, %v; want 1 (on, not fast)", name, i, on, err)
			}
		}
	}
	const marker = "made-up-deleted-value"
	for _, q := range []string{
		`CREATE TABLE gone (v TEXT)`,
		`INSERT INTO gone VALUES('` + marker + `')`,
		`PRAGMA wal_checkpoint(TRUNCATE)`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Contains(b, []byte(marker)) {
		t.Fatalf("the value isn't in the file to begin with: %v", err)
	}
	for _, q := range []string{`DELETE FROM gone`, `PRAGMA wal_checkpoint(TRUNCATE)`} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(path); err != nil || bytes.Contains(b, []byte(marker)) {
		t.Errorf("the deleted value is still in the file (%v)", err)
	}
}
