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
			map[string]goStep{"code_it": func(ctx context.Context, tx *sql.Tx, o Options) error {
				if string(o.Master) == string(testOptions.Master) { // not for the schema to compare with (madeSchema)
					runs++
				}
				return step(ctx, tx, o)
			}})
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

// symlink links to target at path, or skips the test where links can't be
// made (Windows without the right).
func symlink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("no links here: %v", err)
	}
}

// SQLite keeps the WAL beside the file a link leads to. The check reads it
// there too: a killed newer server's migration may be nowhere else.
func TestOpenSeesANewerDatabaseThroughALink(t *testing.T) {
	ctx := context.Background()
	newerDB(t, []string{insertMigration(9999, "9999_far.sql")}, func(t *testing.T, dir, path string) {
		links := t.TempDir()
		file, folder, both := filepath.Join(links, "file.db"), filepath.Join(links, "folder"), filepath.Join(links, "both.db")
		symlink(t, path, file)
		symlink(t, dir, folder)
		symlink(t, filepath.Join(folder, "state.db"), both)
		before := dirBytes(t, dir)
		for _, p := range []string{file, filepath.Join(folder, "state.db"), both} {
			for name, open := range map[string]func() (*Store, error){
				"Open":        func() (*Store, error) { return Open(p, testOptions) },
				"OpenCurrent": func() (*Store, error) { return OpenCurrent(ctx, p, testOptions) },
			} {
				s, err := open()
				if err == nil {
					s.Close()
				}
				var ne *NewerDatabaseError
				if !errors.As(err, &ne) {
					t.Errorf("%s through %s: %v", name, filepath.Base(p), err)
				}
			}
		}
		sameFiles(t, before, dirBytes(t, dir))
		if es, _ := os.ReadDir(links); len(es) != 3 {
			t.Errorf("files made beside the links: %v", es)
		}
	})
}

// A link is opened as the file it leads to; one that leads nowhere (a disk
// that isn't mounted) is refused, not filled with a new database.
func TestOpenThroughALink(t *testing.T) {
	real, links := t.TempDir(), t.TempDir()
	link := filepath.Join(links, "state.db")
	symlink(t, filepath.Join(real, "data.db"), link)
	if s, err := Open(link, testOptions); err == nil {
		s.Close()
		t.Error("a link to nothing opened")
	}
	if es, _ := os.ReadDir(real); len(es) != 0 {
		t.Fatalf("files made: %v", es)
	}
	s, err := Open(filepath.Join(real, "data.db"), testOptions)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = Open(link, testOptions); err != nil {
		t.Fatal(err)
	}
	s.Close()
}

// A migration this build doesn't know can land after the check of the file:
// another server's, at the same moment. migrate looks again, in each
// transaction, before it changes anything.
func TestMigrateRefusesAVersionThatLandsMeanwhile(t *testing.T) {
	ctx := context.Background()
	newer := func(t *testing.T, err error) {
		t.Helper()
		var ne *NewerDatabaseError
		if !errors.As(err, &ne) || ne.Version != 9999 || ne.Name != "9999_far.sql" {
			t.Errorf("migrate = %v", err)
		}
	}

	t.Run("after the check", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.db")
		s, err := Open(path, testOptions)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		latest, err := LatestMigration()
		if err != nil {
			t.Fatal(err)
		}
		// Had migrate gone on, it would have run the newest again.
		for _, q := range []string{insertMigration(9999, "9999_far.sql"), fmt.Sprintf(`DELETE FROM schema_migrations WHERE version=%d`, latest)} {
			if _, err := s.db.ExecContext(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		migs, err := loadMigrations()
		if err != nil {
			t.Fatal(err)
		}
		before := dirBytes(t, filepath.Dir(path))
		err = s.migrate(ctx, migs, testOptions)
		newer(t, err)
		sameFiles(t, before, dirBytes(t, filepath.Dir(path)))
	})

	t.Run("between two migrations", func(t *testing.T) {
		useMigrations(t, map[string]string{
			"0001_base.sql": "CREATE TABLE a (v TEXT);\n-- sheerglass:go land\n",
			"0002_next.sql": "CREATE TABLE b (v TEXT);",
		}, map[string]goStep{"land": func(ctx context.Context, tx *sql.Tx, _ Options) error {
			_, err := tx.ExecContext(ctx, insertMigration(9999, "9999_far.sql"))
			return err
		}})
		path := filepath.Join(t.TempDir(), "state.db")
		s, err := Open(path, testOptions)
		if err == nil {
			s.Close()
		}
		newer(t, err)
		if got := schemaOf(t, path); got != "a schema_migrations" {
			t.Errorf("tables: %s", got)
		}
	})
}

// A file that ends its own transaction would leave half of itself behind
// when the rest fails.
func TestMigrationCannotControlItsTransaction(t *testing.T) {
	const trigger = `CREATE TRIGGER tr AFTER INSERT ON t BEGIN
		UPDATE t SET v = CASE WHEN v = 1 THEN 2 ELSE 3 END;
		DELETE FROM t WHERE v = 'COMMIT; END;'; -- ; END;
	END;`
	step := map[string]goStep{"code_it": func(context.Context, *sql.Tx, Options) error { return nil }}
	const mark = "\n-- sheerglass:go code_it\n"
	for name, sql := range map[string]string{
		"begin":                     "BEGIN; SELECT 1;",
		"commit":                    "SELECT 1; COMMIT;",
		"end":                       "SELECT 1; END;",
		"rollback":                  "SELECT 1; ROLLBACK;",
		"lower case, no semicolon":  "SELECT 1; commit",
		"end transaction":           "SELECT 1;\nEnd Transaction;",
		"after comments":            "SELECT 1; -- it's\n/* ; */ COMMIT;",
		"after an empty statement":  "SELECT 1;;COMMIT;",
		"after a byte order mark":   "\ufeffCOMMIT;",
		"after a quoted semicolon":  `SELECT ';', "a;""b", [c;], x'00' FROM t; COMMIT;`,
		"after a trigger":           trigger + " COMMIT;",
		"after a temporary trigger": strings.Replace(trigger, "CREATE", "CREATE /* x */ TEMP", 1) + " COMMIT;",
		"before the marker":         "COMMIT;" + mark,
		"after the marker":          "SELECT 1" + mark + "COMMIT;",
	} {
		steps := step
		if !strings.Contains(sql, mark) {
			steps = nil
		}
		useMigrations(t, nil, steps)
		if _, err := parseMigration("0001_x.sql", sql); err == nil || !strings.Contains(err.Error(), "0001_x.sql") || !strings.Contains(err.Error(), "transaction") {
			t.Errorf("%s: %v", name, err)
		}
	}
	useMigrations(t, nil, step)
	for name, sql := range map[string]string{
		"a trigger":              trigger,
		"two triggers":           trigger + "\n" + trigger + mark + trigger,
		"if not exists":          strings.Replace(trigger, "TRIGGER", "TRIGGER IF NOT EXISTS", 1),
		"a conflict clause":      "CREATE TABLE t (v INT UNIQUE ON CONFLICT ROLLBACK); INSERT OR ROLLBACK INTO t VALUES (1);",
		"a case":                 "SELECT CASE WHEN 1 THEN 2\nEND;",
		"names that start alike": "SELECT 1; /* COMMIT; */ -- ; COMMIT;\n",
		"in text":                "SELECT '; COMMIT; it''s';",
	} {
		if _, err := parseMigration("0001_x.sql", sql); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
