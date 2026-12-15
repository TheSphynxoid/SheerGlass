package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// dirBytes is every file in dir but the WAL index (-shm): SQLite rebuilds
// that at each open, readers write their marks into it, and it holds no
// data.
func dirBytes(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, e := range es {
		if strings.HasSuffix(e.Name(), "-shm") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = b
	}
	return out
}

func sameFiles(t *testing.T, before, after map[string][]byte) {
	t.Helper()
	for name, b := range before {
		if a, ok := after[name]; !ok || !bytes.Equal(a, b) {
			t.Errorf("%s changed (still there: %v)", name, ok)
		}
	}
	for name := range after {
		if _, ok := before[name]; !ok {
			t.Errorf("%s was made", name)
		}
	}
}

// newerDB makes a database in each of the forms one is found in, with
// stmts run on it, and calls f with its directory and path: closed (one
// file), killed (the last writes only in the WAL), and a plain copy that
// is not in WAL mode (a restored snapshot).
func newerDB(t *testing.T, stmts []string, f func(t *testing.T, dir, path string)) {
	src := t.TempDir()
	st, err := Open(filepath.Join(src, "state.db"), testOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, q := range stmts {
		if _, err := st.q.ExecContext(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	killed := t.TempDir()
	for name, b := range dirBytes(t, src) {
		if err := os.WriteFile(filepath.Join(killed, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if fi, err := os.Stat(filepath.Join(killed, "state.db-wal")); err != nil || fi.Size() == 0 {
		t.Fatalf("the killed copy has no WAL: %v", err)
	}
	plain := t.TempDir()
	if err := st.Backup(context.Background(), filepath.Join(plain, "state.db")); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"closed": src, "killed": killed, "snapshot": plain} {
		t.Run(name, func(t *testing.T) { f(t, dir, filepath.Join(dir, "state.db")) })
	}
}

func insertMigration(version int, name string) string {
	return fmt.Sprintf(`INSERT INTO schema_migrations(version,name,applied_at) VALUES(%d,'%s',1000)`, version, name)
}

// A database that holds a migration this build does not know is refused by
// both ways in, whatever the key, before any key is opened or anything is
// written.
func TestOpenRefusesANewerDatabase(t *testing.T) {
	latest, err := LatestMigration()
	if err != nil {
		t.Fatal(err)
	}
	upgraded := func(to string, at int) string {
		return fmt.Sprintf(`INSERT INTO audit(org_id,seq,actor,action,target,data,at,prev_hash,hash)
			VALUES('default',%d,'box','upgrade.completed','sheerglass','{"from":"v0.18.0","to":"%s"}',%d,'','')`, at, to, at)
	}
	next, after := fmt.Sprintf("%04d_next.sql", latest+1), fmt.Sprintf("%04d_after.sql", latest+2)
	for _, c := range []struct {
		name   string
		stmts  []string
		want   []string
		absent string
	}{
		{"newer by one", []string{insertMigration(latest+1, next)},
			[]string{next, fmt.Sprintf("schema %d", latest+1), fmt.Sprintf("schema %d", latest)}, "SheerGlass v"},
		{"newer by two", []string{insertMigration(latest+1, next), insertMigration(latest+2, after)},
			[]string{after, fmt.Sprintf("schema %d", latest+2)}, next},
		{"far newer", []string{insertMigration(9999, "9999_far.sql")}, []string{"9999_far.sql", "schema 9999"}, ""},
		{"a gap", []string{insertMigration(latest+2, after)}, []string{after, fmt.Sprintf("schema %d", latest+2)}, ""},
		{"an unknown name at a known number", []string{fmt.Sprintf(`UPDATE schema_migrations SET name='%04d_other.sql' WHERE version=%d`, latest, latest)},
			[]string{fmt.Sprintf("%04d_other.sql", latest), fmt.Sprintf("schema %d", latest)}, ""},
		{"an unknown name below the newest", []string{`UPDATE schema_migrations SET name='0003_other.sql' WHERE version=3`},
			[]string{"0003_other.sql", "schema 3"}, ""},
		{"its release recorded", []string{insertMigration(latest+1, next), upgraded("v0.18.4", 900), upgraded("v0.19.1", 1100)},
			[]string{"v0.19.1"}, "v0.18.4"},
		{"only an older release recorded", []string{insertMigration(latest+1, next), upgraded("v0.18.4", 900)}, []string{next}, "v0.18.4"},
		{"a recorded release that is not a version", []string{insertMigration(latest+1, next), upgraded("<b>x", 1100)}, []string{next}, "<b>"},
	} {
		t.Run(c.name, func(t *testing.T) {
			newerDB(t, c.stmts, func(t *testing.T, dir, path string) {
				before := dirBytes(t, dir)
				for name, open := range map[string]func() (*Store, error){
					"Open":                     func() (*Store, error) { return Open(path, testOptions) },
					"OpenCurrent":              func() (*Store, error) { return OpenCurrent(context.Background(), path, testOptions) },
					"Open, another key":        func() (*Store, error) { return Open(path, otherOptions) },
					"OpenCurrent, another key": func() (*Store, error) { return OpenCurrent(context.Background(), path, otherOptions) },
					"Open, an unusable key":    func() (*Store, error) { return Open(path, Options{Master: []byte("short")}) },
					"OpenCurrent, unusable key": func() (*Store, error) {
						return OpenCurrent(context.Background(), path, Options{Master: []byte("short")})
					},
				} {
					st, err := open()
					if err == nil {
						st.Close()
						t.Fatalf("%s opened it", name)
					}
					var ne *NewerDatabaseError
					if !errors.As(err, &ne) {
						t.Fatalf("%s: %v", name, err)
					}
					for _, w := range append(c.want, "sheerglass rollback", "newer") {
						if !strings.Contains(err.Error(), w) {
							t.Errorf("%s: the error lacks %q: %v", name, w, err)
						}
					}
					if c.absent != "" && strings.Contains(err.Error(), c.absent) {
						t.Errorf("%s: the error names %q: %v", name, c.absent, err)
					}
				}
				sameFiles(t, before, dirBytes(t, dir))
			})
		})
	}
}

// What Open took before it still takes: no file, an empty one, this
// build's schema in each form, and an older one, which it migrates.
func TestOpenStillOpensEqualAndOlder(t *testing.T) {
	latest, err := LatestMigration()
	if err != nil {
		t.Fatal(err)
	}
	opens := func(t *testing.T, path string) {
		t.Helper()
		st, err := Open(path, testOptions)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		if v, err := SchemaVersion(context.Background(), path); err != nil || v != latest {
			t.Errorf("schema = %d, %v, want %d", v, err, latest)
		}
	}
	opens(t, filepath.Join(t.TempDir(), "new.db"))
	empty := filepath.Join(t.TempDir(), "empty.db")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	opens(t, empty)
	newerDB(t, nil, func(t *testing.T, _, path string) { opens(t, path) })
	newerDB(t, []string{`DROP TABLE runs`, `DROP TABLE job_state`, `DELETE FROM schema_migrations WHERE version=15`},
		func(t *testing.T, _, path string) { opens(t, path) })
	if _, err := Open(t.TempDir(), testOptions); err == nil {
		t.Error("a directory opened")
	}
}

// The way back: the snapshot an upgrade took before the newer release
// migrated opens once it is put in place of the refused database.
func TestOlderReleaseOpensItsOwnSnapshot(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path, snap := filepath.Join(dir, "state.db"), filepath.Join(dir, "snap.db")
	st, err := Open(path, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	if err := Snapshot(ctx, path, snap); err != nil {
		t.Fatal(err)
	}
	if _, err := st.q.ExecContext(ctx, insertMigration(999, "0999_next.sql")); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err := Open(path, testOptions); err == nil {
		t.Fatal("the newer database opened")
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			t.Fatal(err) // a handle left open would fail here on Windows
		}
	}
	if err := os.Rename(snap, path); err != nil {
		t.Fatal(err)
	}
	if st, err = Open(path, testOptions); err != nil {
		t.Fatal(err)
	}
	st.Close()
}
