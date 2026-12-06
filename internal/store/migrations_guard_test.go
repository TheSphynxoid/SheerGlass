package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

var updateSum = flag.Bool("update", false, "append new migrations to migrations.sum")

var migrationName = regexp.MustCompile(`^\d{4}_[a-z0-9_]+\.sql$`)

func migrationNames(t *testing.T) []string {
	t.Helper()
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func migrationHash(t *testing.T, name string) string {
	t.Helper()
	b, err := migrationFS.ReadFile("migrations/" + name)
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestMigrationNumbering(t *testing.T) {
	for i, name := range migrationNames(t) {
		if !migrationName.MatchString(name) {
			t.Errorf("migration file %q does not match NNNN_name.sql", name)
			continue
		}
		if n, _ := strconv.Atoi(name[:4]); n != i+1 {
			t.Errorf("migration %q is out of sequence: want number %04d (numbers start at 0001, are unique and contiguous)", name, i+1)
		}
	}
}

// TestMigrationsAreNotEdited locks every migration a box may have applied.
// Never edit a released migration: add a new one, then run
// go test ./internal/store/ -run TestMigrationsAreNotEdited -update
// to append it to migrations.sum.
func TestMigrationsAreNotEdited(t *testing.T) {
	raw, err := os.ReadFile("migrations.sum")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, want, ok := strings.Cut(line, " ")
		if !ok {
			t.Errorf("migrations.sum: bad line %q", line)
			continue
		}
		listed[name] = true
		if _, err := migrationFS.ReadFile("migrations/" + name); err != nil {
			t.Errorf("migration %s is listed in migrations.sum but missing", name)
			continue
		}
		if got := migrationHash(t, name); got != want {
			t.Errorf("migration %s changed: a migration a box may have applied was edited; add a new migration instead", name)
		}
	}
	var add string
	for _, name := range migrationNames(t) {
		if !listed[name] {
			line := name + " " + migrationHash(t, name)
			add += line + "\n"
			if !*updateSum {
				t.Errorf("migration %s is not in migrations.sum; add this line (or run with -update): %s", name, line)
			}
		}
	}
	if add != "" && *updateSum {
		if len(raw) > 0 && !bytes.HasSuffix(raw, []byte("\n")) {
			add = "\n" + add
		}
		f, err := os.OpenFile("migrations.sum", os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(add); err != nil {
			t.Fatal(err)
		}
	}
}

// TestMigrationsApplyOverTheirPredecessor builds one database as migrate
// does, one migration at a time, checking it after each step, so every
// migration applies over the schema before it and not only over an empty one.
func TestMigrationsApplyOverTheirPredecessor(t *testing.T) {
	names := migrationNames(t)
	ctx := context.Background()
	db, err := openDB(filepath.Join(t.TempDir(), "step.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (
		version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	s := &Store{db: db, q: db}
	for i, name := range names {
		body, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		err = s.Tx(ctx, func(tx *Store) error {
			if _, err := tx.q.ExecContext(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.q.ExecContext(ctx, `INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,?)`,
				i+1, name, time.Now().UnixNano())
			return err
		})
		if err != nil {
			t.Fatalf("applying %s over migrations 1..%d: %v", name, i, err)
		}
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil || n != i+1 {
			t.Fatalf("after %s: schema_migrations has %d rows (err %v), want %d", name, n, err, i+1)
		}
		var res string
		if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&res); err != nil || res != "ok" {
			t.Fatalf("after %s: integrity_check %q, %v", name, res, err)
		}
		rows, err := db.Query(`PRAGMA foreign_key_check`)
		if err != nil {
			t.Fatal(err)
		}
		bad := rows.Next()
		rows.Close()
		if bad {
			t.Fatalf("after %s: foreign_key_check reports violations", name)
		}
	}
}
