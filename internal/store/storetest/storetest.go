// Package storetest opens test databases from a template migrated once per
// test binary. Running the migrations is most of a test's setup under the
// race detector (about 266 ms against 20 ms for a copy of a migrated file),
// and a package's tests open hundreds of databases. Only tests import it.
package storetest

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest/plainsql"
	"modernc.org/sqlite"
)

// A test's database need not outlive a power cut, so in a test binary
// SQLite does not wait for the disk: on a slow or busy one that was most of
// the tests' time. An error is left to the statement that comes next, which
// meets the same database.
func init() {
	sqlite.RegisterConnectionHook(func(conn sqlite.ExecQuerierContext, _ string) error {
		_, _ = conn.ExecContext(context.Background(), "PRAGMA synchronous=OFF", nil)
		return nil
	})
}

// Master is the master key of every test database that has none of its
// own: fixed, made up, and never to be changed by a test.
var Master = bytes.Repeat([]byte{7}, 32)

// A test's database need not outlive a power cut, so in a test binary
// SQLite does not wait for the disk: on a slow or busy one that was most of
// the tests' time.
func init() { store.UnsyncedForTest() }

// template is the bytes of a database with every migration applied, made
// by store.Open itself and copied out with Backup (VACUUM INTO), so it is
// one consistent file with no WAL beside it.
var template = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "sheerglass-storetest-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	st, err := store.Open(filepath.Join(dir, "migrate.db"), store.Options{Master: Master})
	if err != nil {
		return nil, err
	}
	defer st.Close()
	// As a started server leaves it: a new database holds no plain text, and
	// serve's first start marks it scrubbed (sheerglassd scrubAtStart).
	if _, err := store.Unscoped(st, "a test database starts as a started server leaves it").ExecContext(context.Background(),
		`UPDATE at_rest SET scrub='done', scrub_attempts=0`); err != nil {
		return nil, err
	}
	out := filepath.Join(dir, "template.db")
	if err := st.Backup(context.Background(), out); err != nil {
		return nil, err
	}
	return os.ReadFile(out)
})

// Open is store.Open for tests, with Master as the key: a path with no database yet starts as a
// copy of the migrated template, and store.Open then finds every migration
// applied. A path that already holds a database (a test reopening its
// state) is opened as it is.
func Open(t testing.TB, path string) (*store.Store, error) {
	t.Helper()
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		b, err := template()
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return store.Open(path, store.Options{Master: Master})
}

func plain(ctx context.Context, tx *store.Store) plainsql.DB {
	// Scoped.Seal wants a handle, SealBox the box's rows.
	handle := func(org string) *store.Scoped { return tx.For(store.NewScope(org, store.AppSet{All: true})) }
	d := plainsql.DB{Q: store.Unscoped(tx, "a test plants or reads rows"),
		Seal: func(c plainsql.Column, org string, key []any, text []byte) (any, error) {
			row, err := store.RowKey(key...)
			if err != nil {
				return nil, err
			}
			if org == "" {
				return tx.SealBox(ctx, c.Table, c.New, row, text)
			}
			return handle(org).Seal(ctx, c.Table, c.New, row, text)
		},
		Open: func(c plainsql.Column, org string, key []any, sealed []byte) ([]byte, error) {
			row, err := store.RowKey(key...)
			if err != nil {
				return nil, err
			}
			var v atrest.Sealed
			if len(sealed) > 0 {
				if err := v.Scan(sealed); err != nil {
					return nil, err
				}
			}
			if org == "" {
				return tx.UnsealBox(ctx, c.Table, c.New, row, v)
			}
			return handle(org).Unseal(ctx, c.Table, c.New, row, v)
		},
	}
	for _, c := range store.SealedColumns {
		d.Columns = append(d.Columns, plainsql.Column{Table: c.Table, Old: c.Old, New: c.New, Org: c.Org, Row: c.Row})
	}
	return d
}

// Exec runs q on s raw. An INSERT or UPDATE may name an encrypted column by
// its plain name from before migration 0024 (specs.raw): the value is
// encrypted for its row.
func Exec(ctx context.Context, s *store.Store, q string, args ...any) error {
	return s.Tx(ctx, func(tx *store.Store) error { return plain(ctx, tx).Exec(ctx, q, args...) })
}

// Plain is the opened values of an encrypted column, by its plain name, in
// the rows of table where selects, by rowid.
func Plain(ctx context.Context, s *store.Store, table, column, where string, args ...any) ([]string, error) {
	return plain(ctx, s).Get(ctx, table, column, where, args...)
}

// Read is a copy of s as it is now, for a test's SELECTs: each encrypted
// column is there under its plain name from before migration 0024, opened.
func Read(t testing.TB, s *store.Store) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1) // each connection to :memory: has its own database
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	if err := s.Tx(ctx, func(tx *store.Store) error { return plain(ctx, tx).Copy(ctx, db) }); err != nil {
		t.Fatal(err)
	}
	return db
}

// Text is every value in s as it is now, encrypted ones opened, for a test
// that looks for text in the whole database. The vault's own values are left
// out: they are meant to be there.
func Text(t testing.TB, s *store.Store) string {
	t.Helper()
	db, ctx := Read(t, s), context.Background()
	if _, err := db.ExecContext(ctx, `UPDATE secrets SET ciphertext=''`); err != nil {
		t.Fatal(err)
	}
	var tables string
	if err := db.QueryRowContext(ctx, `SELECT group_concat(name) FROM sqlite_master WHERE type='table'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, table := range strings.Split(tables, ",") {
		rows, err := db.QueryContext(ctx, `SELECT * FROM `+table)
		if err != nil {
			t.Fatal(err)
		}
		cols, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		vals := make([]sql.NullString, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				fmt.Fprintf(&b, "%s.%s %s\n", table, cols[i], v.String)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}
