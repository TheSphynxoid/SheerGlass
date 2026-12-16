// Package storetest opens test databases from a template migrated once per
// test binary. Running the migrations is most of a test's setup under the
// race detector (about 266 ms against 20 ms for a copy of a migrated file),
// and a package's tests open hundreds of databases. Only tests import it.
package storetest

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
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

// template is the bytes of a database with every migration applied, made
// by store.Open itself and copied out with Backup (VACUUM INTO), so it is
// one consistent file with no WAL beside it.
var template = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "sheerglass-storetest-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	st, err := store.Open(filepath.Join(dir, "migrate.db"))
	if err != nil {
		return nil, err
	}
	defer st.Close()
	out := filepath.Join(dir, "template.db")
	if err := st.Backup(context.Background(), out); err != nil {
		return nil, err
	}
	return os.ReadFile(out)
})

// Open is store.Open for tests: a path with no database yet starts as a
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
	return store.Open(path)
}
