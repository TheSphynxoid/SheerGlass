package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
)

// What an upgrade or a rollback, which is root, needs to know or do before the
// server has the database.

// DiskFree is the space that the server's user may still write on dir's disk;
// ok is false where that can't be told (a ramfs, say).
func DiskFree(dir string) (free int64, ok bool) { return diskFree(dir) }

// DatabaseSize is the size of the database at path with its WAL.
func DatabaseSize(path string) (int64, error) {
	path, err := resolvePath(path)
	if err != nil {
		return 0, err
	}
	return databaseSize(path)
}

// Encrypted reports whether a database of this schema has its secrets and old
// texts encrypted.
func Encrypted(schema int) bool { return schema >= encryptMigration }

// ScrubPending reports whether the database at path, which a server may be
// using, still holds old plain text as far as it knows.
func ScrubPending(ctx context.Context, path string) (bool, error) {
	db, err := openReadOnly(path, false)
	if err != nil {
		return false, err
	}
	defer db.Close()
	st, err := (&Store{db: db, q: db}).ScrubState(ctx)
	return st.Pending, err
}

// FoldWAL moves what is in the WAL of the database at path into its file, so
// that the file alone is the whole database. Nothing else may be using it.
func FoldWAL(ctx context.Context, path string) error {
	fi, err := os.Stat(path + "-wal")
	if err != nil || fi.Size() == 0 {
		return nil
	}
	if _, err := os.Stat(path); err != nil {
		return err
	}
	var db *sql.DB
	if db, err = openDB(path); err != nil {
		return err
	}
	defer db.Close()
	if err := (&Store{db: db, q: db}).emptyWAL(ctx); err != nil {
		return fmt.Errorf("store: move the WAL into the database: %w", err)
	}
	return nil
}

// Watcher is a read-only connection to a database that another process uses,
// kept open to tell whether that process has written to it since: SQLite's
// data_version changes with every commit of another connection.
type Watcher struct {
	db *sql.DB
	c  *sql.Conn
}

// Watch opens a Watcher on the database at path.
func Watch(ctx context.Context, path string) (*Watcher, error) {
	db, err := openReadOnly(path, false)
	if err != nil {
		return nil, err
	}
	c, err := db.Conn(ctx)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Watcher{db: db, c: c}, nil
}

// Version is the database's data_version as this connection sees it.
func (w *Watcher) Version(ctx context.Context) (int64, error) {
	var v int64
	err := w.c.QueryRowContext(ctx, `PRAGMA data_version`).Scan(&v)
	return v, err
}

// Close closes the connection.
func (w *Watcher) Close() error {
	return errors.Join(w.c.Close(), w.db.Close())
}
