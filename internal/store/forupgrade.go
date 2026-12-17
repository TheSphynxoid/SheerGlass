package store

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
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

// RewrapDatabase makes the database at path, which nothing else uses, open
// with the master key to instead of from: a rollback's or decrypt-backup's
// copy of a backup taken before the master key was rotated. Its data keys, or
// before migration 0024 its vault keys, are wrapped again in one transaction;
// one already under to is left as it is. A key that neither opens fails it,
// and nothing changes. The WAL is emptied into the file afterwards.
func RewrapDatabase(ctx context.Context, path string, from, to []byte) error {
	if bytes.Equal(from, to) {
		return nil
	}
	fromKey, err := atrest.MasterKey(from)
	if err != nil {
		return err
	}
	toKey, err := atrest.MasterKey(to)
	if err != nil {
		return err
	}
	fromOld, err := newGCM(from)
	if err != nil {
		return err
	}
	toOld, err := newGCM(to)
	if err != nil {
		return err
	}
	path, err = resolvePath(path)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err != nil {
		return err
	}
	db, err := openDB(path)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	s := &Store{db: db, q: db}
	err = s.Tx(ctx, func(tx *Store) error {
		has := func(table string) (bool, error) {
			var n int
			err := tx.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n)
			return n > 0, err
		}
		if ok, err := has("data_keys"); err != nil {
			return err
		} else if ok {
			if err := rewrapDataKeys(ctx, tx.q, fromKey, toKey); err != nil {
				return err
			}
		}
		if ok, err := has("secret_data_keys"); err != nil || !ok {
			return err
		}
		return rewrapOldVaultKeys(ctx, tx.q, fromOld, toOld)
	})
	if err != nil {
		return fmt.Errorf("store: make the database open with the present master key: %w", err)
	}
	return s.emptyWAL(ctx)
}

func rewrapDataKeys(ctx context.Context, q Querier, from, to atrest.Key) error {
	type row struct {
		id, org, purpose string
		wrapped          atrest.Sealed
	}
	rows, err := q.QueryContext(ctx, `SELECT id, org_id, purpose, wrapped FROM data_keys ORDER BY id`)
	if err != nil {
		return err
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.org, &r.purpose, &r.wrapped); err != nil {
			rows.Close()
			return err
		}
		all = append(all, r)
	}
	if err := errors.Join(rows.Close(), rows.Err()); err != nil {
		return err
	}
	for _, r := range all {
		by, _ := r.wrapped.KeyID()
		if by == to.ID() {
			continue
		}
		if by != from.ID() {
			return fmt.Errorf("%s: %w", keyName(r.org, r.purpose), ErrWrongMasterKey)
		}
		id, err := atrest.ParseKeyID(r.id)
		if err != nil {
			return fmt.Errorf("%s: %w", keyName(r.org, r.purpose), err)
		}
		p, err := wrappedPlace(id, r.org, r.purpose)
		if err != nil {
			return err
		}
		secret, err := from.Open(p, r.wrapped)
		if err != nil {
			return fmt.Errorf("%s: %w", keyName(r.org, r.purpose), err)
		}
		w, err := to.Seal(p, secret)
		clear(secret)
		if err != nil {
			return err
		}
		if _, err := q.ExecContext(ctx, `UPDATE data_keys SET wrapped=? WHERE id=?`, w, r.id); err != nil {
			return err
		}
	}
	return nil
}

func rewrapOldVaultKeys(ctx context.Context, q Querier, from, to cipher.AEAD) error {
	type row struct {
		org     string
		wrapped []byte
	}
	rows, err := q.QueryContext(ctx, `SELECT org_id, wrapped FROM secret_data_keys ORDER BY org_id`)
	if err != nil {
		return err
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.org, &r.wrapped); err != nil {
			rows.Close()
			return err
		}
		all = append(all, r)
	}
	if err := errors.Join(rows.Close(), rows.Err()); err != nil {
		return err
	}
	for _, r := range all {
		aad := []byte("sheerglass:datakey:" + r.org)
		if b, err := openOld(to, r.wrapped, aad); err == nil {
			clear(b)
			continue
		}
		secret, err := openOld(from, r.wrapped, aad)
		if err != nil {
			return fmt.Errorf("secret_data_keys.wrapped, organisation %q: %w", r.org, ErrWrongMasterKey)
		}
		nonce := make([]byte, to.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			clear(secret)
			return err
		}
		w := to.Seal(nonce, nonce, secret, aad)
		clear(secret)
		if _, err := q.ExecContext(ctx, `UPDATE secret_data_keys SET wrapped=? WHERE org_id=?`, w, r.org); err != nil {
			return err
		}
	}
	return nil
}
