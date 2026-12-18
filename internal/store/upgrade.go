package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// LatestMigration is the newest schema version this build knows: the
// highest-numbered file in migrations/.
func LatestMigration() (int, error) {
	migs, err := migrationFiles()
	if err != nil || len(migs) == 0 {
		return 0, err
	}
	return migs[len(migs)-1].version, nil
}

// SchemaMismatchError is OpenCurrent's refusal of a database whose schema
// is older than this build's.
type SchemaMismatchError struct{ Have, Want int }

func (e *SchemaMismatchError) Error() string {
	return fmt.Sprintf("this database is schema %d and this program needs schema %d. Nothing was changed: only the server brings a database up to date. "+
		"Run this command again after you start sheerglassd first; on a box rolled back to an earlier release, use the matching sheerglassd instead", e.Have, e.Want)
}

// OpenCurrent opens the existing database at path without migrating it or
// changing it: it refuses a database whose schema is newer than this
// build's (a *NewerDatabaseError) or older than LatestMigration (a
// *SchemaMismatchError), whatever the key, and then a key that isn't this
// database's (ErrWrongMasterKey). Every command but the server's uses it, so none moves a restored
// database forward.
func OpenCurrent(ctx context.Context, path string, o Options) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	path, err := resolvePath(path)
	if err != nil {
		return nil, err
	}
	have, err := checkSchema(ctx, path)
	if err != nil {
		return nil, err
	}
	latest, err := LatestMigration()
	if err != nil {
		return nil, err
	}
	if have != latest {
		return nil, &SchemaMismatchError{Have: have, Want: latest}
	}
	if err := CheckKey(ctx, path, o); err != nil {
		return nil, err
	}
	ring, err := newKeyring(o)
	if err != nil {
		return nil, err
	}
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	// Check again through the handle the caller will use.
	var v sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		db.Close()
		return nil, err
	}
	if int(v.Int64) != latest {
		db.Close()
		return nil, &SchemaMismatchError{Have: int(v.Int64), Want: latest}
	}
	s := &Store{db: db, q: db, ring: ring, path: path}
	if err := s.openKeys(ctx, latest); err != nil {
		db.Close()
		return nil, err
	}
	s.noteSchema(ctx, &s.ring.schemaAfter)
	s.ring.schemaBefore = s.ring.schemaAfter // it migrates nothing
	s.logSchemaChanges(ctx)
	return s, nil
}

// openReadOnly opens path without creating it or applying migrations, and
// writes nothing through it (query_only, besides mode=ro). immutable reads the
// file alone, with no locks and without its WAL.
func openReadOnly(path string, immutable bool) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := useTempDir(abs); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(abs), "/")}
	q := url.Values{}
	q.Add("mode", "ro")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "query_only(1)")
	if immutable {
		q.Add("immutable", "1")
	}
	u.RawQuery = q.Encode()
	return sql.Open(driverName, u.String())
}

// SchemaVersion is the newest migration applied to the database at path,
// read without changing it: 0 for a database no release has opened.
func SchemaVersion(ctx context.Context, path string) (int, error) {
	db, err := openReadOnly(path, false)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var exists int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&exists); err != nil {
		return 0, err
	}
	if exists == 0 {
		return 0, nil
	}
	var v sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, err
	}
	return int(v.Int64), nil
}

// Snapshot writes a consistent copy of the database at path to destPath
// (which must not exist), read-only, while another process may be using it.
func Snapshot(ctx context.Context, path, destPath string) error {
	if destPath == "" {
		return errors.New("store: snapshot needs a destination")
	}
	db, err := openReadOnly(path, false)
	if err != nil {
		return err
	}
	defer db.Close()
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	// VACUUM INTO writes the copy, which query_only refuses; mode=ro still
	// keeps the database itself from being written.
	if _, err := c.ExecContext(ctx, `PRAGMA query_only=0`); err != nil {
		return err
	}
	_, err = c.ExecContext(ctx, `VACUUM INTO ?`, destPath)
	return err
}
