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
	return fmt.Sprintf("this database is schema %d; run the matching sheerglassd (this one is schema %d)", e.Have, e.Want)
}

// OpenCurrent opens the existing database at path without migrating it or
// changing it: it refuses a database whose schema is older than
// LatestMigration (a *SchemaMismatchError) or newer (a
// *NewerDatabaseError). Commands that must not move a restored database
// forward use it.
func OpenCurrent(path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	ctx := context.Background()
	if err := refuseNewer(ctx, path); err != nil {
		return nil, err
	}
	latest, err := LatestMigration()
	if err != nil {
		return nil, err
	}
	have, err := SchemaVersion(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("read the database's schema version: %w", err)
	}
	if have != latest {
		return nil, &SchemaMismatchError{Have: have, Want: latest}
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
	return &Store{db: db, q: db}, nil
}

// openReadOnly opens path without creating it or applying migrations.
// immutable reads the file alone, with no locks and without its WAL.
func openReadOnly(path string, immutable bool) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(abs), "/")}
	q := url.Values{}
	q.Add("mode", "ro")
	q.Add("_pragma", "busy_timeout(5000)")
	if immutable {
		q.Add("immutable", "1")
	}
	u.RawQuery = q.Encode()
	return sql.Open("sqlite", u.String())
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
	_, err = db.ExecContext(ctx, `VACUUM INTO ?`, destPath)
	return err
}
