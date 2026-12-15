package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// migration is one file of migrations/.
type migration struct {
	version int
	name    string
}

// migrationFiles is the migrations this build knows, oldest first.
func migrationFiles() ([]migration, error) {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	var migs []migration
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".sql") {
			continue
		}
		num, _, ok := strings.Cut(name, "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil {
			return nil, fmt.Errorf("store: bad migration name %q", name)
		}
		migs = append(migs, migration{v, name})
	}
	sort.Slice(migs, func(i, j int) bool { return migs[i].version < migs[j].version })
	return migs, nil
}

// NewerDatabaseError refuses a database that holds a migration this build
// does not know: a newer release (or another build) wrote it, and an older
// program working on it could damage it.
type NewerDatabaseError struct {
	Version int    // the newest migration it holds that this build does not know
	Name    string // that migration's file name
	Known   int    // the newest migration this build knows
}

func (e *NewerDatabaseError) Error() string {
	from := "a newer SheerGlass"
	holds := fmt.Sprintf("it is at schema %d (%q), and this program knows up to schema %d", e.Version, e.Name, e.Known)
	if e.Version <= e.Known {
		from = "a newer or another build of SheerGlass"
		holds = fmt.Sprintf("its schema %d is %q, which this program (schema %d) does not know", e.Version, e.Name, e.Known)
	}
	return fmt.Sprintf("this database was written by %s: %s. Nothing in it was changed. Run the newer program, "+
		"or go back to the earlier release and its own database with `sheerglass rollback`", from, holds)
}

// checkSchema is the newest migration applied to the database at path, 0
// for none. It returns a *NewerDatabaseError when the database holds a
// migration this build does not know, by number or by name. It writes
// nothing to the database or its WAL, so it runs before the database is
// opened for writing: opening alone already changes a file (its journal
// mode, a checkpoint at close). A path with no file is fine; one that is a
// link isn't: resolvePath first.
func checkSchema(ctx context.Context, path string) (int, error) {
	var have int
	err := readUnchanged(path, func(db *sql.DB) (err error) {
		have, err = checkVersions(ctx, db)
		return err
	})
	return have, err
}

// readUnchanged runs fn on the database at path, opened so that nothing of
// it changes. fn may run twice. It doesn't run for a path with no file.
func readUnchanged(path string, fn func(*sql.DB) error) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	read := func(immutable bool) error {
		db, err := openReadOnly(path, immutable)
		if err != nil {
			return err
		}
		defer db.Close()
		return fn(db)
	}
	// With nothing in the WAL the file is complete on its own, and reading
	// it as immutable leaves no empty -wal and -shm behind, which a command
	// run as root would own.
	if fi, err := os.Stat(path + "-wal"); errors.Is(err, os.ErrNotExist) || err == nil && fi.Size() == 0 {
		err := read(true)
		var newer *NewerDatabaseError
		if err == nil || errors.As(err, &newer) || errors.Is(err, ErrWrongMasterKey) {
			return err
		}
		// Another process may have started writing meanwhile: read again,
		// with its locks.
	}
	return read(false)
}

// checkVersions is checkSchema for an open database or a transaction.
func checkVersions(ctx context.Context, db Querier) (int, error) {
	migs, err := migrationFiles()
	if err != nil {
		return 0, err
	}
	known := map[int]string{}
	latest := 0
	for _, m := range migs {
		known[m.version], latest = m.name, m.version
	}
	var exists int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&exists); err != nil {
		return 0, fmt.Errorf("store: read the database's schema version: %w", err)
	}
	if exists == 0 {
		return 0, nil
	}
	rows, err := db.QueryContext(ctx, `SELECT version, name FROM schema_migrations ORDER BY version`)
	if err != nil {
		return 0, fmt.Errorf("store: read the database's schema version: %w", err)
	}
	defer rows.Close()
	var newer *NewerDatabaseError
	have := 0
	for rows.Next() {
		var m migration
		if err := rows.Scan(&m.version, &m.name); err != nil {
			return 0, fmt.Errorf("store: read the database's schema version: %w", err)
		}
		have = m.version
		if known[m.version] != m.name {
			newer = &NewerDatabaseError{Version: m.version, Name: m.name, Known: latest}
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("store: read the database's schema version: %w", err)
	}
	if newer == nil {
		return have, nil // not a nil *NewerDatabaseError in an error
	}
	return have, newer
}
