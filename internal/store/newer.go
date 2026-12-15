package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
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
	Release string // the release that last upgraded it, "" when its records do not say
}

func (e *NewerDatabaseError) Error() string {
	from := "a newer SheerGlass"
	if e.Release != "" {
		from += " (" + e.Release + ")"
	}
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
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	// With nothing in the WAL the file is complete on its own, and reading
	// it as immutable leaves no empty -wal and -shm behind, which a command
	// run as root would own.
	if fi, err := os.Stat(path + "-wal"); errors.Is(err, os.ErrNotExist) || err == nil && fi.Size() == 0 {
		have, err := checkSchemaIn(ctx, path, true)
		var newer *NewerDatabaseError
		if err == nil || errors.As(err, &newer) {
			return have, err
		}
		// Another process may have started writing meanwhile: read again,
		// with its locks.
	}
	return checkSchemaIn(ctx, path, false)
}

func checkSchemaIn(ctx context.Context, path string, immutable bool) (int, error) {
	db, err := openReadOnly(path, immutable)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	return checkVersions(ctx, db)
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
	rows, err := db.QueryContext(ctx, `SELECT version, name, applied_at FROM schema_migrations ORDER BY version`)
	if err != nil {
		return 0, fmt.Errorf("store: read the database's schema version: %w", err)
	}
	defer rows.Close()
	var newer *NewerDatabaseError
	var applied int64
	have := 0
	for rows.Next() {
		var m migration
		var at int64
		if err := rows.Scan(&m.version, &m.name, &at); err != nil {
			return 0, fmt.Errorf("store: read the database's schema version: %w", err)
		}
		have = m.version
		if known[m.version] != m.name {
			newer, applied = &NewerDatabaseError{Version: m.version, Name: m.name, Known: latest}, at
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("store: read the database's schema version: %w", err)
	}
	if newer == nil {
		return have, nil // not a nil *NewerDatabaseError in an error
	}
	newer.Release = upgradedTo(ctx, db, applied)
	return have, newer
}

var releaseRe = regexp.MustCompile(`^v\d{1,9}\.\d{1,9}\.\d{1,9}$`)

// upgradedTo is the release the last upgrade.completed since at names, ""
// when there is none: the server died before it was recorded, or the newer
// schema keeps its audit log another way. An earlier record names a
// release from before the migration applied at at.
func upgradedTo(ctx context.Context, db Querier, at int64) string {
	var to string
	if err := db.QueryRowContext(ctx, `SELECT json_extract(data, '$.to') FROM audit
		WHERE action='upgrade.completed' AND at>=? ORDER BY at DESC LIMIT 1`, at).Scan(&to); err != nil || !releaseRe.MatchString(to) {
		return ""
	}
	return to
}
