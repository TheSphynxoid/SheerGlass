// Package store keeps SheerGlass desired state in SQLite. Every record is
// scoped by org_id, but for the box's own (ExceptionTables): its nodes
// among them, which are granted to organisations.
package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

//go:embed migrations/*.sql
var embeddedMigrations embed.FS

// migrationFS holds migrations/. Tests replace it.
var migrationFS interface {
	fs.ReadDirFS
	fs.ReadFileFS
} = embeddedMigrations

// ErrNotFound is returned when a requested record does not exist.
var ErrNotFound = errors.New("store: not found")

// Querier is the executor shared by *sql.DB and *sql.Tx.
type Querier interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

// Store is the state store. A Store passed to a Tx callback is bound to the
// transaction; repository methods behave identically on both.
type Store struct {
	db   *sql.DB
	q    Querier
	tx   bool
	ring *keyring // shared with every copy bound to a transaction
	path string   // the database's file, its links followed
	// after is what to do once the transaction is committed (AfterCommit).
	after *[]func()
	// encrypted is set when this open encrypted the database (EncryptedNow).
	encrypted bool
}

// EncryptedNow reports whether the open that made s encrypted the database:
// its schema was older than v0.20.0's, so the old plain text it left is this
// open's to scrub (or a new file was made, with all of the schema).
func (s *Store) EncryptedNow() bool { return s.encrypted }

// AfterCommit calls fn once the transaction that s is bound to is committed,
// never if it isn't; at once when s is bound to none.
func (s *Store) AfterCommit(fn func()) {
	if s.after == nil {
		fn()
		return
	}
	*s.after = append(*s.after, fn)
}

// Options is what opening a database needs.
type Options struct {
	Master     []byte // the master key; required
	MasterNext []byte // a rotation's new master key, if one was interrupted
	// OldText rewrites a text from before v0.18.0 as migration 0024 encrypts
	// it (oldTextTimes); column is the plain column's name. nil keeps the
	// text: whoever migrates a real database gives api.OldText.
	OldText func(table, column, text string) string
	// Progress hears how far a migration's Go step is; it may be nil.
	Progress func(phase string, done, total int64)

	// allOld: migration 0023 was applied in this very transaction, so every
	// text is from before it, whatever the clock said.
	allOld bool
}

// check refuses keys that can't be a master key. It can't tell whether
// they are this database's.
func (o Options) check() error {
	if _, err := atrest.MasterKey(o.Master); err != nil {
		return fmt.Errorf("store: the master key can't be used: %w", err)
	}
	if o.MasterNext != nil {
		if _, err := atrest.MasterKey(o.MasterNext); err != nil {
			return fmt.Errorf("store: the next master key can't be used: %w", err)
		}
	}
	return nil
}

// Open opens (creating if needed) the database at path and applies
// migrations. Only the server (serve, init and restore) uses it; every
// other command uses OpenCurrent. It refuses a database that holds a
// migration this build does not know (a *NewerDatabaseError), whatever the
// key, and then a key that isn't this database's (ErrWrongMasterKey), before
// it changes anything.
//
// Before it encrypts an old database it wants the free space for that
// (CheckSpace), and stops if the space runs low: a *NoSpaceError, and nothing is
// changed.
func Open(path string, o Options) (*Store, error) {
	return OpenContext(context.Background(), path, o)
}

// OpenContext is Open that stops when ctx ends. The migration that runs then
// is undone, and the next open begins it again.
func OpenContext(ctx context.Context, path string, o Options) (*Store, error) {
	path, err := resolvePath(path)
	if err != nil {
		return nil, err
	}
	have, err := checkSchema(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := CheckKey(ctx, path, o); err != nil {
		return nil, err
	}
	ring, err := newKeyring(o)
	if err != nil {
		return nil, err
	}
	migs, err := loadMigrations()
	if err != nil {
		return nil, err
	}
	encrypts := have > 0 && have < encryptMigration
	if encrypts {
		if err := CheckSpace(path, SpaceToEncrypt); err != nil {
			return nil, fmt.Errorf("store: the database can't be encrypted yet, and nothing was changed: %w", err)
		}
	}
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, q: db, ring: ring, path: path, encrypted: have < encryptMigration}
	s.noteSchema(context.Background(), &s.ring.schemaBefore)
	mctx, done := ctx, func(err error) error { return err }
	if encrypts {
		size, err := databaseSize(path)
		if err != nil {
			db.Close()
			return nil, err
		}
		mctx, done = watchSpace(ctx, path, SpaceToEncrypt, size)
	}
	if err := done(s.migrate(mctx, migs, o)); err != nil {
		db.Close()
		return nil, err
	}
	latest, err := LatestMigration()
	if err == nil {
		err = s.openKeys(ctx, latest)
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	if err := s.FillOrgPrefixes(ctx); err != nil {
		db.Close()
		return nil, err
	}
	s.noteSchema(context.Background(), &s.ring.schemaAfter)
	s.logSchemaChanges(context.Background())
	return s, nil
}

// resolvePath is path with its links followed, so that the check of a
// database and SQLite use the same file and the same WAL: SQLite keeps the
// WAL beside the file a link leads to. A link to nothing is refused: a new
// database would hide the one that should be there.
func resolvePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	target, err := filepath.EvalSymlinks(abs)
	if err == nil {
		return target, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("store: %w", err)
	}
	if _, err := os.Lstat(abs); err == nil {
		return "", fmt.Errorf("store: the database %s is a link to a file that isn't there", abs)
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(dir, filepath.Base(abs)), nil
	}
	return abs, nil // without its folder, opening it says what is wrong
}

// openDB opens the database at path read-write with the store's pragmas,
// changing nothing in it.
func openDB(path string) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := useTempDir(abs); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(abs), "/")}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "synchronous(NORMAL)")
	// What is deleted or replaced is overwritten with zeros in the file.
	// The setting is a connection's own, so every way in needs it.
	q.Add("_pragma", "secure_delete(ON)")
	// BEGIN IMMEDIATE: write transactions wait on busy_timeout instead of failing
	// with SQLITE_BUSY_SNAPSHOT when a read-then-write tx is upgraded.
	q.Add("_txlock", "immediate")
	u.RawQuery = q.Encode()
	return sql.Open(driverName, u.String())
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// migrate applies those of migs not yet applied. Each is one transaction, its
// Go step included; but 0023 and 0024 are one together. 0024 takes the time of
// 0023 for the end of the old texts (at_rest.old_text_before): were 0023 kept
// when 0024 fails, an older server that goes on with the database would write
// more of them after that time, and they would stay. Every
// transaction first looks for a migration this build does not know, which
// another server may have applied since the file was checked.
func (s *Store) migrate(ctx context.Context, migs []loadedMigration, o Options) error {
	if err := s.Tx(ctx, func(tx *Store) error {
		if _, err := checkVersions(ctx, tx.q); err != nil {
			return err
		}
		_, err := tx.q.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)`)
		return err
	}); err != nil {
		return err
	}
	for i, m := range migs {
		ran, failed := false, m.name
		err := s.Tx(ctx, func(tx *Store) error {
			if _, err := checkVersions(ctx, tx.q); err != nil {
				return err
			}
			var err error
			if ran, err = m.apply(ctx, tx, o); err != nil || !ran || m.version != notifyMigration || i+1 == len(migs) {
				return err
			}
			o := o
			o.allOld = true
			failed = migs[i+1].name
			_, err = migs[i+1].apply(ctx, tx, o)
			return err
		})
		var newer *NewerDatabaseError
		if errors.As(err, &newer) {
			return newer // no fault of this migration's
		}
		if err != nil {
			return fmt.Errorf("store: migration %s: %w", failed, err)
		}
		if ran && m.version == sharedNodesMigration {
			// Now, because migration 0024 encrypts the fragments it reads.
			// Best effort: the migration is committed; a failed report must
			// not keep the store from opening (and would not run again).
			if err := s.logSkippedObjects(ctx); err != nil {
				log.Printf("sheerglassd: store: migration 0021's report of unrecorded object names failed: %v", err)
			}
		}
	}
	return nil
}

// apply runs m on tx unless it was applied before, and records it.
func (m loadedMigration) apply(ctx context.Context, tx *Store, o Options) (ran bool, err error) {
	var n int
	if err := tx.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version=?`, m.version).Scan(&n); err != nil || n > 0 {
		return false, err
	}
	if err := m.body.run(ctx, tx, o); err != nil {
		return false, err
	}
	_, err = tx.q.ExecContext(ctx, `INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,?)`,
		m.version, m.name, time.Now().UnixNano())
	return err == nil, err
}

// notifyMigration is 0023_notifications.sql, the first of v0.18.0, which
// replaced the last raw texts of Docker and of other tools.
const notifyMigration = 23

// sharedNodesMigration is 0021_shared_nodes.sql, which records every
// object stored fragments name (objects).
const sharedNodesMigration = 21

// logSkippedObjects logs, once migration 0021 has run, each object a
// stored fragment names with its app's legacy prefix that the migration
// could not record for that app: its name was another app's too (app a's
// b-c and app a-b's c are both sg-a-b-c). The object keeps its legacy
// name, unrecorded for that app. The line names objects only, for the box's
// operator.
func (s *Store) logSkippedObjects(ctx context.Context) error {
	rows, err := s.q.QueryContext(ctx, `SELECT DISTINCT o.kind, o.name FROM (
			SELECT f.org_id, f.app, 'container' AS kind, json_extract(e.value, '$.name') AS name
				FROM app_fragments f, json_each(f.fragment, '$.containers') e WHERE json_valid(f.fragment)
			UNION
			SELECT f.org_id, f.app, 'volume', json_extract(e.value, '$.name')
				FROM app_fragments f, json_each(f.fragment, '$.volumes') e WHERE json_valid(f.fragment)
			UNION
			SELECT f.org_id, f.app, 'network', json_extract(e.value, '$.name')
				FROM app_fragments f, json_each(f.fragment, '$.networks') e WHERE json_valid(f.fragment)
		) o
		JOIN apps a ON a.org_id=o.org_id AND a.name=o.app
		WHERE typeof(o.name)='text'
			AND length(o.name) > length('sg-' || a.name || '-')
			AND substr(o.name, 1, length('sg-' || a.name || '-'))='sg-' || a.name || '-'
			AND NOT EXISTS (SELECT 1 FROM objects x WHERE x.org_id=a.org_id AND x.app_id=a.id AND x.kind=o.kind AND x.name=o.name)
		ORDER BY o.kind, o.name`)
	if err != nil {
		return fmt.Errorf("store: migration 0021's skipped objects: %w", err)
	}
	defer rows.Close()
	var skipped []string
	for rows.Next() {
		var kind, name string
		if err := rows.Scan(&kind, &name); err != nil {
			return err
		}
		skipped = append(skipped, kind+" "+name)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(skipped) > 0 {
		log.Printf("sheerglassd: store: migration 0021 left %d object name(s) unrecorded, each another app's too; "+
			"each is kept by its legacy name, not recorded for its app: %s", len(skipped), strings.Join(skipped, ", "))
	}
	return nil
}

// Tx runs fn in a transaction, committing on nil and rolling back on error.
// Nested calls join the outer transaction.
func (s *Store) Tx(ctx context.Context, fn func(*Store) error) error {
	if s.tx {
		return fn(s)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	return s.runTx(tx, fn)
}

// runTx runs fn in tx, commits it, and then does what fn left for after that.
func (s *Store) runTx(tx *sql.Tx, fn func(*Store) error) error {
	var after []func()
	if err := fn(&Store{db: s.db, q: tx, tx: true, ring: s.ring, path: s.path, after: &after}); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, f := range after {
		f()
	}
	return nil
}

// Backup writes a consistent snapshot of the database to destPath, which must
// not already exist.
func (s *Store) Backup(ctx context.Context, destPath string) error {
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, destPath)
	return err
}

func ts(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromTS(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// PutSpec stores a new version of an app's spec and returns its version.
// It makes the app's apps row first, in the same transaction, so a new
// app is in every scoped list from its first spec.
func (sc *Scoped) PutSpec(ctx context.Context, app string, raw []byte) (int, error) {
	var v int
	err := sc.Tx(ctx, func(tx *Scoped) error {
		if _, err := tx.EnsureApp(ctx, app); err != nil {
			return err
		}
		if err := tx.Q().QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0)+1 FROM specs
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app`,
			sql.Named("app", app)).Scan(&v); err != nil {
			return err
		}
		sealed, err := tx.st.sealText(ctx, "specs", "raw_enc", tx.Org(), string(raw), app, v)
		if err != nil {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO specs(org_id,app,version,raw_enc,created_at)
			VALUES(@sg_org,@app,@version,@raw,@at)`,
			sql.Named("app", app), sql.Named("version", v), sql.Named("raw", sealed),
			sql.Named("at", time.Now().UnixNano()))
		return err
	})
	if err != nil {
		return 0, err
	}
	return v, nil
}

// LatestSpec returns the newest spec for an app.
func (sc *Scoped) LatestSpec(ctx context.Context, app string) ([]byte, int, error) {
	var raw atrest.Sealed
	var v int
	err := sc.Q().QueryRowContext(ctx, `SELECT raw_enc,version FROM specs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app
		ORDER BY version DESC LIMIT 1`, sql.Named("app", app)).Scan(&raw, &v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	b, err := sc.openSpec(ctx, app, v, raw)
	return b, v, err
}

// openSpec opens the raw_enc of version v of app's spec.
func (sc *Scoped) openSpec(ctx context.Context, app string, v int, raw atrest.Sealed) ([]byte, error) {
	s, err := sc.st.openText(ctx, "specs", "raw_enc", sc.Org(), raw, app, v)
	if err != nil {
		return nil, err
	}
	return []byte(s), nil
}

// Spec returns one version of an app's spec; ErrNotFound if there is none.
func (sc *Scoped) Spec(ctx context.Context, app string, version int) ([]byte, error) {
	var raw atrest.Sealed
	err := sc.Q().QueryRowContext(ctx, `SELECT raw_enc FROM specs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND version=@version`,
		sql.Named("app", app), sql.Named("version", version)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return sc.openSpec(ctx, app, version, raw)
}

// RewriteSpecs replaces every stored version of the handle's app app with
// fn's rewrite of it, in one transaction (the caller's, inside Tx). Each
// version keeps its number. An error from fn is returned and rolls the transaction back: on its own, no version changes;
// inside a caller's transaction, the caller must return the error (the
// versions rewritten before it stay written until then). An app with no
// stored version is left as it is; an app
// outside the handle's apps is ErrOutOfScope.
func (sc *Scoped) RewriteSpecs(ctx context.Context, app string, fn func(raw []byte) ([]byte, error)) error {
	if err := sc.checkApp(ctx, app); err != nil {
		return err
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		rows, err := tx.Q().QueryContext(ctx, `SELECT version, raw_enc FROM specs
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app
			ORDER BY version`, sql.Named("app", app))
		if err != nil {
			return err
		}
		type version struct {
			n   int
			raw atrest.Sealed
		}
		var vs []version
		for rows.Next() {
			var v version
			if err := rows.Scan(&v.n, &v.raw); err != nil {
				rows.Close()
				return err
			}
			vs = append(vs, v)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, v := range vs {
			old, err := tx.openSpec(ctx, app, v.n, v.raw)
			if err != nil {
				return err
			}
			raw, err := fn(old)
			if err != nil {
				return fmt.Errorf("store: rewrite spec version %d: %w", v.n, err)
			}
			sealed, err := tx.st.sealText(ctx, "specs", "raw_enc", tx.Org(), string(raw), app, v.n)
			if err != nil {
				return err
			}
			if _, err := tx.Q().ExecContext(ctx, `UPDATE specs SET raw_enc=@raw
				WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND version=@version`,
				sql.Named("raw", sealed), sql.Named("app", app), sql.Named("version", v.n)); err != nil {
				return err
			}
		}
		return nil
	})
}

// Override is a per-app value that takes precedence over the spec file.
type Override struct {
	Path, Value, Actor string
	At                 time.Time
	// Err is why the value can't be opened (IsUnreadable): Value is then "",
	// which is not the override's. Set again or reset, it is replaced.
	Err error
}

// PutOverride sets (or replaces) an override. It makes the app's apps row
// first, in the same transaction, as PutSpec does.
func (sc *Scoped) PutOverride(ctx context.Context, app, path, value, actor string) error {
	return sc.Tx(ctx, func(tx *Scoped) error {
		if _, err := tx.EnsureApp(ctx, app); err != nil {
			return err
		}
		sealed, err := tx.st.sealText(ctx, "overrides", "value_enc", tx.Org(), value, app, path)
		if err != nil {
			return err
		}
		at := time.Now().UnixNano()
		res, err := tx.Q().ExecContext(ctx, `UPDATE overrides SET value_enc=@value, actor=@actor, at=@at
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND path=@path`,
			sql.Named("value", sealed), sql.Named("actor", actor), sql.Named("at", at), sql.Named("app", app), sql.Named("path", path))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n > 0 {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO overrides(org_id,app,path,value_enc,actor,at) VALUES(@sg_org,@app,@path,@value,@actor,@at)`,
			sql.Named("app", app), sql.Named("path", path), sql.Named("value", sealed), sql.Named("actor", actor), sql.Named("at", at))
		return err
	})
}

// DeleteOverride removes an override; ErrNotFound if there is none.
func (sc *Scoped) DeleteOverride(ctx context.Context, app, path string) error {
	res, err := sc.Q().ExecContext(ctx, `DELETE FROM overrides
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND path=@path`,
		sql.Named("app", app), sql.Named("path", path))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Overrides lists an app's overrides ordered by path, damaged ones too
// (Override.Err).
func (sc *Scoped) Overrides(ctx context.Context, app string) ([]Override, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT path,value_enc,actor,at FROM overrides
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app ORDER BY path`,
		sql.Named("app", app))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Override
	for rows.Next() {
		var o Override
		var value atrest.Sealed
		var at int64
		if err := rows.Scan(&o.Path, &value, &o.Actor, &at); err != nil {
			return nil, err
		}
		if o.Value, err = sc.st.openText(ctx, "overrides", "value_enc", sc.Org(), value, app, o.Path); IsUnreadable(err) {
			o.Value, o.Err = "", err
		} else if err != nil {
			return nil, err
		}
		o.At = fromTS(at)
		out = append(out, o)
	}
	return out, rows.Err()
}

// Disk describes one filesystem on a node.
type Disk struct {
	Mount     string
	SizeBytes int64
	FreeBytes int64
}

// GPU describes one GPU on a node.
type GPU struct {
	Model    string
	MemoryMB int
}

// Node is a registered host.
type Node struct {
	ID, Name, Arch, Location, Availability string
	CPUs                                   int
	MemoryMB                               int
	Disks                                  []Disk
	GPUs                                   []GPU
	LastSeen                               time.Time
	// PublicKey (base64) and KeyID are the node's sealing key; empty for a
	// node that sent none. UpsertNode never writes them (SetNodeKey does).
	PublicKey, KeyID string
	// KeyHold is the key id (or NoKeyHold) whose approval the node awaits
	// from the organisation it was listed for (Nodes), "" when none;
	// GrantHeld says the hold came from the grant (HoldNodeGrant). Nodes
	// alone sets them.
	KeyHold   string
	GrantHeld bool
	// PlainHTTPAt is when the node was last found polling over plain HTTP
	// from another machine; zero when it uses TLS (SetNodePlainHTTP).
	PlainHTTPAt time.Time
}

// UpsertNode inserts or replaces a node of the box. It grants nothing
// (GrantNode does).
func (s *Store) UpsertNode(ctx context.Context, n Node) error {
	disks, err := json.Marshal(n.Disks)
	if err != nil {
		return err
	}
	gpus, err := json.Marshal(n.GPUs)
	if err != nil {
		return err
	}
	_, err = s.q.ExecContext(ctx, `INSERT INTO nodes(id,name,arch,location,availability,cpus,memory_mb,disks,gpus,last_seen)
		VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, arch=excluded.arch, location=excluded.location,
		availability=excluded.availability, cpus=excluded.cpus, memory_mb=excluded.memory_mb,
		disks=excluded.disks, gpus=excluded.gpus, last_seen=excluded.last_seen`,
		n.ID, n.Name, n.Arch, n.Location, n.Availability, n.CPUs, n.MemoryMB, string(disks), string(gpus), ts(n.LastSeen))
	return err
}

// SetNodeKey stores a node's public key and its id, and reports whether that
// changed what was stored and whether it replaced a different earlier key (a
// rotation). An empty key clears it. The node must exist.
func (s *Store) SetNodeKey(ctx context.Context, nodeID, publicKey, keyID string, at time.Time) (changed, rotated bool, err error) {
	old, _, err := s.NodeKey(ctx, nodeID)
	if err != nil {
		return false, false, err
	}
	if old == publicKey {
		return false, false, nil
	}
	if _, err := s.q.ExecContext(ctx, `UPDATE nodes SET public_key=?, key_id=?, key_at=? WHERE id=?`,
		publicKey, keyID, ts(at), nodeID); err != nil {
		return false, false, err
	}
	return true, old != "" && publicKey != "", nil
}

// NodeKey returns a node's public key and its id, both empty when it has
// none. A node that does not exist is ErrNotFound.
func (s *Store) NodeKey(ctx context.Context, nodeID string) (publicKey, keyID string, err error) {
	err = s.q.QueryRowContext(ctx, `SELECT public_key, key_id FROM nodes WHERE id=?`, nodeID).
		Scan(&publicKey, &keyID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return publicKey, keyID, err
}

// SetNodeRolling stores whether a node's agent can roll a container (it
// says so on its assignment poll), and reports whether that changed what was
// stored. A node that does not exist is ErrNotFound.
func (s *Store) SetNodeRolling(ctx context.Context, nodeID string, on bool) (changed bool, err error) {
	return s.setNodeFlag(ctx, "rolling", nodeID, on)
}

// NodeRolling reports whether a node's agent said it can roll a container.
// A node that does not exist is ErrNotFound.
func (s *Store) NodeRolling(ctx context.Context, nodeID string) (bool, error) {
	return s.nodeFlag(ctx, "rolling", nodeID)
}

// SetNodeRenames stores whether a node's agent can rename a running
// container (it says so on its assignment poll, rename=1), and reports
// whether that changed what was stored. A node that does not exist is
// ErrNotFound.
func (s *Store) SetNodeRenames(ctx context.Context, nodeID string, on bool) (changed bool, err error) {
	return s.setNodeFlag(ctx, "renames", nodeID, on)
}

// NodeRenames reports whether a node's agent said it can rename a running
// container. A node that does not exist is ErrNotFound.
func (s *Store) NodeRenames(ctx context.Context, nodeID string) (bool, error) {
	return s.nodeFlag(ctx, "renames", nodeID)
}

// SetNodeStats stores whether a node's agent measures its containers and
// sends the figures to VictoriaMetrics itself (stats=1 on its poll), and
// reports whether that changed what was stored. A node that does not exist
// is ErrNotFound.
func (s *Store) SetNodeStats(ctx context.Context, nodeID string, on bool) (changed bool, err error) {
	return s.setNodeFlag(ctx, "stats", nodeID, on)
}

// NodeStats reports whether a node's agent said it measures its containers.
// A node that does not exist is ErrNotFound.
func (s *Store) NodeStats(ctx context.Context, nodeID string) (bool, error) {
	return s.nodeFlag(ctx, "stats", nodeID)
}

// SetNodeVerify stores whether a node's agent runs the verifier, which
// checks the tokens of an allow list (verify=1 on its poll), and reports
// whether that changed what was stored. A node that does not exist is
// ErrNotFound.
func (s *Store) SetNodeVerify(ctx context.Context, nodeID string, on bool) (changed bool, err error) {
	return s.setNodeFlag(ctx, "verify", nodeID, on)
}

// NodeVerify reports whether a node's agent said it runs the verifier. A
// node that does not exist is ErrNotFound.
func (s *Store) NodeVerify(ctx context.Context, nodeID string) (bool, error) {
	return s.nodeFlag(ctx, "verify", nodeID)
}

// SetNodeTailnet records whether a node's agent said it can run the tailnet
// pair (tailnet=1 on its poll); changed reports whether the flag moved. A
// node that does not exist is ErrNotFound.
func (s *Store) SetNodeTailnet(ctx context.Context, nodeID string, on bool) (changed bool, err error) {
	return s.setNodeFlag(ctx, "tailnet", nodeID, on)
}

// NodeTailnet reports whether a node's agent said it can run the tailnet
// pair. A node that does not exist is ErrNotFound.
func (s *Store) NodeTailnet(ctx context.Context, nodeID string) (bool, error) {
	return s.nodeFlag(ctx, "tailnet", nodeID)
}

// TailnetJoin is what decides the ingress node's tailnet join and the
// pair's state volumes (migrations 0039 and 0040): every field is the
// server's own, none a node's text.
type TailnetJoin struct {
	// JoinedAt is the time (unix ns) the auth key the device joined with
	// was set (0: it has not joined the current control server); LostAt
	// since when it has said it needs a login again (0: it has not).
	JoinedAt, LostAt int64
	// Server is the hash of the control server it last joined ("" none).
	Server string
	// KeyGen is the first generation of the node's assignment that carried
	// the auth key set at KeyGenAt, for the current control server (0:
	// none yet).
	KeyGen, KeyGenAt int64
	// States are the pair's state volumes the node was composed with.
	States []string
	// StatesUnreadable: the record of States can't be read (States is
	// nil). An update keeps the record as it is while this stays set;
	// clearing it writes States.
	StatesUnreadable bool
	// RemovalDue: the join's composition without the key is to be audited
	// once the node applied it.
	RemovalDue bool
}

// NodeTailnetJoin is node nodeID's TailnetJoin. A node that does not
// exist is ErrNotFound.
func (s *Store) NodeTailnetJoin(ctx context.Context, nodeID string) (TailnetJoin, error) {
	var j TailnetJoin
	var states string
	var due int
	err := s.q.QueryRowContext(ctx, `SELECT tailnet_joined_at, tailnet_lost_at, tailnet_server, tailnet_key_gen, tailnet_key_gen_at, tailnet_states, tailnet_removal_due
		FROM nodes WHERE id=?`, nodeID).Scan(&j.JoinedAt, &j.LostAt, &j.Server, &j.KeyGen, &j.KeyGenAt, &states, &due)
	if errors.Is(err, sql.ErrNoRows) {
		return TailnetJoin{}, ErrNotFound
	}
	if err != nil {
		return TailnetJoin{}, err
	}
	if states != "" {
		if json.Unmarshal([]byte(states), &j.States) != nil {
			j.States, j.StatesUnreadable = nil, true
		}
	}
	j.RemovalDue = due != 0
	return j, nil
}

// UpdateNodeTailnetJoin changes node nodeID's TailnetJoin by fn, in one
// transaction; changed reports whether fn changed it. A node that does
// not exist is ErrNotFound.
func (s *Store) UpdateNodeTailnetJoin(ctx context.Context, nodeID string, fn func(*TailnetJoin)) (changed bool, err error) {
	err = s.Tx(ctx, func(tx *Store) error {
		j, err := tx.NodeTailnetJoin(ctx, nodeID)
		if err != nil {
			return err
		}
		was, _ := json.Marshal(j)
		fn(&j)
		now, _ := json.Marshal(j)
		if string(was) == string(now) {
			return nil
		}
		changed = true
		if j.StatesUnreadable {
			_, err = tx.q.ExecContext(ctx, `UPDATE nodes SET tailnet_joined_at=?, tailnet_lost_at=?, tailnet_server=?, tailnet_key_gen=?, tailnet_key_gen_at=?,
				tailnet_removal_due=? WHERE id=?`, j.JoinedAt, j.LostAt, j.Server, j.KeyGen, j.KeyGenAt, boolInt(j.RemovalDue), nodeID)
			return err
		}
		states := ""
		if len(j.States) > 0 {
			b, err := json.Marshal(j.States)
			if err != nil {
				return err
			}
			states = string(b)
		}
		due := 0
		if j.RemovalDue {
			due = 1
		}
		_, err = tx.q.ExecContext(ctx, `UPDATE nodes SET tailnet_joined_at=?, tailnet_lost_at=?, tailnet_server=?, tailnet_key_gen=?, tailnet_key_gen_at=?,
			tailnet_states=?, tailnet_removal_due=? WHERE id=?`, j.JoinedAt, j.LostAt, j.Server, j.KeyGen, j.KeyGenAt, states, due, nodeID)
		return err
	})
	return changed, err
}

// MarkRecomposeDue records that a change to node nodeID committed and could
// not be composed into its assignment: its next poll composes it. Each mark
// counts up, so ClearRecomposeDue clears only the marks a recompose began
// after. A node that does not exist is ErrNotFound.
func (s *Store) MarkRecomposeDue(ctx context.Context, nodeID string) error {
	res, err := s.q.ExecContext(ctx, `UPDATE nodes SET recompose_due=recompose_due+1 WHERE id=?`, nodeID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		if err == nil {
			err = ErrNotFound
		}
		return err
	}
	return nil
}

// RecomposeDue is node nodeID's count of marks (MarkRecomposeDue) since it
// was last cleared: 0 when nothing is due. A node that does not exist is
// ErrNotFound.
func (s *Store) RecomposeDue(ctx context.Context, nodeID string) (int64, error) {
	var n int64
	err := s.q.QueryRowContext(ctx, `SELECT recompose_due FROM nodes WHERE id=?`, nodeID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return n, err
}

// ClearRecomposeDue clears node nodeID's marks once a recompose that began
// when there were seen of them (RecomposeDue) succeeded. A mark made since
// keeps the node due.
func (s *Store) ClearRecomposeDue(ctx context.Context, nodeID string, seen int64) error {
	_, err := s.q.ExecContext(ctx, `UPDATE nodes SET recompose_due=0 WHERE id=? AND recompose_due=?`, nodeID, seen)
	return err
}

// nodeFlagQueries are, by flag column, its read and its conditional write.
var nodeFlagQueries = map[string][2]string{
	"rolling": {`SELECT rolling FROM nodes WHERE id=?`, `UPDATE nodes SET rolling=? WHERE id=? AND rolling<>?`},
	"renames": {`SELECT renames FROM nodes WHERE id=?`, `UPDATE nodes SET renames=? WHERE id=? AND renames<>?`},
	"stats":   {`SELECT stats FROM nodes WHERE id=?`, `UPDATE nodes SET stats=? WHERE id=? AND stats<>?`},
	"verify":  {`SELECT verify FROM nodes WHERE id=?`, `UPDATE nodes SET verify=? WHERE id=? AND verify<>?`},
	"tailnet": {`SELECT tailnet FROM nodes WHERE id=?`, `UPDATE nodes SET tailnet=? WHERE id=? AND tailnet<>?`},
}

// nodeFlag reads a node's flag column col (rolling, renames, stats, verify
// or tailnet).
func (s *Store) nodeFlag(ctx context.Context, col, nodeID string) (bool, error) {
	var v int
	qs, ok := nodeFlagQueries[col]
	if !ok {
		return false, fmt.Errorf("store: no node flag %q", col)
	}
	q := qs[0]
	err := s.q.QueryRowContext(ctx, q, nodeID).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	return v != 0, err
}

// setNodeFlag sets a node's flag column col (rolling or renames) to on.
func (s *Store) setNodeFlag(ctx context.Context, col, nodeID string, on bool) (bool, error) {
	// Read first, so a poll that changes nothing writes nothing.
	cur, err := s.nodeFlag(ctx, col, nodeID)
	if err != nil || cur == on {
		return false, err
	}
	v := 0
	if on {
		v = 1
	}
	// One conditional statement, so two polls at once cannot both see a
	// change.
	res, err := s.q.ExecContext(ctx, nodeFlagQueries[col][1], v, nodeID, v)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

const nodeCols = `n.id,n.name,n.arch,n.location,n.availability,n.cpus,n.memory_mb,n.disks,n.gpus,n.last_seen,n.public_key,n.key_id,n.plain_http_at`

// Nodes lists the nodes granted to org, ordered by name (then id).
func (s *Store) Nodes(ctx context.Context, org string) ([]Node, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT `+nodeCols+`, g.key_hold, g.grant_hold FROM nodes n
		JOIN node_grants g ON g.node_id=n.id AND g.org_id=? ORDER BY n.name, n.id`, org)
	return scanNodesWith(rows, err, func(n *Node) []any { return []any{&n.KeyHold, &n.GrantHeld} })
}

// AllNodes lists every node of the box, ordered by name (then id).
func (s *Store) AllNodes(ctx context.Context) ([]Node, error) {
	return scanNodes(s.q.QueryContext(ctx, `SELECT `+nodeCols+` FROM nodes n ORDER BY n.name, n.id`))
}

func scanNodes(rows *sql.Rows, err error) ([]Node, error) {
	return scanNodesWith(rows, err, nil)
}

// scanNodesWith is scanNodes of rows with the columns extra gives after
// nodeCols.
func scanNodesWith(rows *sql.Rows, err error, extra func(*Node) []any) ([]Node, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		var disks, gpus string
		var seen, plain int64
		dst := []any{&n.ID, &n.Name, &n.Arch, &n.Location, &n.Availability, &n.CPUs, &n.MemoryMB, &disks, &gpus, &seen, &n.PublicKey, &n.KeyID, &plain}
		if extra != nil {
			dst = append(dst, extra(&n)...)
		}
		if err := rows.Scan(dst...); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(disks), &n.Disks); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(gpus), &n.GPUs); err != nil {
			return nil, err
		}
		n.LastSeen, n.PlainHTTPAt = fromTS(seen), fromTS(plain)
		out = append(out, n)
	}
	return out, rows.Err()
}

// PutAssignment stores a node's assignment and returns its new generation,
// which strictly increases per node.
func (s *Store) PutAssignment(ctx context.Context, nodeID string, a []byte) (int64, error) {
	var g int64
	err := s.Tx(ctx, func(tx *Store) error {
		body, err := tx.sealText(ctx, "assignments", "body_enc", "", string(a), nodeID)
		if err != nil {
			return err
		}
		return tx.q.QueryRowContext(ctx, `INSERT INTO assignments(node_id,generation,body_enc) VALUES(?,1,?)
			ON CONFLICT(node_id) DO UPDATE SET generation=generation+1, body_enc=excluded.body_enc
			RETURNING generation`, nodeID, body).Scan(&g)
	})
	if err != nil {
		return 0, err
	}
	return g, nil
}

// RaiseGeneration lifts a node's generation counter to gen when it is lower,
// leaving the stored assignment body unchanged (a node without one gets an
// empty body "{}"). It returns the previous generation (0 if none) and
// whether it raised it. It is for a control plane that lost state (restored
// from an older backup) meeting an agent that applied a higher generation,
// so the next PutAssignment hands out a generation the agent accepts.
func (s *Store) RaiseGeneration(ctx context.Context, nodeID string, gen int64) (int64, bool, error) {
	var old int64
	raised := false
	err := s.Tx(ctx, func(tx *Store) error {
		err := tx.q.QueryRowContext(ctx, `SELECT generation FROM assignments WHERE node_id=?`, nodeID).Scan(&old)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if gen <= old {
			return nil
		}
		empty, err := tx.sealText(ctx, "assignments", "body_enc", "", "{}", nodeID)
		if err != nil {
			return err
		}
		raised = true
		_, err = tx.q.ExecContext(ctx, `INSERT INTO assignments(node_id,generation,body_enc) VALUES(?,?,?)
			ON CONFLICT(node_id) DO UPDATE SET generation=excluded.generation`, nodeID, gen, empty)
		return err
	})
	if err != nil {
		return 0, false, err
	}
	return old, raised, nil
}

// Assignment returns a node's current assignment and generation.
func (s *Store) Assignment(ctx context.Context, nodeID string) ([]byte, int64, error) {
	var body atrest.Sealed
	var g int64
	err := s.q.QueryRowContext(ctx, `SELECT body_enc,generation FROM assignments WHERE node_id=?`, nodeID).Scan(&body, &g)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	b, err := s.openText(ctx, "assignments", "body_enc", "", body, nodeID)
	if err != nil {
		return nil, 0, err
	}
	return []byte(b), g, nil
}

// Deployment records one rollout of an app. State is "pending", "running",
// "done" or "failed".
type Deployment struct {
	ID, OrgID, App string
	SpecVersion    int
	Images         map[string]string
	State          string
	Error          string
	Actor          string
	// Commit is the git commit the deployment came from ("" if unknown).
	Commit     string
	StartedAt  time.Time
	FinishedAt time.Time
	// Warnings are what the deploy could not do outside the machines.
	Warnings []string
	// Digests are what each service's or resource's image was when a node
	// had it for this deployment: name -> "<reference>@<digest>"
	// (NoteDeploymentDigest). PutDeployment never writes them.
	Digests map[string]string
}

// PutDeployment inserts or updates a deployment keyed by its ID in the
// handle's organisation. d.OrgID, when set, must be the handle's; an
// existing deployment keeps its app.
func (sc *Scoped) PutDeployment(ctx context.Context, d Deployment) error {
	if d.OrgID != "" && d.OrgID != sc.Org() {
		return fmt.Errorf("%w: a deployment of another organisation", ErrOutOfScope)
	}
	images, err := json.Marshal(d.Images)
	if err != nil {
		return err
	}
	warnings, err := marshalWarnings(d.Warnings)
	if err != nil {
		return err
	}
	args := []any{sql.Named("id", d.ID), sql.Named("app", d.App), sql.Named("spec_version", d.SpecVersion),
		sql.Named("images", string(images)), sql.Named("state", d.State), sql.Named("actor", d.Actor),
		sql.Named("started_at", ts(d.StartedAt)), sql.Named("finished_at", ts(d.FinishedAt)),
		sql.Named("commit_sha", d.Commit)}
	return sc.Tx(ctx, func(tx *Scoped) error {
		errText, err := tx.st.sealText(ctx, "deployments", "error_enc", tx.Org(), d.Error, d.ID)
		if err != nil {
			return err
		}
		warned, err := tx.st.sealText(ctx, "deployments", "warnings_enc", tx.Org(), warnings, d.ID)
		if err != nil {
			return err
		}
		args := append(args, sql.Named("error", errText), sql.Named("warnings", warned))
		res, err := tx.Q().ExecContext(ctx, `UPDATE deployments SET spec_version=@spec_version, images=@images, state=@state,
			error_enc=CASE WHEN @keep_error THEN error_enc ELSE @error END, actor=@actor, started_at=@started_at, finished_at=@finished_at,
			warnings_enc=CASE WHEN @keep_warnings THEN warnings_enc ELSE @warnings END, commit_sha=@commit_sha
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND id=@id AND app=@app`,
			append(args, sql.Named("keep_error", d.Error == Unreadable), sql.Named("keep_warnings", slices.Equal(d.Warnings, []string{Unreadable})))...)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n > 0 {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO deployments(org_id,id,app,spec_version,images,state,error_enc,actor,started_at,finished_at,warnings_enc,commit_sha)
			VALUES(@sg_org,@id,@app,@spec_version,@images,@state,@error,@actor,@started_at,@finished_at,@warnings,@commit_sha)`, args...)
		return err
	})
}

// SetDeploymentWarnings records a deployment's warnings and nothing else.
func (sc *Scoped) SetDeploymentWarnings(ctx context.Context, id string, warnings []string) error {
	w, err := marshalWarnings(warnings)
	if err != nil {
		return err
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		sealed, err := tx.st.sealText(ctx, "deployments", "warnings_enc", tx.Org(), w, id)
		if err != nil {
			return err
		}
		return found(tx.Q().ExecContext(ctx, `UPDATE deployments SET warnings_enc=@warnings
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND id=@id`,
			sql.Named("warnings", sealed), sql.Named("id", id)))
	})
}

// AddDeploymentWarnings appends more to deployment id's warnings, in one
// transaction with the read of those already there: two writers (the deploy
// itself, and a node's report of its images) each keep the other's. A
// deployment whose warnings can't be opened is left as it is (nothing is
// written over a value the right key may still open); one that is not there
// is ErrNotFound.
func (sc *Scoped) AddDeploymentWarnings(ctx context.Context, id string, more []string) error {
	if len(more) == 0 {
		return nil
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		d, err := tx.Deployment(ctx, id)
		if err != nil {
			return err
		}
		if slices.Equal(d.Warnings, []string{Unreadable}) {
			return nil
		}
		return tx.SetDeploymentWarnings(ctx, id, append(slices.Clone(d.Warnings), more...))
	})
}

// NoteDeploymentDigest records that, for deployment id of app, the image of
// name (a service or a resource) was image, "<reference>@<digest>", unless
// one is recorded for name already. It reports whether it recorded it; a
// deployment that is not there records nothing.
func (sc *Scoped) NoteDeploymentDigest(ctx context.Context, app, id, name, image string) (bool, error) {
	res, err := sc.Q().ExecContext(ctx, `UPDATE deployments SET digests=json_set(digests, '$.' || json_quote(@name), @image)
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND id=@id
		AND json_type(digests, '$.' || json_quote(@name)) IS NULL`,
		sql.Named("app", app), sql.Named("id", id), sql.Named("name", name), sql.Named("image", image))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func marshalWarnings(w []string) (string, error) {
	if w == nil {
		w = []string{}
	}
	b, err := json.Marshal(w)
	return string(b), err
}

const deploymentCols = `id,org_id,app,spec_version,images,state,error_enc,actor,started_at,finished_at,warnings_enc,commit_sha,digests`

type rowScanner interface{ Scan(dest ...any) error }

func (s *Store) scanDeployment(ctx context.Context, r rowScanner) (Deployment, error) {
	var d Deployment
	var images, digests string
	var errText, warned atrest.Sealed
	var st, fin int64
	if err := r.Scan(&d.ID, &d.OrgID, &d.App, &d.SpecVersion, &images, &d.State, &errText, &d.Actor, &st, &fin, &warned, &d.Commit, &digests); err != nil {
		return d, err
	}
	var err error
	if d.Error, _, err = s.openRecord(ctx, "deployments", "error_enc", d.OrgID, errText, d.ID); err != nil {
		return d, err
	}
	warnings, ok, err := s.openRecord(ctx, "deployments", "warnings_enc", d.OrgID, warned, d.ID)
	if err != nil {
		return d, err
	}
	if !ok {
		warnings = `["` + Unreadable + `"]`
	}
	if err := json.Unmarshal([]byte(images), &d.Images); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(warnings), &d.Warnings); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(digests), &d.Digests); err != nil {
		return d, err
	}
	if len(d.Digests) == 0 {
		d.Digests = nil
	}
	if len(d.Warnings) == 0 {
		d.Warnings = nil
	}
	d.StartedAt, d.FinishedAt = fromTS(st), fromTS(fin)
	return d, nil
}

// Deployment returns one deployment by id; ErrNotFound if there is none.
func (sc *Scoped) Deployment(ctx context.Context, id string) (Deployment, error) {
	d, err := sc.st.scanDeployment(ctx, sc.Q().QueryRowContext(ctx, `SELECT `+deploymentCols+` FROM deployments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND id=@id`, sql.Named("id", id)))
	if errors.Is(err, sql.ErrNoRows) {
		return Deployment{}, ErrNotFound
	}
	return d, err
}

// Deployments lists an app's deployments, newest first.
func (sc *Scoped) Deployments(ctx context.Context, app string) ([]Deployment, error) {
	return sc.DeploymentsLimit(ctx, app, 0)
}

// DeploymentsLimit lists at most limit of an app's deployments, newest
// first; limit 0 lists them all.
func (sc *Scoped) DeploymentsLimit(ctx context.Context, app string, limit int) ([]Deployment, error) {
	if limit <= 0 {
		limit = -1
	}
	rows, err := sc.Q().QueryContext(ctx, `SELECT `+deploymentCols+` FROM deployments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app
		ORDER BY started_at DESC, id DESC LIMIT @limit`, sql.Named("app", app), sql.Named("limit", limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Deployment
	for rows.Next() {
		d, err := sc.st.scanDeployment(ctx, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
