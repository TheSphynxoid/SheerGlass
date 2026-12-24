package store

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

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
//
// Root calls it (a rollback), on files of the server's user. The database and
// its WAL must be regular files with one name, and its shared memory too (or
// absent); none is followed if a link. Each is held open from its check
// (pinned). SQLite opens the database without creating it, and the fold is
// made only on the connection that was checked, once these hold through its
// descriptors: SQLite's database is the pinned file, under path's own name
// (so the WAL and shared memory it derives are the ones checked), and the WAL
// and shared memory it opened are the pinned ones (or, for shared memory it
// made, a new file), each with one name. Until then the connection makes no
// checkpoint when it closes, so a refused file is not written by the fold.
func FoldWAL(ctx context.Context, path string) error {
	fail := func(err error) error {
		return fmt.Errorf("store: move the WAL into the database: %w; nothing was folded", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	pin, err := pinPlain(abs)
	if err != nil {
		return fail(err)
	}
	defer pin.Close()
	wal, err := pinPlain(abs + "-wal")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fail(err)
	}
	defer wal.Close()
	if wal.size == 0 {
		return nil
	}
	shm, err := pinPlain(abs + "-shm")
	if errors.Is(err, os.ErrNotExist) {
		shm = nil
	} else if err != nil {
		return fail(err)
	} else {
		defer shm.Close()
	}
	// The name SQLite gives the database: path with its folder's links
	// resolved, and none at its own name.
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return fail(err)
	}
	name := filepath.Join(dir, filepath.Base(abs))
	if foldHook != nil {
		foldHook()
	}
	db, err := openToFold(abs)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := pin.openedBy(c, name); err != nil {
		return fail(err)
	}
	// SQLite opens the WAL and its shared memory with the first read.
	var v int
	if err := c.QueryRowContext(ctx, `PRAGMA schema_version`).Scan(&v); err != nil {
		return fail(err)
	}
	if err := sidecarsOpened(name, wal, shm); err != nil {
		return fail(err)
	}
	if err := checkpointsOnClose(c, true); err != nil {
		return fail(err)
	}
	var busy, pages, moved int
	if err := c.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &pages, &moved); err != nil {
		return fmt.Errorf("store: move the WAL into the database: %w", err)
	}
	if busy != 0 {
		return errors.New("store: move the WAL into the database: something else is using the database, so its WAL can't be emptied")
	}
	return nil
}

// foldHook, when set (tests), runs after FoldWAL checked the files and before
// SQLite opens the database.
var foldHook func()

// openToFold opens the database at path read-write, never creating it, and
// sets nothing that writes to it (no journal mode): only FoldWAL's checkpoint
// does, once the file is known.
func openToFold(path string) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := useTempDir(abs); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(abs), "/")}
	q := url.Values{}
	q.Add("mode", "rw")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	return sql.Open(driverName, u.String())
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

// carriedTables are the tables of the audit log, and the keys its entries are
// sealed with, that a rollback carries from the newer database into the older.
var carriedTables = []string{"audit", "audit_epochs", "audit_heads", "data_keys"}

// ErrNotCarried is a carry-over that can't be done: the tables differ between
// the two databases, or one lacks them. Nothing was changed.
var ErrNotCarried = errors.New("store: the audit log's tables differ between the two databases")

// Carried says what CarryAuditOver did.
type Carried struct {
	Entries, Was int64 // the entries now, and before
	Keys         int   // data keys added
	// Resealed is the values sealed again with the database's own active key,
	// because their key's organisation and purpose had one already.
	Resealed int
}

// CarryAuditOver makes the audit log of the database at to, which nothing else
// uses, the one of the database at from, which is only read and whose WAL is
// folded: its entries, periods and signed heads, and the data keys that to
// lacks. A key whose organisation and purpose have an active key in to is
// not kept: the values sealed with it are sealed again with that key, opened
// with master, so nothing looks like a rotation that nobody ran. So a
// rollback between two releases that both sign never puts the log back, and
// the signing key still fits. Entries that tell of what to doesn't have stay:
// they did happen.
//
// It is one transaction, and only when both databases have these tables word
// for word alike, with the same indexes and nothing else on them
// (ErrNotCarried); otherwise nothing changes.
func CarryAuditOver(ctx context.Context, from, to string, master []byte) (Carried, error) {
	var out Carried
	ring, err := newKeyring(Options{Master: master})
	if err != nil {
		return out, err
	}
	if from, err = resolvePath(from); err != nil {
		return out, err
	}
	if to, err = resolvePath(to); err != nil {
		return out, err
	}
	for _, p := range []string{from, to} {
		if fi, err := os.Lstat(p); err != nil {
			return out, err
		} else if !fi.Mode().IsRegular() {
			return out, fmt.Errorf("store: %s is not a regular file", p)
		}
	}
	db, err := openDB(to)
	if err != nil {
		return out, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	c, err := db.Conn(ctx)
	if err != nil {
		return out, err
	}
	defer c.Close()
	u := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(from), "/"), RawQuery: "mode=ro"}
	if _, err := c.ExecContext(ctx, `ATTACH DATABASE ? AS newer`, u.String()); err != nil {
		return out, fmt.Errorf("store: open %s: %w", from, err)
	}
	defer c.ExecContext(context.WithoutCancel(ctx), `DETACH DATABASE newer`)
	outline := func(schema string) (string, error) {
		rows, err := c.QueryContext(ctx, `SELECT type, name, tbl_name, coalesce(sql,'') FROM `+schema+`.sqlite_master
			WHERE tbl_name IN (SELECT value FROM json_each(?)) ORDER BY type, name`, carriedJSON())
		if err != nil {
			return "", err
		}
		defer rows.Close()
		var b strings.Builder
		tables := 0
		for rows.Next() {
			var typ, name, tbl, sql string
			if err := rows.Scan(&typ, &name, &tbl, &sql); err != nil {
				return "", err
			}
			if typ == "table" {
				tables++
			}
			fmt.Fprintf(&b, "%s\x00%s\x00%s\x00%s\n", typ, name, tbl, sql)
		}
		if err := rows.Err(); err != nil {
			return "", err
		}
		if tables != len(carriedTables) {
			return "", fmt.Errorf("%w: the %s database lacks some of them", ErrNotCarried, schema)
		}
		return b.String(), nil
	}
	mine, err := outline("main")
	if err != nil {
		return out, err
	}
	theirs, err := outline("newer")
	if err != nil {
		return out, err
	}
	if mine != theirs {
		return out, ErrNotCarried
	}
	tx, err := c.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.audit`).Scan(&out.Was); err != nil {
		return out, err
	}
	for _, q := range []string{
		`DELETE FROM main.audit_heads`, `DELETE FROM main.audit_epochs`, `DELETE FROM main.audit`,
		`INSERT INTO main.audit SELECT * FROM newer.audit`,
		`INSERT INTO main.audit_epochs SELECT * FROM newer.audit_epochs`,
		`INSERT INTO main.audit_heads SELECT * FROM newer.audit_heads`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return out, fmt.Errorf("store: carry the audit log over: %w", err)
		}
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO main.data_keys(id, org_id, purpose, wrapped, active, created_at)
		SELECT n.id, n.org_id, n.purpose, n.wrapped,
			CASE WHEN EXISTS (SELECT 1 FROM main.data_keys m WHERE m.org_id=n.org_id AND m.purpose=n.purpose AND m.active=1) THEN 0 ELSE n.active END,
			n.created_at
		FROM newer.data_keys n WHERE n.id NOT IN (SELECT id FROM main.data_keys) ORDER BY n.active, n.id`)
	if err != nil {
		return out, fmt.Errorf("store: carry the data keys over: %w", err)
	}
	keys, _ := res.RowsAffected()
	out.Keys = int(keys)
	if out.Resealed, err = foldCarriedKeys(ctx, &Store{q: tx, tx: true, ring: ring}); err != nil {
		return out, fmt.Errorf("store: seal the carried entries with the database's own keys: %w", err)
	}
	// What was read is what was written: every table whole.
	for _, t := range carriedTables[:3] {
		var differ int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM main.`+t+`) != (SELECT count(*) FROM newer.`+t+`)`).Scan(&differ); err != nil {
			return out, err
		}
		if differ != 0 {
			return out, fmt.Errorf("store: carry the audit log over: %s differs from the newer database's", t)
		}
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM main.audit`).Scan(&out.Entries); err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	if _, err := c.ExecContext(ctx, `DETACH DATABASE newer`); err != nil {
		return out, err
	}
	var busy, pages, moved int
	if err := c.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &pages, &moved); err != nil {
		return out, err
	}
	return out, nil
}

func carriedJSON() string {
	b, _ := json.Marshal(carriedTables)
	return string(b)
}

// AuditLogEnds is the newest entry of each organisation's audit log in the
// database at path, which nothing writes: a rollback's or a restore's record of
// what it took away. A database of any release since the audit log is read
// alike. With alone (nothing has it open, and its WAL, if any, is folded or
// none) it is read as immutable, so no file is made beside it.
func AuditLogEnds(ctx context.Context, path string, alone bool) (map[string]int64, error) {
	path, err := resolvePath(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	db, err := openReadOnly(path, alone)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT org_id, max(seq) FROM audit WHERE typeof(seq)='integer' GROUP BY org_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var org string
		var seq int64
		if err := rows.Scan(&org, &seq); err != nil {
			return nil, err
		}
		out[org] = seq
	}
	return out, rows.Err()
}

// foldCarriedKeys seals the audit log's values that name a key that came in
// inactive (CarryAuditOver) with their organisation's active key, and deletes
// each such key once no value names it. A value that doesn't open keeps its
// key.
func foldCarriedKeys(ctx context.Context, tx *Store) (int, error) {
	// A hash key isn't folded: what it made is hashes, which name it.
	rows, err := tx.q.QueryContext(ctx, `SELECT id FROM main.data_keys WHERE active=0 AND purpose<>? AND id IN (SELECT id FROM newer.data_keys)
		AND id NOT IN (SELECT id FROM newer.data_keys WHERE active=0)`, purposeHash)
	if err != nil {
		return 0, err
	}
	var ids []atrest.KeyID
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return 0, err
		}
		id, err := atrest.ParseKeyID(raw)
		if err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Close(), rows.Err()); err != nil || len(ids) == 0 {
		return 0, err
	}
	done := 0
	for _, c := range SealedColumns {
		if c.Table != "audit" {
			continue
		}
		after := int64(0)
		for {
			rs, err := tx.columnRows(ctx, c, ids, after, 1000)
			if err != nil {
				return done, fmt.Errorf("%s.%s: %w", c.Table, c.New, err)
			}
			if len(rs) == 0 {
				break
			}
			for _, r := range rs {
				after = r.rowid
				ok, err := tx.resealOne(ctx, c, r)
				if err != nil {
					return done, err
				}
				if ok {
					done++
				}
			}
		}
	}
	for _, id := range ids {
		left := false
		for _, c := range SealedColumns {
			if c.Table != "audit" {
				continue
			}
			rs, err := tx.columnRows(ctx, c, []atrest.KeyID{id}, 0, 1)
			if err != nil {
				return done, err
			}
			left = left || len(rs) > 0
		}
		if !left {
			if _, err := tx.q.ExecContext(ctx, `DELETE FROM main.data_keys WHERE id=?`, id.String()); err != nil {
				return done, err
			}
		}
	}
	return done, nil
}
