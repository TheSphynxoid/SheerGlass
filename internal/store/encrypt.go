package store

import (
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// encryptMigration is 0024_encrypted_at_rest.sql: from it on, a database has
// data_keys.
const encryptMigration = 24

// encryptAtRest is migration 0024's Go step. It makes the keys, seals every
// value of SealedColumns' old columns into the new ones, then opens each with
// keys read back from the database and compares it with the old value. The
// SQL after it drops the old columns. Any value that can't be read, opened or
// compared stops it, and the whole migration is undone.
//
// Text from before v0.18.0 (oldTextTimes) goes through o.OldText first: it may
// quote Docker, and encrypting it hides it from no member who reads it.
func encryptAtRest(ctx context.Context, tx *sql.Tx, o Options) error {
	ring, err := newKeyring(o)
	if err != nil {
		return err
	}
	e := &encrypter{tx: tx, st: &Store{q: tx, tx: true, ring: ring}, active: map[string]atrest.Key{}, progress: o.Progress}
	var rows int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM at_rest`).Scan(&rows); err != nil {
		return err
	}
	if rows != 1 {
		return errors.New("the time migration 0023 was applied is not recorded")
	}
	if err := tx.QueryRowContext(ctx, `SELECT old_text_before FROM at_rest`).Scan(&e.oldBefore); err != nil {
		return err
	}
	e.oldText, e.allOld = o.OldText, o.allOld
	if err := e.makeKeys(ctx, o); err != nil {
		return err
	}
	tables := sealedTables()
	for _, t := range tables {
		var n int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+t.name).Scan(&n); err != nil {
			return err
		}
		e.total += n
	}
	e.progress("migrating", 0, e.total)
	for _, t := range tables {
		if err := e.sealTable(ctx, t); err != nil {
			return fmt.Errorf("encrypt %s: %w", t.name, err)
		}
	}
	// A second keyring: the check opens the keys as they were stored.
	if e.st.ring, err = newKeyring(o); err != nil {
		return err
	}
	if err := e.convertHashes(ctx); err != nil {
		return fmt.Errorf("key the stored hashes: %w", err)
	}
	e.done = 0
	e.progress("checking", 0, e.total)
	for _, t := range tables {
		if err := e.checkTable(ctx, t); err != nil {
			return fmt.Errorf("check %s: %w", t.name, err)
		}
	}
	// Unsalted hashes would let anyone with the file test a guess of an
	// entry. old_hashes_enc holds them now.
	_, err = tx.ExecContext(ctx, `UPDATE audit SET hash='', prev_hash=''`)
	return err
}

// encrypter is encryptAtRest's work on one database.
type encrypter struct {
	tx          *sql.Tx
	st          *Store                 // bound to tx
	vault       map[string]cipher.AEAD // an organisation's old vault key
	active      map[string]atrest.Key  // the new keys, by purpose and organisation
	progress    func(phase string, done, total int64)
	done, total int64

	// oldText rewrites what was written before oldBefore, or with allOld
	// everything; nil keeps it.
	oldText   func(table, column, text string) string
	oldBefore int64
	allOld    bool
	rewritten map[[sha256.Size]byte]keptText // what oldText gave, by what it got
}

// keptText is what is left of an old text; same: all of it.
type keptText struct {
	text string
	same bool
}

// rewrite is oldText, once for equal texts of a column and not again in the
// check: it can take some milliseconds, and the server waits for it.
func (e *encrypter) rewrite(table, column string, old []byte) []byte {
	key := sha256.Sum256([]byte(table + "\x00" + column + "\x00" + string(old)))
	k, ok := e.rewritten[key]
	if !ok {
		k.text = e.oldText(table, column, string(old))
		if k.same = k.text == string(old); k.same {
			k.text = "" // a run's output is not held in memory
		}
		if e.rewritten == nil {
			e.rewritten = map[[sha256.Size]byte]keptText{}
		}
		e.rewritten[key] = k
	}
	if k.same {
		return old
	}
	return []byte(k.text)
}

// oldTextTimes is when a row's text was written, in each table that has text
// from before v0.18.0 to rewrite.
var oldTextTimes = map[string]string{
	"node_reports": `at`,
	"deployments":  `CASE WHEN finished_at>0 THEN finished_at ELSE started_at END`,
	"runs":         `CASE WHEN finished_at>0 THEN finished_at ELSE created_at END`,
	"backup_runs":  `at`,
	"imports":      `CASE WHEN done_at>0 THEN done_at ELSE created_at END`,
}

// makeKeys stores the keys: the hash key first, whose master key wraps the
// others, the box's, each organisation's vault key, kept under a new id, and a
// records key for each organisation.
func (e *encrypter) makeKeys(ctx context.Context, o Options) error {
	old, err := oldVaultKeys(ctx, e.tx, o)
	if err != nil {
		return err
	}
	for _, purpose := range []string{purposeHash, purposeBox} {
		k, err := e.st.addKey(ctx, "", purpose)
		if err != nil {
			return err
		}
		e.active[purpose+"/"] = k
	}
	e.vault = map[string]cipher.AEAD{}
	for _, k := range old {
		if e.vault[k.org], err = newGCM(k.secret); err != nil {
			return err
		}
		nk, err := e.st.putKey(ctx, k.org, purposeVault, k.secret, k.at)
		clear(k.secret)
		if err != nil {
			return err
		}
		e.active[purposeVault+"/"+k.org] = nk
	}
	rows, err := e.tx.QueryContext(ctx, `SELECT id FROM orgs ORDER BY id`)
	if err != nil {
		return err
	}
	orgs, err := scanColumn[string](rows)
	if err != nil {
		return err
	}
	for _, org := range orgs {
		if _, err := e.key(ctx, org, purposeRecords); err != nil {
			return err
		}
	}
	return nil
}

// key is the active key of org and purpose. A records key is made at an
// organisation's first row: a deleted one still has its audit log.
func (e *encrypter) key(ctx context.Context, org, purpose string) (atrest.Key, error) {
	name := purpose + "/" + org
	if k, ok := e.active[name]; ok {
		return k, nil
	}
	if purpose != purposeRecords || org == "" {
		return atrest.Key{}, fmt.Errorf("%s is missing from the database", keyName(org, purpose))
	}
	k, err := e.st.addKey(ctx, org, purpose)
	if err == nil {
		e.active[name] = k
	}
	return k, err
}

// sealedTable is a table's sealed columns that have an old value.
type sealedTable struct {
	name string
	org  string // an expression: the organisation's column, or ''
	at   string // an expression: when its text was written (oldTextTimes), or 0
	row  []string
	cols []sealedSource
}

// sealedSource is a new column and the old ones its value is made of.
type sealedSource struct {
	SealedColumn
	from []string // two for the audit log's hashes
}

func (c sealedSource) oldName() string { return strings.Join(c.from, " and ") }

func sealedTables() []sealedTable {
	var out []sealedTable
	for _, c := range SealedColumns {
		src := sealedSource{c, []string{c.Old}}
		switch {
		case c.Table == "audit" && c.New == "old_hashes_enc":
			src.from = []string{"hash", "prev_hash"}
		case c.Old == "":
			continue // nothing to convert
		}
		i := slices.IndexFunc(out, func(t sealedTable) bool { return t.name == c.Table })
		if i < 0 {
			org := c.Org
			if org == "" {
				org = "''"
			}
			at := cmp.Or(oldTextTimes[c.Table], "0")
			out = append(out, sealedTable{name: c.Table, org: org, at: at, row: c.Row})
			i = len(out) - 1
		}
		out[i].cols = append(out[i].cols, src)
	}
	return out
}

// oldRow is a row of a sealedTable before the migration.
type oldRow struct {
	org string
	at  int64
	row []string
	old [][]byte // by sealedTable.cols: the value as it was stored
}

// ids is the rowid of every row of t.
func (e *encrypter) ids(ctx context.Context, t sealedTable) ([]int64, error) {
	rows, err := e.tx.QueryContext(ctx, `SELECT rowid FROM `+t.name+` ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	return scanColumn[int64](rows)
}

// selectRow is the query of one row of t: its organisation, its key, its old
// values and then extra.
func (t sealedTable) selectRow(extra ...string) string {
	cols := append([]string{t.org, t.at}, t.row...)
	for _, c := range t.cols {
		for _, f := range c.from {
			// As bytes: whatever is stored is kept to the byte.
			cols = append(cols, `CAST(`+f+` AS BLOB)`)
		}
	}
	return `SELECT ` + strings.Join(append(cols, extra...), ", ") + ` FROM ` + t.name + ` WHERE rowid=?`
}

// scanRow reads a row selectRow selected, and extra's columns into extra.
func (t sealedTable) scanRow(r rowScanner, extra ...any) (oldRow, error) {
	var out oldRow
	key := make([]any, len(t.row))
	dest := []any{&out.org, &out.at}
	for i := range key {
		dest = append(dest, &key[i])
	}
	var vals [][]byte
	for _, c := range t.cols {
		vals = append(vals, make([][]byte, len(c.from))...)
	}
	for i := range vals {
		dest = append(dest, &vals[i])
	}
	if err := r.Scan(append(dest, extra...)...); err != nil {
		return oldRow{}, err
	}
	for i, k := range key {
		switch k.(type) {
		case string, int64:
		default:
			return oldRow{}, fmt.Errorf("the key column %s holds a %T", t.row[i], k)
		}
	}
	var err error
	if out.row, err = RowKey(key...); err != nil {
		return oldRow{}, err
	}
	for _, c := range t.cols {
		if len(c.from) == 2 {
			out.old = append(out.old, JoinHashes(string(vals[0]), string(vals[1])))
		} else {
			out.old = append(out.old, vals[0])
		}
		vals = vals[len(c.from):]
	}
	return out, nil
}

// plain is the text to encrypt for old, r's value of c: of a secret, what its
// old ciphertext opens to; of a text from before v0.18.0, what is kept of it.
func (e *encrypter) plain(c sealedSource, r oldRow, old []byte) ([]byte, error) {
	if c.Purpose != purposeVault {
		if e.oldText != nil && oldTextTimes[c.Table] != "" && len(old) > 0 && (e.allOld || r.at < e.oldBefore) {
			return e.rewrite(c.Table, c.Old, old), nil
		}
		return old, nil
	}
	k := e.vault[r.org]
	if k == nil {
		return nil, fmt.Errorf("%s.%s, organisation %q, row %q: the organisation has no vault key", c.Table, c.oldName(), r.org, r.row)
	}
	b, err := openOld(k, old, []byte(r.org+"/"+strings.Join(r.row, "/")))
	if err != nil {
		return nil, fmt.Errorf("%s.%s, organisation %q, row %q: %w", c.Table, c.oldName(), r.org, r.row, err)
	}
	return b, nil
}

func (e *encrypter) sealTable(ctx context.Context, t sealedTable) error {
	ids, err := e.ids(ctx, t)
	if err != nil {
		return err
	}
	sel, err := e.tx.PrepareContext(ctx, t.selectRow())
	if err != nil {
		return err
	}
	defer sel.Close()
	var set []string
	for _, c := range t.cols {
		set = append(set, c.New+`=?`)
	}
	upd, err := e.tx.PrepareContext(ctx, `UPDATE `+t.name+` SET `+strings.Join(set, ", ")+` WHERE rowid=?`)
	if err != nil {
		return err
	}
	defer upd.Close()
	for _, id := range ids {
		r, err := t.scanRow(sel.QueryRowContext(ctx, id))
		if err != nil {
			return fmt.Errorf("row %d: %w", id, err)
		}
		args := make([]any, 0, len(t.cols)+1)
		for i, c := range t.cols {
			v, err := e.sealOld(ctx, c, r, r.old[i])
			if err != nil {
				return err
			}
			args = append(args, v)
		}
		res, err := upd.ExecContext(ctx, append(args, id)...)
		if err != nil {
			return fmt.Errorf("organisation %q, row %q: %w", r.org, r.row, err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return fmt.Errorf("organisation %q, row %q: %d rows changed, want 1", r.org, r.row, n)
		}
		e.step("migrating")
	}
	e.progress("migrating", e.done, e.total)
	return nil
}

// sealOld seals old, r's value of c, for its new column.
func (e *encrypter) sealOld(ctx context.Context, c sealedSource, r oldRow, old []byte) (atrest.Sealed, error) {
	p, err := c.place(r.org, r.row)
	if err != nil {
		return atrest.Sealed{}, err
	}
	plain, err := e.plain(c, r, old)
	if err != nil {
		return atrest.Sealed{}, err
	}
	org, purpose := c.keyOf(r.org)
	k, err := e.key(ctx, org, purpose)
	if err != nil {
		return atrest.Sealed{}, fmt.Errorf("%v: %w", p, err)
	}
	return c.sealValue(k, p, plain)
}

func (e *encrypter) checkTable(ctx context.Context, t sealedTable) error {
	ids, err := e.ids(ctx, t)
	if err != nil {
		return err
	}
	var enc []string
	for _, c := range t.cols {
		enc = append(enc, c.New)
	}
	sel, err := e.tx.PrepareContext(ctx, t.selectRow(enc...))
	if err != nil {
		return err
	}
	defer sel.Close()
	for _, id := range ids {
		vals := make([]atrest.Sealed, len(t.cols))
		dest := make([]any, len(vals))
		for i := range vals {
			dest[i] = &vals[i]
		}
		r, err := t.scanRow(sel.QueryRowContext(ctx, id), dest...)
		if err != nil {
			return fmt.Errorf("row %d: %w", id, err)
		}
		for i, c := range t.cols {
			want, err := e.plain(c, r, r.old[i])
			if err != nil {
				return err
			}
			got, err := e.st.unseal(ctx, c.Table, c.New, r.org, r.row, vals[i])
			if err != nil {
				return err
			}
			if !bytes.Equal(got, want) {
				return fmt.Errorf("%s.%s, organisation %q, row %q: the encrypted value is not the old one", c.Table, c.New, r.org, r.row)
			}
		}
		e.step("checking")
	}
	e.progress("checking", e.done, e.total)
	return nil
}

// step counts a row, and tells progress of every thousandth.
func (e *encrypter) step(phase string) {
	e.done++
	if e.done%1000 == 0 {
		e.progress(phase, e.done, e.total)
	}
}

// scanColumn reads rows of one column, and closes them.
func scanColumn[T any](rows *sql.Rows) ([]T, error) {
	defer rows.Close()
	var out []T
	for rows.Next() {
		var v T
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// The vault's format before migration 0024: a 12-byte nonce, then the
// AES-256-GCM ciphertext. An organisation's key is wrapped so by the master
// key itself.

// oldVaultKey is a row of secret_data_keys, opened.
type oldVaultKey struct {
	org    string
	secret []byte
	at     int64
}

// oldVaultKeys opens every key in q's secret_data_keys. If none opens, the
// master key is the wrong one (ErrWrongMasterKey); if only some do, the
// database is damaged, and the error names the first that doesn't.
func oldVaultKeys(ctx context.Context, q Querier, o Options) ([]oldVaultKey, error) {
	var masters []cipher.AEAD
	for _, m := range [][]byte{o.Master, o.MasterNext} {
		if m == nil {
			continue
		}
		k, err := newGCM(m)
		if err != nil {
			return nil, err
		}
		masters = append(masters, k)
	}
	rows, err := q.QueryContext(ctx, `SELECT org_id, wrapped, created_at FROM secret_data_keys ORDER BY org_id`)
	if err != nil {
		return nil, fmt.Errorf("store: read the vault keys: %w", err)
	}
	defer rows.Close()
	var out []oldVaultKey
	var bad error
	n := 0
	for rows.Next() {
		n++
		var k oldVaultKey
		var wrapped []byte
		if err := rows.Scan(&k.org, &wrapped, &k.at); err != nil {
			return nil, fmt.Errorf("store: read the vault keys: %w", err)
		}
		var err error
		for _, m := range masters {
			if k.secret, err = openOld(m, wrapped, []byte("sheerglass:datakey:"+k.org)); err == nil {
				break
			}
		}
		if err == nil && len(k.secret) != atrest.KeySize {
			err = fmt.Errorf("it has %d bytes, want %d", len(k.secret), atrest.KeySize)
		}
		if err != nil {
			if bad == nil {
				bad = fmt.Errorf("store: secret_data_keys.wrapped, organisation %q: %w", k.org, err)
			}
			continue
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: read the vault keys: %w", err)
	}
	if bad != nil && len(out) == 0 && n == 1 {
		return nil, fmt.Errorf("store: open the vault keys: %w, or the only vault key is damaged", ErrWrongMasterKey)
	}
	if bad != nil && len(out) == 0 {
		return nil, fmt.Errorf("store: open the vault keys: %w", ErrWrongMasterKey)
	}
	return out, bad
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func openOld(k cipher.AEAD, sealed, aad []byte) ([]byte, error) {
	n := k.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("it can't be opened: it is too short")
	}
	b, err := k.Open(nil, sealed[:n], sealed[n:], aad)
	if err != nil {
		return nil, errors.New("it can't be opened with its key")
	}
	return b, nil
}
