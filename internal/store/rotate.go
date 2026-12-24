package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// Rotating the data keys (sheerglassd rotate-keys). StartRotation marks every
// active key but the hash key as rotated out (active=0) and makes a new active
// one for each, in one transaction. RotateStep then seals a batch of values
// again with the active keys, in one transaction each, and deletes a rotated
// key once a full look, in the same transaction, finds no value that names it.
// A value is never sealed with a key that isn't in the database, and a key is
// never deleted while a value needs it, so the rotation can stop at any point:
// the next RotateStep, in this process or another, goes on from there.
//
// StartRotation leaves the hash key alone. RenewKeys, a rotation of the master
// key, replaces it too: the old one stays, never active again, so that every
// hash made with it still matches (atrest.HashKeys), and no rotation of the
// data keys counts it or deletes it.

// ErrRotationStuck is RotateStep's error when the only values left under a
// rotated key are ones that don't open: their keys are kept, and nothing more
// is done until they are mended or deleted.
var ErrRotationStuck = errors.New("store: the rotation of the data keys can't finish: some values don't open, and their old keys are kept")

// rotation is a process's way through the values, so that each step goes on
// where the last one stopped instead of reading every table again.
type rotation struct {
	mu     sync.Mutex
	cursor map[string]int64          // by table.column: the last rowid looked at
	skip   map[string]map[int64]bool // values that didn't open, by table.column
	ids    map[atrest.KeyID]bool     // the rotated keys this pass is for
	logged map[string]bool           // a value that doesn't open is named once
	// total is how many values were under a rotated key when the pass began,
	// and done how many it has looked at since: left's estimate.
	total, done int64
	// stuck: the last step found only values that don't open.
	stuck bool
}

// reset begins a pass anew for other rotated keys.
func (r *rotation) reset() {
	r.cursor, r.skip, r.ids = map[string]int64{}, map[string]map[int64]bool{}, map[atrest.KeyID]bool{}
	r.total, r.done, r.stuck = -1, 0, false
	if r.logged == nil {
		r.logged = map[string]bool{}
	}
}

// RotationState is how far a rotation of the data keys is.
type RotationState struct {
	// Rotated is the number of keys rotated out and not yet deleted: 0 when
	// no rotation is unfinished.
	Rotated int
	// Since is when the newest of them was rotated out.
	Since time.Time
}

// RotationState reads it.
func (s *Store) RotationState(ctx context.Context) (RotationState, error) {
	var st RotationState
	var at sql.NullInt64
	if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*), MAX(created_at) FROM data_keys WHERE active=0 AND purpose<>?`, purposeHash).Scan(&st.Rotated, &at); err != nil {
		return RotationState{}, fmt.Errorf("store: read the rotation of the data keys: %w", err)
	}
	if at.Valid {
		st.Since = fromTS(at.Int64)
	}
	return st, nil
}

// RotationStuck says whether this process's last rotation step found only
// values that don't open (ErrRotationStuck): the rotation can't finish by
// itself.
func (s *Store) RotationStuck() bool {
	if s.ring == nil {
		return false
	}
	r := &s.ring.rot
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stuck
}

// RotationLeft is how many values are still sealed with a key rotated out:
// 0 when no rotation is unfinished. It reads every encrypted column.
func (s *Store) RotationLeft(ctx context.Context) (int64, error) {
	ids, err := s.rotatedKeys(ctx)
	if err != nil {
		return 0, fmt.Errorf("store: read the rotation of the data keys: %w", err)
	}
	if len(ids) == 0 {
		return 0, nil
	}
	n, err := s.underRotated(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("store: read the rotation of the data keys: %w", err)
	}
	return n, nil
}

// StartRotation rotates every data key out but the hash key, and makes a new
// active key for each, in one transaction. While an earlier rotation is
// unfinished (a rotated key is still there) it makes none, and RotateStep goes
// on with that one. started says whether it made new keys.
func (s *Store) StartRotation(ctx context.Context) (started bool, err error) {
	if s.ring == nil {
		return false, errors.New("store: the store has no keys")
	}
	err = s.Tx(ctx, func(tx *Store) (err error) {
		started, err = tx.startRotation(ctx)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: start a rotation of the data keys: %w", err)
	}
	s.ring.rot.mu.Lock()
	s.ring.rot.reset()
	s.ring.rot.mu.Unlock()
	return started, nil
}

// startRotation is StartRotation in the transaction s is bound to.
func (s *Store) startRotation(ctx context.Context) (started bool, err error) {
	var n int
	if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM data_keys WHERE active=0 AND purpose<>?`, purposeHash).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return false, nil
	}
	type active struct{ org, purpose string }
	rows, err := s.q.QueryContext(ctx, `SELECT org_id, purpose FROM data_keys WHERE active=1 AND purpose<>? ORDER BY org_id, purpose`, purposeHash)
	if err != nil {
		return false, err
	}
	var keys []active
	for rows.Next() {
		var a active
		if err := rows.Scan(&a.org, &a.purpose); err != nil {
			rows.Close()
			return false, err
		}
		keys = append(keys, a)
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	now := time.Now().UnixNano()
	for _, a := range keys {
		// The rotated key's time says when it was rotated out.
		if _, err := s.q.ExecContext(ctx, `UPDATE data_keys SET active=0, created_at=? WHERE org_id=? AND purpose=? AND active=1`, now, a.org, a.purpose); err != nil {
			return false, err
		}
		if _, err := s.addKey(ctx, a.org, a.purpose); err != nil {
			return false, err
		}
	}
	return len(keys) > 0, nil
}

// RotateStep seals up to rows values of rotated keys again with the active
// keys, in one transaction. When it finds none past where it got to, it looks
// at every value, in that transaction, and deletes each rotated key that none
// names. left is how many values were still under a rotated key at that
// point, or an estimate before it (at least 1 while the pass goes on); 0 means
// the rotation is finished. ErrRotationStuck: only values that don't open are
// left, and their keys stay.
func (s *Store) RotateStep(ctx context.Context, rows int) (left int64, err error) {
	if s.ring == nil {
		return 0, errors.New("store: the store has no keys")
	}
	if rows < 1 {
		return 0, errors.New("store: a rotation step needs at least one row")
	}
	r := &s.ring.rot
	r.mu.Lock()
	defer r.mu.Unlock()
	var stuck []string
	step := func(tx *Store) error {
		ids, err := tx.rotatedKeys(ctx)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			left = 0
			return nil
		}
		if !sameIDs(r.ids, ids) {
			r.reset()
			for _, id := range ids {
				r.ids[id] = true
			}
		}
		if r.total < 0 {
			if r.total, err = tx.underRotated(ctx, ids); err != nil {
				return err
			}
		}
		done, err := tx.resealBatch(ctx, r, ids, rows)
		if err != nil {
			return err
		}
		if done > 0 {
			r.done += int64(done)
			left = max(r.total-r.done, 1) // the pass goes on: an estimate
			return nil
		}
		// Nothing past the cursors: look at every value, and delete the keys
		// that none names.
		left, stuck, err = tx.finishPass(ctx, r, ids)
		return err
	}
	// A server that writes all the time can keep the write lock from a step
	// for longer than the busy timeout: the step is tried again, a few
	// times, and it never holds the lock long itself.
	for try := 0; ; try++ {
		stuck = nil
		if err = s.Tx(ctx, step); err == nil || !Transient(err) || ctx.Err() != nil || try == 5 {
			break
		}
	}
	if err != nil {
		return 0, fmt.Errorf("store: rotate the data keys: %w", err)
	}
	r.stuck = len(stuck) > 0
	if left == 0 {
		// The old keys' rows are zeroed in the file (secure_delete); the WAL
		// may still hold them until it is written back.
		_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`)
	}
	if len(stuck) > 0 {
		// Named once, and only once the step's transaction committed.
		for _, p := range stuck {
			r.logged[p] = true
		}
		return left, fmt.Errorf("%w: %s", ErrRotationStuck, strings.Join(stuck, "; "))
	}
	return left, nil
}

func sameIDs(have map[atrest.KeyID]bool, ids []atrest.KeyID) bool {
	if len(have) != len(ids) {
		return false
	}
	for _, id := range ids {
		if !have[id] {
			return false
		}
	}
	return true
}

// rotatedKeys is the ids of the keys rotated out.
func (s *Store) rotatedKeys(ctx context.Context) ([]atrest.KeyID, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT id FROM data_keys WHERE active=0 AND purpose<>? ORDER BY id`, purposeHash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []atrest.KeyID
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		id, err := atrest.ParseKeyID(raw)
		if err != nil {
			return nil, fmt.Errorf("data_keys: a rotated key's id: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// underKeys is SQL that is true for a value of column sealed with one of n
// keys, whose ids follow as blobs (idArgs). A value of a later format is not
// read as one: finishPass keeps every key while one is there.
func underKeys(column string, n int) string {
	return `substr(` + column + `,1,3)=x'534701' AND substr(` + column + `,4,8) IN (?` + strings.Repeat(",?", n-1) + `)`
}

func idArgs(ids []atrest.KeyID) []any {
	out := make([]any, len(ids))
	for i, id := range ids {
		out[i] = id[:]
	}
	return out
}

// underRotated counts the values under one of ids.
func (s *Store) underRotated(ctx context.Context, ids []atrest.KeyID) (int64, error) {
	var total int64
	for _, c := range SealedColumns {
		var n int64
		if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+c.Table+` WHERE `+underKeys(c.New, len(ids)), idArgs(ids)...).Scan(&n); err != nil {
			return 0, fmt.Errorf("%s.%s: %w", c.Table, c.New, err)
		}
		total += n
	}
	return total, nil
}

// rowRef is a row of a sealed column: its rowid, organisation and key.
type rowRef struct {
	rowid int64
	org   string
	key   []string
	v     atrest.Sealed
}

// columnRows reads up to limit rows of c after the rowid after whose value is
// sealed with one of ids, in rowid order.
func (s *Store) columnRows(ctx context.Context, c SealedColumn, ids []atrest.KeyID, after int64, limit int) ([]rowRef, error) {
	org := `''`
	if c.Org != "" {
		org = c.Org
	}
	cond := c.New + ` IS NOT NULL` // every value, for the tests
	if len(ids) > 0 {
		cond = underKeys(c.New, len(ids))
	}
	q := `SELECT rowid, ` + org + `, ` + strings.Join(c.Row, ", ") + `, ` + c.New + ` FROM ` + c.Table +
		` WHERE rowid>? AND ` + cond + ` ORDER BY rowid LIMIT ?`
	args := append(append([]any{after}, idArgs(ids)...), limit)
	rows, err := s.q.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rowRef
	for rows.Next() {
		var r rowRef
		key := make([]any, len(c.Row))
		dest := []any{&r.rowid, &r.org}
		for i := range key {
			dest = append(dest, &key[i])
		}
		dest = append(dest, &r.v)
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		if r.key, err = RowKey(key...); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// resealBatch seals up to limit values again, going on from r's cursors, and
// says how many it looked at (done again, or found not to open).
func (s *Store) resealBatch(ctx context.Context, r *rotation, ids []atrest.KeyID, limit int) (int, error) {
	done := 0
	for _, c := range SealedColumns {
		name := c.Table + "." + c.New
		for done < limit {
			rows, err := s.columnRows(ctx, c, ids, r.cursor[name], limit-done)
			if err != nil {
				return done, fmt.Errorf("%s: %w", name, err)
			}
			if len(rows) == 0 {
				break
			}
			for _, row := range rows {
				r.cursor[name] = row.rowid
				done++
				if r.skip[name][row.rowid] {
					continue
				}
				ok, err := s.resealOne(ctx, c, row)
				if err != nil {
					return done, err
				}
				if !ok {
					if r.skip[name] == nil {
						r.skip[name] = map[int64]bool{}
					}
					r.skip[name][row.rowid] = true
				}
			}
		}
		if done >= limit {
			break
		}
	}
	return done, nil
}

// resealOne seals one value again with its active key. A value that doesn't
// open is left as it is (ok false): its key stays with it.
func (s *Store) resealOne(ctx context.Context, c SealedColumn, row rowRef) (ok bool, err error) {
	plain, err := s.unseal(ctx, c.Table, c.New, row.org, row.key, row.v)
	if IsUnreadable(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer clear(plain)
	v, err := s.seal(ctx, c.Table, c.New, row.org, row.key, plain)
	if err != nil {
		return false, err
	}
	if _, err := s.q.ExecContext(ctx, `UPDATE `+c.Table+` SET `+c.New+`=? WHERE rowid=?`, v, row.rowid); err != nil {
		return false, fmt.Errorf("%s.%s: %w", c.Table, c.New, err)
	}
	return true, nil
}

// finishPass looks at every value: it deletes each rotated key that none
// names, and starts a new pass over the rest. stuck names the values that
// don't open when nothing else is left.
func (s *Store) finishPass(ctx context.Context, r *rotation, ids []atrest.KeyID) (left int64, stuck []string, err error) {
	// A value of a later format may name any key: then none is deleted.
	for _, c := range SealedColumns {
		var n int64
		if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+c.Table+` WHERE `+c.New+` IS NOT NULL AND substr(`+c.New+`,1,3)<>x'534701'`).Scan(&n); err != nil {
			return 0, nil, fmt.Errorf("%s.%s: %w", c.Table, c.New, err)
		}
		if n > 0 {
			return n, []string{fmt.Sprintf("%s.%s has %d values of a later format or damaged, so no key is deleted", c.Table, c.New, n)}, nil
		}
	}
	used := map[atrest.KeyID]bool{}
	skipped := int64(0)
	for _, c := range SealedColumns {
		name := c.Table + "." + c.New
		rows, err := s.columnRows(ctx, c, ids, 0, -1)
		if err != nil {
			return 0, nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, row := range rows {
			id, _ := row.v.KeyID()
			used[id] = true
			left++
			if r.skip[name][row.rowid] {
				skipped++
				if place := fmt.Sprintf("%s of %v (organisation %q)", name, row.key, row.org); !r.logged[place] {
					stuck = append(stuck, place)
				}
			}
		}
	}
	for _, id := range ids {
		if used[id] {
			continue
		}
		if _, err := s.q.ExecContext(ctx, `DELETE FROM data_keys WHERE id=? AND active=0 AND purpose<>?`, id.String(), purposeHash); err != nil {
			return 0, nil, fmt.Errorf("delete the rotated key %v: %w", id, err)
		}
	}
	// Values written under a rotated key since the pass began (none should
	// be) are looked at again from the start; ones that don't open aren't.
	clear(r.cursor)
	r.total, r.done = left, 0
	if left > skipped {
		return left, nil, nil
	}
	if left > 0 && len(stuck) == 0 {
		stuck = []string{fmt.Sprintf("the %d values named before", left)}
	}
	slices.Sort(stuck)
	return left, stuck, nil
}

// RewrapKeys wraps every data key again with the master key next, in one
// transaction: the step of a rotation of the master key between writing
// master.key.next and putting it in place. A key already under next is left as
// it is, so it can be run again. One that neither the store's master keys nor
// next opens fails it, and nothing changes. The store opens keys under next
// from then on.
func (s *Store) RewrapKeys(ctx context.Context, next []byte) error {
	if s.ring == nil {
		return errors.New("store: the store has no keys")
	}
	nextKey, err := atrest.MasterKey(next)
	if err != nil {
		return fmt.Errorf("store: the next master key can't be used: %w", err)
	}
	if !slices.ContainsFunc(s.ring.masters, func(k atrest.Key) bool { return k.ID() == nextKey.ID() }) {
		s.ring.masters = append(s.ring.masters, nextKey)
	}
	err = s.Tx(ctx, func(tx *Store) error { return tx.rewrapKeys(ctx, nextKey) })
	if err != nil {
		return fmt.Errorf("store: wrap the data keys with the new master key: %w", err)
	}
	return nil
}

// RenewKeys is RewrapKeys, and in the same transaction, under next, a new
// hash key and a rotation of every data key (StartRotation): whoever has the
// old master key and a copy of the database from before opens nothing sealed,
// and tests no hash made, after it. The old hash key stays, never active
// again, so that every hash made with it still matches; the old data keys go
// once RotateStep has sealed their values again. It refuses while a rotation
// of the data keys is unfinished: that one's new keys may be in such a copy.
// Like RewrapKeys, it leaves alone a database whose keys are all under next.
func (s *Store) RenewKeys(ctx context.Context, next []byte) error {
	if s.ring == nil {
		return errors.New("store: the store has no keys")
	}
	nextKey, err := atrest.MasterKey(next)
	if err != nil {
		return fmt.Errorf("store: the next master key can't be used: %w", err)
	}
	if !slices.ContainsFunc(s.ring.masters, func(k atrest.Key) bool { return k.ID() == nextKey.ID() }) {
		s.ring.masters = append(s.ring.masters, nextKey)
	}
	var hash atrest.Key
	err = s.Tx(ctx, func(tx *Store) error {
		if wrapped, err := tx.KeysWrappedBy(ctx, next); err != nil || wrapped {
			return err
		}
		var unfinished int
		if err := tx.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM data_keys WHERE active=0 AND purpose<>?`, purposeHash).Scan(&unfinished); err != nil {
			return err
		}
		if unfinished > 0 {
			return errors.New("a rotation of the data keys is unfinished: finish it first")
		}
		if err := tx.rewrapKeys(ctx, nextKey); err != nil {
			return err
		}
		var err error
		if hash, err = tx.renewHashKey(ctx, nextKey); err != nil {
			return err
		}
		_, err = tx.startRotation(ctx)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: renew the keys under the new master key: %w", err)
	}
	if hash.ID() != (atrest.KeyID{}) {
		s.ring.useHash(hash)
	}
	s.ring.rot.mu.Lock()
	s.ring.rot.reset()
	s.ring.rot.mu.Unlock()
	return nil
}

// renewHashKey makes a new active hash key, wrapped by master, and keeps the
// one it replaces inactive, in the transaction s is bound to.
func (s *Store) renewHashKey(ctx context.Context, master atrest.Key) (atrest.Key, error) {
	var id atrest.KeyID
	if _, err := rand.Read(id[:]); err != nil {
		return atrest.Key{}, err
	}
	_, secret, err := atrest.RandomKey()
	if err != nil {
		return atrest.Key{}, err
	}
	defer clear(secret)
	k, err := atrest.NewKey(id, secret)
	if err != nil {
		return atrest.Key{}, err
	}
	p, err := wrappedPlace(id, "", purposeHash)
	if err != nil {
		return atrest.Key{}, err
	}
	wrapped, err := master.Seal(p, secret)
	if err != nil {
		return atrest.Key{}, err
	}
	now := time.Now().UnixNano()
	if _, err := s.q.ExecContext(ctx, `UPDATE data_keys SET active=0 WHERE org_id='' AND purpose=? AND active=1`, purposeHash); err != nil {
		return atrest.Key{}, err
	}
	if _, err := s.q.ExecContext(ctx, `INSERT INTO data_keys(id,org_id,purpose,wrapped,active,created_at) VALUES(?,'',?,?,1,?)`,
		id.String(), purposeHash, wrapped, now); err != nil {
		return atrest.Key{}, err
	}
	s.ring.keep(id, dataKey{k, "", purposeHash})
	return k, nil
}

// rewrapKeys is RewrapKeys's work, in the transaction s is bound to.
func (s *Store) rewrapKeys(ctx context.Context, nextKey atrest.Key) error {
	type row struct {
		id, org, purpose string
		wrapped          atrest.Sealed
	}
	rows, err := s.q.QueryContext(ctx, `SELECT id, org_id, purpose, wrapped FROM data_keys ORDER BY id`)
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
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range all {
		if by, _ := r.wrapped.KeyID(); by == nextKey.ID() {
			continue
		}
		id, k, err := s.ring.unwrapSecret(r.id, r.org, r.purpose, r.wrapped)
		if err != nil {
			return err
		}
		p, err := wrappedPlace(id, r.org, r.purpose)
		if err == nil {
			r.wrapped, err = nextKey.Seal(p, k)
		}
		clear(k)
		if err != nil {
			return err
		}
		if _, err := s.q.ExecContext(ctx, `UPDATE data_keys SET wrapped=? WHERE id=?`, r.wrapped, r.id); err != nil {
			return err
		}
	}
	return nil
}

// KeysWrappedBy reports whether every data key is wrapped by master.
func (s *Store) KeysWrappedBy(ctx context.Context, master []byte) (bool, error) {
	k, err := atrest.MasterKey(master)
	if err != nil {
		return false, err
	}
	rows, err := s.q.QueryContext(ctx, `SELECT wrapped FROM data_keys`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	all := true
	for rows.Next() {
		var w atrest.Sealed
		if err := rows.Scan(&w); err != nil {
			return false, err
		}
		if by, _ := w.KeyID(); by != k.ID() {
			all = false
		}
	}
	return all, rows.Err()
}
