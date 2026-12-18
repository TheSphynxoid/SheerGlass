package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// ErrWrongMasterKey refuses a master key that doesn't open the database's
// own keys.
var ErrWrongMasterKey = errors.New("the master key is not this database's")

// errKeyMissing is a value whose key isn't in the database. It may be there
// again later, from a backup, or the value may have been read in the middle of a
// rotation.
var errKeyMissing = errors.New("its key is not in the database")

// keyring is a store's keys: the master key, and the data keys opened with
// it so far, by id. A key's id and secret never change, so an opened one
// stays right.
type keyring struct {
	// What every copy of the Store shares besides: OpenedSchema.
	schemaBefore, schemaAfter string

	masters []atrest.Key // the next one too, while a rotation is unfinished
	// hashes is the active hash key, then those that rotations of the master
	// key replaced, newest first (atrest.HashKeys). Set by openKeys, and by
	// RenewKeys in its own process.
	hashMu sync.RWMutex
	hashes atrest.HashKeys

	mu   sync.RWMutex
	byID map[atrest.KeyID]dataKey

	rot rotation // this process's way through a rotation of the data keys
}

// dataKey is an opened row of data_keys.
type dataKey struct {
	key          atrest.Key
	org, purpose string
}

func newKeyring(o Options) (*keyring, error) {
	if err := o.check(); err != nil {
		return nil, err
	}
	r := &keyring{byID: map[atrest.KeyID]dataKey{}}
	r.rot.reset()
	for _, m := range [][]byte{o.Master, o.MasterNext} {
		if m == nil {
			continue
		}
		k, err := atrest.MasterKey(m)
		if err != nil {
			return nil, err
		}
		r.masters = append(r.masters, k)
	}
	return r, nil
}

// wrappedPlace binds a wrapped key to its row, so that no key passes for
// another, or for one of another purpose or organisation.
func wrappedPlace(id atrest.KeyID, org, purpose string) (atrest.Place, error) {
	row, err := RowKey(id.String(), purpose)
	return atrest.Place{Table: "data_keys", Column: "wrapped", Org: org, Row: row}, err
}

// keyName names a key for an error.
func keyName(org, purpose string) string {
	if org == "" {
		return "the " + purpose + " key"
	}
	return fmt.Sprintf("the %s key of organisation %q", purpose, org)
}

// unwrap opens one row of data_keys.
func (r *keyring) unwrap(rawID, org, purpose string, wrapped atrest.Sealed) (atrest.KeyID, dataKey, error) {
	id, secret, err := r.unwrapSecret(rawID, org, purpose, wrapped)
	if err != nil {
		return id, dataKey{}, err
	}
	k, err := atrest.NewKey(id, secret)
	clear(secret)
	return id, dataKey{k, org, purpose}, err
}

// unwrapSecret is unwrap's secret bytes, for the caller to clear.
func (r *keyring) unwrapSecret(rawID, org, purpose string, wrapped atrest.Sealed) (atrest.KeyID, []byte, error) {
	id, err := atrest.ParseKeyID(rawID)
	if err != nil {
		return id, nil, fmt.Errorf("%s: %w", keyName(org, purpose), err)
	}
	p, err := wrappedPlace(id, org, purpose)
	if err != nil {
		return id, nil, err
	}
	by, _ := wrapped.KeyID()
	for _, m := range r.masters {
		if m.ID() != by {
			continue
		}
		secret, err := m.Open(p, wrapped)
		if err != nil {
			return id, nil, fmt.Errorf("%s: %w", keyName(org, purpose), err)
		}
		return id, secret, nil
	}
	return id, nil, fmt.Errorf("%s: %w", keyName(org, purpose), ErrWrongMasterKey)
}

func (r *keyring) cached(id atrest.KeyID) (dataKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	k, ok := r.byID[id]
	return k, ok
}

func (r *keyring) keep(id atrest.KeyID, k dataKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byID[id] = k
}

// activeKey is the key new values of org and purpose are sealed with, read in
// the transaction s is bound to. An organisation's first value makes its key;
// the box's and the hash key are made by migration 0024 alone.
func (s *Store) activeKey(ctx context.Context, org, purpose string) (atrest.Key, error) {
	if s.ring == nil {
		return atrest.Key{}, errors.New("the store has no keys")
	}
	var rawID string
	var wrapped atrest.Sealed
	err := s.q.QueryRowContext(ctx, `SELECT id, wrapped FROM data_keys WHERE org_id=? AND purpose=? AND active=1`, org, purpose).Scan(&rawID, &wrapped)
	if errors.Is(err, sql.ErrNoRows) {
		if org == "" {
			return atrest.Key{}, fmt.Errorf("%s is missing from the database", keyName(org, purpose))
		}
		if err := s.noValuesLeft(ctx, org, purpose); err != nil {
			return atrest.Key{}, err
		}
		return s.addKey(ctx, org, purpose)
	}
	if err != nil {
		return atrest.Key{}, fmt.Errorf("read %s: %w", keyName(org, purpose), err)
	}
	if id, err := atrest.ParseKeyID(rawID); err == nil {
		// Of another organisation or purpose: the row was changed, and
		// unwrap says so.
		if k, ok := s.ring.cached(id); ok && k.org == org && k.purpose == purpose {
			return k.key, nil
		}
	}
	id, k, err := s.ring.unwrap(rawID, org, purpose, wrapped)
	if err != nil {
		return atrest.Key{}, err
	}
	s.ring.keep(id, k)
	return k.key, nil
}

// noValuesLeft refuses a new key for org and purpose while a value of theirs
// was sealed with one that is gone, or whose row was altered: the values wait
// for the row to come back as it was, which the new key would keep out.
func (s *Store) noValuesLeft(ctx context.Context, org, purpose string) error {
	for _, c := range SealedColumns {
		if c.Purpose != purpose || c.Org == "" {
			continue
		}
		ids, err := s.keysNamed(ctx, c.Table, c.Org, c.New, org)
		if err != nil {
			return fmt.Errorf("look for values of %s: %w", keyName(org, purpose), err)
		}
		for _, id := range ids {
			// A value just moved here from another organisation names that
			// one's key, which is there and opens under its own name.
			var rowOrg, rowPurpose string
			var wrapped atrest.Sealed
			err := s.q.QueryRowContext(ctx, `SELECT org_id, purpose, wrapped FROM data_keys WHERE id=?`, id).Scan(&rowOrg, &rowPurpose, &wrapped)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%s is missing from the database, and %s.%s has values that need it", keyName(org, purpose), c.Table, c.New)
			}
			if err == nil {
				_, _, err = s.ring.unwrap(id, rowOrg, rowPurpose, wrapped)
			}
			if err != nil {
				return fmt.Errorf("%s: %s.%s has values that need the key %s, whose row can't be used: %w", keyName(org, purpose), c.Table, c.New, id, err)
			}
		}
	}
	return nil
}

// keysNamed is the ids of the keys that org's values in column were sealed
// with, orgColumn naming a row's organisation.
func (s *Store) keysNamed(ctx context.Context, table, orgColumn, column, org string) ([]string, error) {
	// The header is 3 bytes, then the key's id (atrest.Sealed.KeyID).
	rows, err := s.q.QueryContext(ctx, `SELECT DISTINCT lower(hex(substr(`+column+`,4,8))) FROM `+table+` WHERE `+orgColumn+`=? AND `+column+` IS NOT NULL`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// addKey makes and stores a new active key.
func (s *Store) addKey(ctx context.Context, org, purpose string) (atrest.Key, error) {
	_, secret, err := atrest.RandomKey()
	if err != nil {
		return atrest.Key{}, err
	}
	defer clear(secret)
	return s.putKey(ctx, org, purpose, secret, time.Now().UnixNano())
}

// wrappingMaster is the master key that the database's keys are wrapped with
// now, read in the caller's transaction: between a rotation's two steps that
// is the next one, and a key under the old one would be lost with it.
func (s *Store) wrappingMaster(ctx context.Context) (atrest.Key, error) {
	var wrapped atrest.Sealed
	if err := s.q.QueryRowContext(ctx, `SELECT wrapped FROM data_keys WHERE org_id='' AND purpose=? AND active=1`, purposeHash).Scan(&wrapped); err != nil {
		return atrest.Key{}, fmt.Errorf("read %s: %w", keyName("", purposeHash), err)
	}
	by, _ := wrapped.KeyID()
	for _, m := range s.ring.masters {
		if m.ID() == by {
			return m, nil
		}
	}
	return atrest.Key{}, ErrWrongMasterKey
}

// putKey stores secret as the active key of org and purpose, under a new id,
// wrapped by the master key of the hash key. The hash key itself, which
// migration 0024 makes first, is wrapped by the server's own.
func (s *Store) putKey(ctx context.Context, org, purpose string, secret []byte, at int64) (atrest.Key, error) {
	var id atrest.KeyID
	if _, err := rand.Read(id[:]); err != nil {
		return atrest.Key{}, err
	}
	k, err := atrest.NewKey(id, secret)
	if err != nil {
		return atrest.Key{}, fmt.Errorf("%s: %w", keyName(org, purpose), err)
	}
	p, err := wrappedPlace(id, org, purpose)
	if err != nil {
		return atrest.Key{}, err
	}
	master := s.ring.masters[0]
	if purpose != purposeHash {
		if master, err = s.wrappingMaster(ctx); err != nil {
			return atrest.Key{}, fmt.Errorf("make %s: %w", keyName(org, purpose), err)
		}
	}
	wrapped, err := master.Seal(p, secret)
	if err != nil {
		return atrest.Key{}, fmt.Errorf("%s: %w", keyName(org, purpose), err)
	}
	if _, err := s.q.ExecContext(ctx, `INSERT INTO data_keys(id,org_id,purpose,wrapped,active,created_at) VALUES(?,?,?,?,1,?)`,
		id.String(), org, purpose, wrapped, at); err != nil {
		return atrest.Key{}, fmt.Errorf("store %s: %w", keyName(org, purpose), err)
	}
	s.ring.keep(id, dataKey{k, org, purpose})
	return k, nil
}

// keyByID is the key a stored value names, active or not. One that isn't in
// the database, or is another organisation's or purpose's, doesn't open the
// value: that is atrest.ErrCannotOpen.
func (s *Store) keyByID(ctx context.Context, id atrest.KeyID, org, purpose string) (atrest.Key, error) {
	if s.ring == nil {
		return atrest.Key{}, errors.New("the store has no keys")
	}
	k, ok := s.ring.cached(id)
	if !ok {
		var rowOrg, rowPurpose string
		var wrapped atrest.Sealed
		err := s.q.QueryRowContext(ctx, `SELECT org_id, purpose, wrapped FROM data_keys WHERE id=?`, id.String()).Scan(&rowOrg, &rowPurpose, &wrapped)
		if errors.Is(err, sql.ErrNoRows) {
			return atrest.Key{}, fmt.Errorf("%w: %w: %v", atrest.ErrCannotOpen, errKeyMissing, id)
		}
		if err != nil {
			return atrest.Key{}, fmt.Errorf("read the key %v: %w", id, err)
		}
		if _, k, err = s.ring.unwrap(id.String(), rowOrg, rowPurpose, wrapped); err != nil {
			return atrest.Key{}, err
		}
		s.ring.keep(id, k)
	}
	if k.org != org || k.purpose != purpose {
		return atrest.Key{}, fmt.Errorf("%w: the key %v is not %s", atrest.ErrCannotOpen, id, keyName(org, purpose))
	}
	return k.key, nil
}

// openKeys opens the box's and the hash key of an up-to-date database, so
// that a wrong master key or a missing key stops the open and not a later
// background job. schema is the database's schema version.
func (s *Store) openKeys(ctx context.Context, schema int) error {
	if schema < encryptMigration {
		return nil // only a test's own, shorter list of migrations
	}
	keys, err := boxKeys(ctx, s.q, s.ring)
	if err != nil {
		return err
	}
	var hashes atrest.HashKeys
	for id, k := range keys {
		s.ring.keep(id, k)
		if k.purpose == purposeHash {
			hashes = append(hashes, k.key)
		}
	}
	old, err := oldHashKeys(ctx, s.q, s.ring)
	if err != nil {
		return err
	}
	s.ring.hashMu.Lock()
	s.ring.hashes = append(hashes, old...)
	s.ring.hashMu.Unlock()
	return nil
}

// oldHashKeys opens the hash keys that rotations of the master key replaced,
// newest first.
func oldHashKeys(ctx context.Context, q Querier, r *keyring) (atrest.HashKeys, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, wrapped FROM data_keys WHERE org_id='' AND purpose=? AND active=0 ORDER BY created_at DESC, id`, purposeHash)
	if err != nil {
		return nil, fmt.Errorf("store: read the earlier hash keys: %w", err)
	}
	type row struct {
		id      string
		wrapped atrest.Sealed
	}
	var all []row
	for rows.Next() {
		var x row
		if err := rows.Scan(&x.id, &x.wrapped); err != nil {
			rows.Close()
			return nil, err
		}
		all = append(all, x)
	}
	if err := errors.Join(rows.Close(), rows.Err()); err != nil {
		return nil, err
	}
	var out atrest.HashKeys
	for _, x := range all {
		id, k, err := r.unwrap(x.id, "", purposeHash, x.wrapped)
		if err != nil {
			return nil, fmt.Errorf("store: open an earlier %w", err)
		}
		r.keep(id, k)
		out = append(out, k.key)
	}
	return out, nil
}

// ReloadHashKeys reads the hash keys again: a rotation of the master key that
// another process ran (rotate-keys) made a new one, which this process uses
// from then on. changed says whether there was one it didn't have.
func (s *Store) ReloadHashKeys(ctx context.Context) (changed bool, err error) {
	if s.ring == nil {
		return false, errors.New("store: the store has no keys")
	}
	keys, err := boxKeys(ctx, s.q, s.ring)
	if err != nil {
		return false, err
	}
	var hashes atrest.HashKeys
	for id, k := range keys {
		s.ring.keep(id, k)
		if k.purpose == purposeHash {
			hashes = append(hashes, k.key)
		}
	}
	old, err := oldHashKeys(ctx, s.q, s.ring)
	if err != nil {
		return false, err
	}
	hashes = append(hashes, old...)
	s.ring.hashMu.Lock()
	defer s.ring.hashMu.Unlock()
	changed = len(hashes) != len(s.ring.hashes) || len(hashes) > 0 && hashes[0].ID() != s.ring.hashes[0].ID()
	if changed {
		s.ring.hashes = hashes
	}
	return changed, nil
}

// FollowHashKeys reads the hash keys again once a minute until ctx ends: the
// server's tick. A rotation of the master key that rotate-keys runs beside the
// server makes a new hash key, and the server makes no new hash with the old
// one for more than a minute after it. A read that fails is said to logw and
// tried again at the next tick.
func (s *Store) FollowHashKeys(ctx context.Context, clk clock.Clock, logw io.Writer) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-clk.After(time.Minute):
		}
		if _, err := s.ReloadHashKeys(ctx); err != nil && ctx.Err() == nil {
			fmt.Fprintf(logw, "sheerglassd: reading the hash keys again: %v (tried again in a minute)\n", err)
		}
	}
}

// useHash makes k the active hash key, the one before it an earlier one.
func (r *keyring) useHash(k atrest.Key) {
	r.hashMu.Lock()
	defer r.hashMu.Unlock()
	r.hashes = append(atrest.HashKeys{k}, r.hashes...)
}

// boxKeys opens the active box and hash keys in q's data_keys.
func boxKeys(ctx context.Context, q Querier, r *keyring) (map[atrest.KeyID]dataKey, error) {
	out := map[atrest.KeyID]dataKey{}
	for _, purpose := range []string{purposeHash, purposeBox} {
		var rawID string
		var wrapped atrest.Sealed
		err := q.QueryRowContext(ctx, `SELECT id, wrapped FROM data_keys WHERE org_id='' AND purpose=? AND active=1`, purpose).Scan(&rawID, &wrapped)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("store: %s is missing from the database: it is damaged", keyName("", purpose))
		}
		if err != nil {
			return nil, fmt.Errorf("store: read %s: %w", keyName("", purpose), err)
		}
		id, k, err := r.unwrap(rawID, "", purpose, wrapped)
		if err != nil {
			return nil, fmt.Errorf("store: open %w", err)
		}
		out[id] = k
	}
	return out, nil
}

// OldTextBefore is the time before which an audit entry's text may quote
// Docker or another tool: when v0.18.0's migration was applied. Migration 0024
// rewrote such text everywhere else.
func (s *Store) OldTextBefore(ctx context.Context) (time.Time, error) {
	var v any
	if err := s.q.QueryRowContext(ctx, `SELECT old_text_before FROM at_rest WHERE id=1`).Scan(&v); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, fmt.Errorf("store: read when v0.18.0 was installed: %w", err)
	}
	at, ok := v.(int64)
	if !ok {
		at = math.MaxInt64 // damaged: every text counts as old, and none is shown
	}
	return time.Unix(0, at).UTC(), nil
}

// HashKey is the key new keyed hashes are made with. Opening the store opened
// it, so it is never the zero Key without an error.
func (s *Store) HashKey(ctx context.Context) (atrest.Key, error) {
	ks, err := s.HashKeys(ctx)
	if err != nil {
		return atrest.Key{}, err
	}
	return ks[0], nil
}

// HashKeys is every hash key, the active one first: what checks a stored
// keyed hash, whichever key made it.
func (s *Store) HashKeys(context.Context) (atrest.HashKeys, error) {
	if s.ring == nil {
		return nil, errors.New("store: the hash key is not open")
	}
	s.ring.hashMu.RLock()
	defer s.ring.hashMu.RUnlock()
	if len(s.ring.hashes) == 0 || s.ring.hashes[0].ID() == (atrest.KeyID{}) {
		return nil, errors.New("store: the hash key is not open")
	}
	return slices.Clone(s.ring.hashes), nil
}

// CheckKey refuses a master key that isn't the database's at path
// (ErrWrongMasterKey), or a database without its keys, and changes nothing.
// A database from before migration 0024 is checked with its vault keys; one
// that has none yet takes any key.
func CheckKey(ctx context.Context, path string, o Options) error {
	r, err := newKeyring(o)
	if err != nil {
		return err
	}
	path, err = resolvePath(path)
	if err != nil {
		return err
	}
	return readUnchanged(path, func(db *sql.DB) error { return checkKeys(ctx, db, r, o) })
}

func checkKeys(ctx context.Context, db Querier, r *keyring, o Options) error {
	has := func(table string) (bool, error) {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n); err != nil {
			return false, fmt.Errorf("store: read the database's keys: %w", err)
		}
		return n > 0, nil
	}
	if ok, err := has("data_keys"); err != nil {
		return err
	} else if ok {
		_, err := boxKeys(ctx, db, r)
		return err
	}
	if ok, err := has("secret_data_keys"); err != nil || !ok {
		return err
	}
	keys, err := oldVaultKeys(ctx, db, o)
	for _, k := range keys {
		clear(k.secret)
	}
	return err
}
