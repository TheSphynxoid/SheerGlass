package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The hashes of something short or known enough to be guessed are stored
// keyed (atrest.Key.Hash), so that nobody with the database alone can test a
// guess. The text under the key is the unkeyed hash that was stored before
// v0.20.0, so migration 0024 could convert every row where it lies. The
// server computes that hash from what came in, and only the store's own
// methods put the key on it. A stored hash sent back as a hash matches nothing.
//
// Who can also make requests, and then reads the database, could compare the
// hash of a guess of their own with someone else's. So a hash is bound to its
// place (keyedHash.place): equal texts of two places have unlike hashes. Two
// purposes need none. The text of an email code's hash names the account and
// what it is. A user code is drawn by the server, so nobody can have a guess
// hashed, and its row is found by the hash alone.

// What a keyed hash is of (atrest.Key.Hash's purpose).
const (
	hashRequest   = "request"
	hashCommand   = "command"
	hashEmailCode = "email-code" // the link's token too
	hashUserCode  = "user-code"
	hashPlace     = "place"
)

// keyedHash is a column of keyed hashes; "" stays "". place is the columns that
// say where the row is, in the order in which keyed's callers give them. The app
// of a known command is not among them: a rename keeps the command known.
type keyedHash struct {
	table, column, purpose string
	place                  []string
}

// keyedHashes is every such column that migration 0024 converts.
var keyedHashes = []keyedHash{
	{"approval_holds", "request_hash", hashRequest, []string{"id"}},
	{"approved_commands", "argv_hash", hashCommand, []string{"org_id", "account_id"}},
	{"email_verifications", "token_hash", hashEmailCode, nil},
	{"email_verifications", "code_hash", hashEmailCode, nil},
	{"oauth_codes", "user_code_hash", hashUserCode, nil},
}

// keyedFromTheStart is every column of keyed hashes made after migration
// 0024, keyed by its first row: none to convert.
var keyedFromTheStart = []keyedHash{
	{"account_places", "place", hashPlace, []string{"account_id"}},
	// A database query's fingerprint, the audit's sql_fp: the api keys it
	// ("audit-sql") over the organisation, the app's id, the resource and
	// the SQL, which say where it is.
	{"runs", "query_fp", "audit-sql", nil},
}

// placed is the text to key for hash at place.
func placed(hash string, place ...string) (string, error) {
	if len(place) == 0 {
		return hash, nil
	}
	b, err := json.Marshal(append(slices.Clone(place), hash))
	return string(b), err
}

// keyed is what is stored of hash, which the server has just computed, at
// place.
func (s *Store) keyed(ctx context.Context, purpose, hash string, place ...string) (string, error) {
	if hash == "" {
		return "", nil
	}
	k, err := s.HashKey(ctx)
	if err != nil {
		return "", err
	}
	text, err := placed(hash, place...)
	if err != nil {
		return "", err
	}
	return k.Hash(purpose, text), nil
}

// keyedAll is what may be stored of hash at place, under each hash key (a
// rotation of the master key leaves the older hashes as they are), as a JSON
// list for json_each: what a lookup compares a stored hash with.
func (s *Store) keyedAll(ctx context.Context, purpose, hash string, place ...string) (string, error) {
	if hash == "" {
		return "[]", nil
	}
	ks, err := s.HashKeys(ctx)
	if err != nil {
		return "", err
	}
	text, err := placed(hash, place...)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(ks.All(purpose, text))
	return string(b), err
}

// convertHashes puts the hash key on every row of keyedHashes, and checks
// each, read back, against the key as it is stored.
func (e *encrypter) convertHashes(ctx context.Context) error {
	key := e.active[purposeHash+"/"]
	type row struct {
		id   int64
		text string
	}
	for _, c := range keyedHashes {
		rows, err := e.tx.QueryContext(ctx, `SELECT `+strings.Join(append([]string{"rowid", c.column}, c.place...), ", ")+` FROM `+c.table+` WHERE `+c.column+`<>'' ORDER BY rowid`)
		if err != nil {
			return err
		}
		var all []row
		for rows.Next() {
			var r row
			var old string
			place := make([]string, len(c.place))
			dest := []any{&r.id, &old}
			for i := range place {
				dest = append(dest, &place[i])
			}
			err := rows.Scan(dest...)
			if err == nil {
				r.text, err = placed(old, place...)
			}
			if err != nil {
				rows.Close()
				return err
			}
			all = append(all, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		keys, err := boxKeys(ctx, e.tx, e.st.ring)
		if err != nil {
			return err
		}
		stored, ok := keys[key.ID()]
		if !ok {
			return errors.New("the hash key is not as it was stored")
		}
		for _, r := range all {
			if _, err := e.tx.ExecContext(ctx, `UPDATE `+c.table+` SET `+c.column+`=? WHERE rowid=?`, key.Hash(c.purpose, r.text), r.id); err != nil {
				return fmt.Errorf("%s.%s: %w", c.table, c.column, err)
			}
			var now string
			if err := e.tx.QueryRowContext(ctx, `SELECT `+c.column+` FROM `+c.table+` WHERE rowid=?`, r.id).Scan(&now); err != nil {
				return fmt.Errorf("%s.%s: %w", c.table, c.column, err)
			}
			if !stored.key.HashMatches(c.purpose, now, r.text) {
				return fmt.Errorf("%s.%s, row %d: the keyed hash is not of the old one", c.table, c.column, r.id)
			}
		}
	}
	return nil
}
