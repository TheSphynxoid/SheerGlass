package store

import (
	"context"
	"errors"
	"fmt"
)

// The hashes of something short or known enough to be guessed are stored
// keyed (atrest.Key.Hash), so that nobody with the database alone can test a
// guess. The text under the key is the unkeyed hash that was stored before
// v0.19.0, so migration 0024 could convert every row where it lies. The
// server computes that hash from what came in, and only the store's own
// methods put the key on it. A stored hash sent back as a hash matches nothing.

// What a keyed hash is of (atrest.Key.Hash's purpose).
const (
	hashRequest   = "request"
	hashCommand   = "command"
	hashEmailCode = "email-code" // the link's token too
	hashUserCode  = "user-code"
)

// keyedHash is a column of keyed hashes; "" stays "".
type keyedHash struct{ table, column, purpose string }

// keyedHashes is every such column that migration 0024 converts.
var keyedHashes = []keyedHash{
	{"approval_holds", "request_hash", hashRequest},
	{"approved_commands", "argv_hash", hashCommand},
	{"email_verifications", "token_hash", hashEmailCode},
	{"email_verifications", "code_hash", hashEmailCode},
	{"oauth_codes", "user_code_hash", hashUserCode},
}

// keyed is what is stored of hash, which the server has just computed.
func (s *Store) keyed(ctx context.Context, purpose, hash string) (string, error) {
	if hash == "" {
		return "", nil
	}
	k, err := s.HashKey(ctx)
	if err != nil {
		return "", err
	}
	return k.Hash(purpose, hash), nil
}

// convertHashes puts the hash key on every row of keyedHashes, and checks
// each, read back, against the key as it is stored.
func (e *encrypter) convertHashes(ctx context.Context) error {
	key := e.active[purposeHash+"/"]
	type row struct {
		id  int64
		old string
	}
	for _, c := range keyedHashes {
		rows, err := e.tx.QueryContext(ctx, `SELECT rowid, `+c.column+` FROM `+c.table+` WHERE `+c.column+`<>'' ORDER BY rowid`)
		if err != nil {
			return err
		}
		var all []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.old); err != nil {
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
			if _, err := e.tx.ExecContext(ctx, `UPDATE `+c.table+` SET `+c.column+`=? WHERE rowid=?`, key.Hash(c.purpose, r.old), r.id); err != nil {
				return fmt.Errorf("%s.%s: %w", c.table, c.column, err)
			}
			var now string
			if err := e.tx.QueryRowContext(ctx, `SELECT `+c.column+` FROM `+c.table+` WHERE rowid=?`, r.id).Scan(&now); err != nil {
				return fmt.Errorf("%s.%s: %w", c.table, c.column, err)
			}
			if !stored.key.HashMatches(c.purpose, now, r.old) {
				return fmt.Errorf("%s.%s, row %d: the keyed hash is not of the old one", c.table, c.column, r.id)
			}
		}
	}
	return nil
}
