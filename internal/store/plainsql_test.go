package store

import (
	"bytes"
	"context"
	"database/sql"
	"slices"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest/plainsql"
)

// plainDB is tx for SQL on the plain columns' old names.
func plainDB(ctx context.Context, tx *Store) plainsql.DB {
	d := plainsql.DB{Q: tx.q,
		Seal: func(c plainsql.Column, org string, row []any, plain []byte) (any, error) {
			return tx.sealText(ctx, c.Table, c.New, org, string(plain), row...)
		},
		Open: func(c plainsql.Column, org string, row []any, sealed []byte) ([]byte, error) {
			var v atrest.Sealed
			if len(sealed) > 0 {
				if err := v.Scan(sealed); err != nil {
					return nil, err
				}
			}
			s, err := tx.openText(ctx, c.Table, c.New, org, v, row...)
			return []byte(s), err
		},
	}
	for _, c := range SealedColumns {
		d.Columns = append(d.Columns, plainsql.Column{Table: c.Table, Old: c.Old, New: c.New, Org: c.Org, Row: c.Row})
	}
	return d
}

// execPlain runs q, which may name plain columns by their old names.
func execPlain(s *Store, q string, args ...any) error {
	ctx := context.Background()
	return s.Tx(ctx, func(tx *Store) error { return plainDB(ctx, tx).Exec(ctx, q, args...) })
}

// plainOf is the opened values of a plain column in the rows where selects.
func plainOf(t testing.TB, s *Store, table, old, where string, args ...any) []string {
	t.Helper()
	ctx := context.Background()
	out, err := plainDB(ctx, s).Get(ctx, table, old, where, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// openRow replaces, in a row read raw, each encrypted column by its plain
// one: the name in cols and the opened text in vals.
func openRow(t testing.TB, s *Store, table string, cols []string, vals []any) {
	t.Helper()
	for _, c := range SealedColumns {
		if c.Table != table || c.Old == "" {
			continue
		}
		at := func(name string) any { return vals[slices.Index(cols, name)] }
		org, key := "", []any{}
		if c.Org != "" {
			org = at(c.Org).(string)
		}
		for _, k := range c.Row {
			key = append(key, at(k))
		}
		var v atrest.Sealed
		if err := v.Scan(at(c.New)); err != nil {
			t.Fatalf("%s.%s %v: %v", table, c.New, key, err)
		}
		text, err := s.openText(context.Background(), table, c.New, org, v, key...)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.Index(cols, c.New)
		cols[i], vals[i] = c.Old, text
	}
}

// sealOldVault gives each secret planted as x'00' in a database from before
// migration 0024 a value the vault of that time made, and its organisation a
// vault key.
func sealOldVault(t testing.TB, db *sql.DB) {
	t.Helper()
	rows, err := db.Query(`SELECT org_id, app, name FROM secrets WHERE ciphertext=x'00'`)
	if err != nil {
		t.Fatal(err)
	}
	var all [][3]string
	for rows.Next() {
		var r [3]string
		if err := rows.Scan(&r[0], &r[1], &r[2]); err != nil {
			t.Fatal(err)
		}
		all = append(all, r)
	}
	rows.Close()
	key := bytes.Repeat([]byte{3}, 32)
	for _, r := range all {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`INSERT OR IGNORE INTO secret_data_keys(org_id,wrapped,created_at) VALUES(?,?,1)`,
				[]any{r[0], sealOld(t, testOptions.Master, key, "sheerglass:datakey:"+r[0])}},
			{`UPDATE secrets SET ciphertext=? WHERE org_id=? AND app=? AND name=?`,
				[]any{sealOld(t, key, []byte("old secret"), r[0]+"/"+r[1]+"/"+r[2]), r[0], r[1], r[2]}},
		} {
			if _, err := db.Exec(q.sql, q.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// sealOld encrypts as the vault did before migration 0024.
func sealOld(t testing.TB, key, plain []byte, aad string) []byte {
	t.Helper()
	k, err := newGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{9}, k.NonceSize())
	return k.Seal(nonce, nonce, plain, []byte(aad))
}
