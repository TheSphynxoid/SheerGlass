package store

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// schemaColumns is every column of the database at path's schema, as
// "table.column".
func schemaColumns(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.db.Query(`SELECT m.name || '.' || p.name FROM sqlite_master m, pragma_table_info(m.name) p
		WHERE m.type='table' AND m.name NOT LIKE 'sqlite_%' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	have, err := scanColumn[string](rows)
	if err != nil {
		t.Fatal(err)
	}
	return have
}

// columnProblems is what is wrong with list against the columns have: a
// column not listed, one listed that isn't there, a kind that isn't one, and
// a public column without a reason that says one.
func columnProblems(list map[string]map[string]Column, have []string) []string {
	var bad []string
	listed := map[string]bool{}
	for t, cs := range list {
		for c, col := range cs {
			name := t + "." + c
			listed[name] = true
			if !slices.Contains(have, name) {
				bad = append(bad, name+" is listed and not in the schema")
			}
			switch col.Kind {
			case KindEncrypted, KindKeyedHash, KindRandomHash:
			case KindPublic:
				if why := strings.ToLower(strings.TrimSpace(col.Why)); len(strings.Fields(why)) < 4 || strings.Contains(why, "not secret") || strings.Contains(why, "not a secret") {
					bad = append(bad, name+" is public: say why in a sentence of its own (not \"not secret\")")
				}
			default:
				bad = append(bad, name+": kind "+col.Kind+" is none of the four")
			}
		}
	}
	for _, c := range have {
		t, col, _ := strings.Cut(c, ".")
		if strings.HasSuffix(col, "_enc") && list[t][col].Kind != KindEncrypted {
			bad = append(bad, c+" is named as encrypted and isn't listed as encrypted")
		}
		if !listed[c] {
			bad = append(bad, c+" is not in Columns: say how it is protected (encrypted, keyed-hash, random-hash, or public with why)")
		}
	}
	slices.Sort(bad)
	return bad
}

// TestEveryColumnListed: Columns and the real schema are equal, both ways,
// and each column is listed once.
func TestEveryColumnListed(t *testing.T) {
	s := openTest(t)
	for _, p := range columnProblems(Columns, schemaColumns(t, s)) {
		t.Error(p)
	}
	seen := map[string]int{}
	for _, g := range columnGroups {
		for _, c := range strings.Fields(g.columns) {
			seen[c]++
		}
	}
	for c, n := range seen {
		if n > 1 {
			t.Errorf("%s is listed %d times", c, n)
		}
	}
}

// TestColumnKindsHold: the encrypted columns are SealedColumns and
// data_keys.wrapped, each of SealedColumns has its CHECK in the schema, and
// the keyed hashes are the ones migration 0024 keys. The values themselves
// are checked on the sweep's database (internal/sweep).
func TestColumnKindsHold(t *testing.T) {
	s := openTest(t)
	var encrypted, keyed []string
	for tbl, cs := range Columns {
		for c, col := range cs {
			switch col.Kind {
			case KindEncrypted:
				encrypted = append(encrypted, tbl+"."+c)
			case KindKeyedHash:
				keyed = append(keyed, tbl+"."+c)
			}
		}
	}
	want := []string{"data_keys.wrapped"}
	for _, c := range SealedColumns {
		want = append(want, c.Table+"."+c.New)
	}
	slices.Sort(want)
	slices.Sort(encrypted)
	if !slices.Equal(encrypted, want) {
		t.Errorf("encrypted columns:\n%v\nwant SealedColumns and data_keys.wrapped:\n%v", encrypted, want)
	}
	var wantKeyed []string
	for _, k := range append(slices.Clone(keyedHashes), keyedFromTheStart...) {
		wantKeyed = append(wantKeyed, k.table+"."+k.column)
	}
	slices.Sort(wantKeyed)
	slices.Sort(keyed)
	if !slices.Equal(keyed, wantKeyed) {
		t.Errorf("keyed-hash columns %v, want those keyed at rest (keyedHashes) %v", keyed, wantKeyed)
	}
	var random []string
	for tbl, cs := range Columns {
		for c, col := range cs {
			if col.Kind == KindRandomHash {
				random = append(random, tbl+"."+c)
			}
		}
	}
	slices.Sort(random)
	if want := slices.Sorted(slices.Values(TokenHashColumns)); !slices.Equal(random, want) {
		t.Errorf("random-hash columns %v, want the columns of hashed tokens (TokenHashColumns) %v", random, want)
	}
	for _, c := range SealedColumns {
		var sql string
		if err := s.db.QueryRowContext(context.Background(), `SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, c.Table).Scan(&sql); err != nil {
			t.Fatal(err)
		}
		// The whole CHECK, as 0024 writes it: a weaker one fails.
		check := c.New + ` BLOB
    CHECK (` + c.New + ` IS NULL OR (typeof(` + c.New + `)='blob' AND length(` + c.New + `)>=39 AND substr(` + c.New + `,1,2)=x'5347' AND substr(` + c.New + `,3,1) BETWEEN x'01' AND x'1f'))`
		if !strings.Contains(sql, check) {
			t.Errorf("%s.%s has not the CHECK that refuses plain text:\n%s", c.Table, c.New, sql)
		}
	}
}

// TestColumnListCatches: a table with a column not in the list fails, as
// does a public column without a reason, or with "not secret" for one.
func TestColumnListCatches(t *testing.T) {
	s := openTest(t)
	if _, err := s.db.Exec(`CREATE TABLE planted (id TEXT PRIMARY KEY, note TEXT)`); err != nil {
		t.Fatal(err)
	}
	bad := columnProblems(Columns, schemaColumns(t, s))
	if !slices.Contains(bad, "planted.id is not in Columns: say how it is protected (encrypted, keyed-hash, random-hash, or public with why)") ||
		!slices.ContainsFunc(bad, func(p string) bool { return strings.HasPrefix(p, "planted.note ") }) {
		t.Errorf("a planted table goes unseen: %v", bad)
	}
	list := columnsOf([]columnGroup{
		{KindPublic, "an id SheerGlass made at random", "planted.id"},
		{KindPublic, "", "planted.note"},
	})
	if bad := columnProblems(list, []string{"planted.id", "planted.note"}); !slices.Equal(bad, []string{
		`planted.note is public: say why in a sentence of its own (not "not secret")`}) {
		t.Errorf("a public column without a reason: %v", bad)
	}
	list = columnsOf([]columnGroup{{KindPublic, "an id SheerGlass made at random", "planted.id"}, {KindPublic, "not secret", "planted.note"}})
	if bad := columnProblems(list, []string{"planted.id", "planted.note"}); len(bad) != 1 {
		t.Errorf("\"not secret\" passes as a reason: %v", bad)
	}
	list = columnsOf([]columnGroup{{KindPublic, "an id SheerGlass made at random", "planted.id"}, {KindPublic, "a token, said to be encrypted by its name", "planted.token_enc"}})
	if bad := columnProblems(list, []string{"planted.id", "planted.token_enc"}); len(bad) != 1 || !strings.Contains(bad[0], "named as encrypted") {
		t.Errorf("a plain *_enc column: %v", bad)
	}
	list = columnsOf([]columnGroup{{"secretish", "an id SheerGlass made at random", "planted.id"}, {KindRandomHash, "", "planted.note"}})
	if bad := columnProblems(list, []string{"planted.id", "planted.note"}); len(bad) != 1 || !strings.Contains(bad[0], "secretish") {
		t.Errorf("a kind that is none of the four: %v", bad)
	}
}
