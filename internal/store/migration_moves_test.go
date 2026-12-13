package store

import (
	"context"
	"database/sql"
	"slices"
	"testing"
)

// TestMigration0022: a database at 0021 with o1's apps galerie and shop
// (galerie legacy-named) and o2's shop. After 0022 every app is settled
// (no state, state_at 0) and its data identity is what was derived until
// now, its organisation and its name; names, ids and naming modes are as
// they were.
func TestMigration0022(t *testing.T) {
	s := openAtVersion(t, 21, func(db *sql.DB) {
		for _, q := range []string{
			`INSERT INTO orgs(id,slug,name,created_at) VALUES('o1','one','one',1),('o2','two','two',1)`,
			`INSERT INTO apps(id,org_id,name,created_at,names) VALUES('id-galerie','o1','galerie',1,'legacy'),
				('id-shop','o1','shop',2,'prefixed'),('id-o2-shop','o2','shop',3,'prefixed')`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	})
	ctx := context.Background()
	rows, err := s.db.QueryContext(ctx, `SELECT id||'|'||org_id||'|'||name||'|'||names||'|'||state||'|'||state_at||'|'||data_org||'|'||data_name
		FROM apps ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		got = append(got, v)
	}
	want := []string{
		"id-galerie|o1|galerie|legacy||0|o1|galerie",
		"id-o2-shop|o2|shop|prefixed||0|o2|shop",
		"id-shop|o1|shop|prefixed||0|o1|shop",
	}
	if !slices.Equal(got, want) {
		t.Errorf("apps after 0022 = %v, want %v", got, want)
	}
	if d, err := scopeAll(s, "o1").AppData(ctx, "galerie"); err != nil || d != (DataIdentity{"o1", "galerie"}) {
		t.Errorf("AppData(galerie) = %v, %v; want {o1 galerie}", d, err)
	}
	if got, err := scopeAll(s, "o1").AppsInState(ctx); err != nil || len(got) != 0 {
		t.Errorf("AppsInState after 0022 = %v, %v; want none", got, err)
	}
	// The identity is one app's: two apps cannot share a data path, nor a
	// data name in one organisation.
	for _, q := range []string{
		`UPDATE apps SET data_name='galerie' WHERE id='id-shop'`,
		`UPDATE apps SET data_org='o1' WHERE id='id-o2-shop'`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err == nil {
			t.Errorf("%s: accepted, want a unique index refusal", q)
		}
	}
}

// TestMigration0022CreatedAt: the apps 0020 filled in (created_at at or
// before the time 0020 was applied) predate every entry from before app
// ids, so their created_at becomes 0; an app created since keeps its time.
// The other organisation's apps alike.
func TestMigration0022CreatedAt(t *testing.T) {
	const applied = int64(1_000_000_000_000)
	s := openAtVersion(t, 21, func(db *sql.DB) {
		for _, q := range []string{
			`UPDATE schema_migrations SET applied_at=1000000000000 WHERE version=20`,
			`INSERT INTO orgs(id,slug,name,created_at) VALUES('o1','one','one',1),('o2','two','two',1)`,
			`INSERT INTO apps(id,org_id,name,created_at) VALUES('id-galerie','o1','galerie',999000000000),
				('id-shop','o1','shop',1000000000000),('id-new','o1','new',1000000000001),
				('id-o2-shop','o2','shop',999000000000),('id-o2-new','o2','new',2000000000000)`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	})
	got := map[string]int64{}
	rows, err := s.db.QueryContext(context.Background(), `SELECT id, created_at FROM apps`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var at int64
		if err := rows.Scan(&id, &at); err != nil {
			t.Fatal(err)
		}
		got[id] = at
	}
	want := map[string]int64{"id-galerie": 0, "id-shop": 0, "id-new": applied + 1, "id-o2-shop": 0, "id-o2-new": 2 * applied}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: created_at %d, want %d", id, got[id], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("apps after 0022: %v", got)
	}
}
