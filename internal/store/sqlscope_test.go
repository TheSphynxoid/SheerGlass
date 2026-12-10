package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestOwnedTablesIn(t *testing.T) {
	for _, c := range []struct {
		name, q string
		want    []string
	}{
		{"plain select", `SELECT raw FROM specs WHERE org_id=?`, []string{"specs"}},
		{"lower case", `select raw from Specs where org_id=?`, []string{"specs"}},
		{"join", `SELECT d.id FROM deployments d JOIN specs s ON s.app=d.app LEFT JOIN nodes n ON 1`, []string{"deployments", "specs"}},
		{"comma list", `SELECT 1 FROM secrets a, overrides AS b, nodes WHERE 1`, []string{"secrets", "overrides"}},
		{"subquery", `SELECT * FROM (SELECT app FROM runs) x, job_state`, []string{"runs", "job_state"}},
		{"in subquery", `SELECT 1 FROM orgs WHERE id IN (SELECT org_id FROM members)`, []string{"members"}},
		{"insert or replace", `INSERT OR REPLACE INTO settings(org_id,key) VALUES(?,?)`, []string{"settings"}},
		{"replace into", `REPLACE INTO volume_usage VALUES(1)`, []string{"volume_usage"}},
		{"insert select", `INSERT INTO specs(org_id) SELECT 1 FROM specs`, []string{"specs"}},
		{"update", `UPDATE OR IGNORE backup_requests SET done_at=1`, []string{"backup_requests"}},
		{"upsert", `INSERT INTO members(org_id) VALUES(1) ON CONFLICT(org_id) DO UPDATE SET role=excluded.role`, []string{"members"}},
		{"delete", `DELETE FROM approved_commands WHERE 1`, []string{"approved_commands"}},
		{"double quoted", `SELECT 1 FROM "secrets"`, []string{"secrets"}},
		{"backquoted", "SELECT 1 FROM `audit`", []string{"audit"}},
		{"bracketed", `SELECT 1 FROM [apps]`, []string{"apps"}},
		{"schema qualified", `SELECT 1 FROM main.imports`, []string{"imports"}},
		{"string literal", `SELECT 'FROM secrets' FROM orgs WHERE name='x JOIN specs'`, nil},
		{"comment", "SELECT 1 FROM orgs -- FROM secrets\n/* JOIN specs */", nil},
		{"table function", `SELECT value FROM json_each(@sg_apps)`, nil},
		{"through", `SELECT permission FROM role_permissions JOIN roles ON 1`, []string{"role_permissions", "roles"}},
		{"box table", `SELECT 1 FROM accounts JOIN sessions ON 1`, nil},
	} {
		if got := ownedTablesIn(c.q); !slices.Equal(got, c.want) {
			t.Errorf("%s: ownedTablesIn = %v, want %v", c.name, got, c.want)
		}
	}
}

// seedScoped makes orgs o1 and o2 with apps a and b each, a spec for each
// app, and returns the ids of o1's apps by name.
func seedScoped(t *testing.T, s *Store) map[string]string {
	t.Helper()
	ctx := context.Background()
	ids := map[string]string{}
	for _, org := range []string{"o1", "o2"} {
		for _, app := range []string{"a", "b"} {
			a, err := s.EnsureApp(ctx, org, app)
			if err != nil {
				t.Fatal(err)
			}
			if org == "o1" {
				ids[app] = a.ID
			}
			if _, err := s.PutSpec(ctx, org, app, []byte(org+"/"+app), "d"); err != nil {
				t.Fatal(err)
			}
		}
	}
	return ids
}

var specsQ = `SELECT raw FROM specs WHERE org_id=@sg_org AND ` + AppPredicate("app") + ` ORDER BY app`

func TestScopedQRefuses(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ids := seedScoped(t, s)
	one := s.For(NewScope("o1", AppSet{IDs: []string{ids["a"]}}))
	every := s.For(NewScope("o1", AppSet{All: true}))

	type attempt struct {
		name    string
		q       string
		args    []any
		oneErr  error // what the handle on app a alone answers
		everyOK bool  // whether the all-apps handle runs it
	}
	insertSecret := `INSERT OR REPLACE INTO secrets(org_id,app,name,ciphertext,source,set_by,set_at) VALUES(@sg_org,@app,'n',x'00','t','t',0)`
	for _, c := range []attempt{
		{"no org marker", `SELECT raw FROM specs WHERE org_id='o1'`, nil, ErrUnscopedSQL, false},
		{"no app predicate", `SELECT raw FROM specs WHERE org_id=@sg_org`, nil, ErrUnscopedSQL, false},
		{"argument named sg_org", specsQ, []any{sql.Named("sg_org", "o2")}, ErrUnscopedSQL, false},
		{"argument named SG_ALL", specsQ, []any{sql.Named("SG_ALL", 1)}, ErrUnscopedSQL, false},
		{"positional argument", specsQ + ` LIMIT ?`, []any{1}, ErrUnscopedSQL, false},
		{"two statements", specsQ + `; DELETE FROM specs WHERE org_id=@sg_org AND ` + AppPredicate("app"), nil, ErrUnscopedSQL, false},
		{"join with one org marker", `SELECT d.id FROM specs s JOIN deployments d ON d.app=s.app WHERE s.org_id=@sg_org AND ` +
			AppPredicate("s.app") + ` AND ` + AppPredicate("d.app"), nil, ErrUnscopedSQL, false},
		{"through table alone", `SELECT permission FROM role_permissions WHERE role_id=@r`, []any{sql.Named("r", "x")}, ErrUnscopedSQL, false},
		{"insert without app argument", strings.Replace(insertSecret, "@app", "'b'", 1), nil, ErrUnscopedSQL, false},
		{"insert into another app", insertSecret, []any{sql.Named("app", "b")}, ErrOutOfScope, true},
		{"insert into a pseudo-app", insertSecret, []any{sql.Named("app", "_platform")}, ErrOutOfScope, true},
		{"audit for another app", `INSERT INTO audit(org_id,seq,actor,action,target,data,at,prev_hash,hash,app_id)
			VALUES(@sg_org,99,'t','t','t','{}',0,'','',@app_id)`, []any{sql.Named("app_id", ids["b"])}, ErrOutOfScope, true},
		{"insert into the handle's app", insertSecret, []any{sql.Named("app", "a")}, nil, true},
		{"scoped read", specsQ, nil, nil, true},
	} {
		_, err := one.Q().ExecContext(ctx, c.q, c.args...)
		if !errors.Is(err, c.oneErr) || (c.oneErr == nil && err != nil) {
			t.Errorf("%s: app-a handle Exec = %v, want %v", c.name, err, c.oneErr)
		}
		if c.oneErr != nil {
			var x any
			if err := one.Q().QueryRowContext(ctx, c.q, c.args...).Scan(&x); !errors.Is(err, c.oneErr) {
				t.Errorf("%s: app-a handle QueryRow = %v, want %v", c.name, err, c.oneErr)
			}
			if rows, err := one.Q().QueryContext(ctx, c.q, c.args...); !errors.Is(err, c.oneErr) {
				if rows != nil {
					rows.Close()
				}
				t.Errorf("%s: app-a handle Query = %v, want %v", c.name, err, c.oneErr)
			}
		}
		if _, err := every.Q().ExecContext(ctx, c.q, c.args...); (err == nil) != c.everyOK {
			t.Errorf("%s: all-apps handle Exec = %v, want ok %v", c.name, err, c.everyOK)
		}
	}

	// A refusal names the table, never an argument's value.
	_, err := one.Q().ExecContext(ctx, `SELECT raw FROM specs WHERE org_id=@x`, sql.Named("x", "hunter2"))
	if err == nil || !strings.Contains(err.Error(), "specs") || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("refusal = %v; want it to name specs and not the argument", err)
	}

	// No organisation: nothing at all.
	if _, err := s.For(Scope{}).Q().ExecContext(ctx, `SELECT 1`); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("handle with no organisation: %v, want ErrOutOfScope", err)
	}
}

func TestScopedQBindsScope(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ids := seedScoped(t, s)

	read := func(h *Scoped) []string {
		t.Helper()
		rows, err := h.Q().QueryContext(ctx, specsQ)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				t.Fatal(err)
			}
			out = append(out, string(raw))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, c := range []struct {
		name string
		sc   Scope
		want []string
	}{
		{"org 1, app a", NewScope("o1", AppSet{IDs: []string{ids["a"]}}), []string{"o1/a"}},
		{"org 1, every app", NewScope("o1", AppSet{All: true}), []string{"o1/a", "o1/b"}},
		{"org 1, no app", NewScope("o1", AppSet{}), nil},
		{"org 2 with org 1's app id", NewScope("o2", AppSet{IDs: []string{ids["a"]}}), nil},
		{"org 2, every app", NewScope("o2", AppSet{All: true}), []string{"o2/a", "o2/b"}},
	} {
		if got := read(s.For(c.sc)); !slices.Equal(got, c.want) {
			t.Errorf("%s: rows = %v, want %v", c.name, got, c.want)
		}
	}

	// The vault's pseudo-apps: an all-apps handle reaches them, no other.
	if err := s.For(NewScope("o1", AppSet{All: true})).CheckApp("_platform"); err != nil {
		t.Errorf("all-apps handle refused _platform: %v", err)
	}
	if err := s.For(NewScope("o1", AppSet{IDs: []string{ids["a"], ids["b"]}})).CheckApp("_platform"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("app handle reached _platform: %v", err)
	}

	// The handle keeps its scope inside a transaction, and its writes land
	// in its organisation.
	h := s.For(NewScope("o1", AppSet{IDs: []string{ids["a"]}}))
	err := h.Tx(ctx, func(tx *Scoped) error {
		if got := read(tx); !slices.Equal(got, []string{"o1/a"}) {
			t.Errorf("in Tx: rows = %v", got)
		}
		_, err := tx.Q().ExecContext(ctx, `INSERT INTO specs(org_id,app,version,raw,digest,created_at)
			VALUES(@sg_org,@app,2,'o1/a2','d',0)`, sql.Named("app", "a"))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := read(h); !slices.Equal(got, []string{"o1/a", "o1/a2"}) {
		t.Errorf("after Tx: rows = %v", got)
	}

	// A node handle binds its organisation and node.
	n := s.ForNode("o1", "n1")
	if _, err := n.Q().ExecContext(ctx, `SELECT 1 FROM backup_requests WHERE org_id=@sg_org`); !errors.Is(err, ErrUnscopedSQL) {
		t.Errorf("node statement without @sg_node: %v", err)
	}
	var count int
	if err := n.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_requests WHERE org_id=@sg_org AND node_id=@sg_node`).Scan(&count); err != nil {
		t.Errorf("node statement: %v", err)
	}
}
