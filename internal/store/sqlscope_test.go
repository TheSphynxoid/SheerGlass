package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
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
		{"parenthesised table", `SELECT raw FROM (specs)`, []string{"specs"}},
		{"parenthesised join", `SELECT raw FROM (specs s JOIN deployments d ON 1)`, []string{"specs", "deployments"}},
		{"join of a parenthesised table", `SELECT raw FROM orgs JOIN (specs) ON 1`, []string{"specs"}},
		{"after INDEXED BY", `SELECT raw FROM orgs INDEXED BY i, specs`, []string{"specs"}},
		{"temp schema", `SELECT 1 FROM temp.secrets`, []string{"secrets"}},
		{"qualified column", `SELECT t.apps, t.secrets FROM orgs t`, nil},
		{"qualifier", `SELECT specs.app FROM orgs`, nil},
		{"compared column", `SELECT 1 FROM orgs WHERE apps='[]'`, nil},
		{"insert column list", `INSERT INTO invites(hash,apps) VALUES(1,2)`, []string{"invites"}},
		{"bare column", `SELECT apps FROM api_tokens`, []string{"apps", "api_tokens"}},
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
			a, err := scopeAll(s, org).EnsureApp(ctx, app)
			if err != nil {
				t.Fatal(err)
			}
			if org == "o1" {
				ids[app] = a.ID
			}
			if _, err := scopeAll(s, org).PutSpec(ctx, app, []byte(org+"/"+app), "d"); err != nil {
				t.Fatal(err)
			}
		}
	}
	return ids
}

var specsQ = `SELECT raw_enc FROM specs WHERE org_id=@sg_org AND ` + AppPredicate("app") + ` ORDER BY app`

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
	insertSecret := `INSERT OR IGNORE INTO secrets(org_id,app,name,value_enc,source,set_by,set_at) VALUES(@sg_org,@app,'n',NULL,'t','t',0)`
	for _, c := range []attempt{
		{"no org marker", `SELECT raw_enc FROM specs WHERE org_id='o1'`, nil, ErrUnscopedSQL, false},
		{"no app predicate", `SELECT raw_enc FROM specs WHERE org_id=@sg_org`, nil, ErrUnscopedSQL, false},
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
		{"audit for another app", `INSERT INTO audit(org_id,seq,actor,action,target,data_enc,at,prev_hash,hash,app_id)
			VALUES(@sg_org,99,'t','t','t',NULL,0,'','',@app_id)`, []any{sql.Named("app_id", ids["b"])}, ErrOutOfScope, true},
		{"audit at organisation level", `INSERT INTO audit(org_id,seq,actor,action,target,data_enc,at,prev_hash,hash,app_id)
			VALUES(@sg_org,100,'t','t','t',NULL,0,'','',@app_id)`, []any{sql.Named("app_id", "")}, ErrOutOfScope, true},

		// The review's bypasses, each refused whatever the scope.
		{"parenthesised table", `SELECT raw_enc FROM (specs)`, nil, ErrUnscopedSQL, false},
		{"parenthesised join", `SELECT raw_enc FROM (specs s JOIN deployments d ON 1)`, nil, ErrUnscopedSQL, false},
		{"join of a parenthesised table", `SELECT raw_enc FROM orgs JOIN (specs) ON 1`, nil, ErrUnscopedSQL, false},
		{"after INDEXED BY", `SELECT raw_enc FROM orgs INDEXED BY i, specs WHERE orgs.id=@sg_org`, nil, ErrUnscopedSQL, false},
		{"schema-qualified table", `SELECT raw_enc FROM main.specs`, nil, ErrUnscopedSQL, false},
		{"literal app in an INSERT", `INSERT INTO specs(org_id,app,version,raw_enc,digest,created_at) VALUES(@sg_org,'b',9,'evil','d',0)`,
			[]any{sql.Named("app", "a")}, ErrUnscopedSQL, false},
		{"other argument as the app", `INSERT INTO specs(org_id,app,version,raw_enc,digest,created_at) VALUES(@sg_org,@other,9,'evil','d',0)`,
			[]any{sql.Named("app", "a"), sql.Named("other", "b")}, ErrUnscopedSQL, false},
		{"org slot not the marker", `INSERT INTO specs(org_id,app,version,raw_enc,digest,created_at) VALUES(@o,@app,9,@sg_org,'d',0)`,
			[]any{sql.Named("app", "a"), sql.Named("o", "o2")}, ErrUnscopedSQL, false},
		{"multi-row VALUES with a literal app", `INSERT INTO specs(org_id,app,version,raw_enc,digest,created_at)
			VALUES(@sg_org,@app,9,NULL,'d',0),(@sg_org,'b',9,'evil','d',0)`, []any{sql.Named("app", "a")}, ErrUnscopedSQL, false},
		{"INSERT … SELECT", `INSERT INTO specs(org_id,app,version,raw_enc,digest,created_at) SELECT @sg_org,@app,9,'evil','d',0`,
			[]any{sql.Named("app", "a")}, ErrUnscopedSQL, false},
		{"INSERT without a column list", `INSERT INTO specs VALUES(@sg_org,@app,9,'evil','d',0)`, []any{sql.Named("app", "a")}, ErrUnscopedSQL, false},
		{"upsert on apps", `INSERT INTO apps(id,org_id,name,created_at) VALUES(@id,@sg_org,'b',0)
			ON CONFLICT(org_id,name) DO UPDATE SET created_at=42`, []any{sql.Named("id", ids["a"])}, ErrUnscopedSQL, false},
		{"OR REPLACE", strings.Replace(insertSecret, "OR IGNORE", "OR REPLACE", 1), []any{sql.Named("app", "a")}, ErrUnscopedSQL, false},
		{"UPDATE OR REPLACE", `UPDATE OR REPLACE specs SET version=1 WHERE org_id=@sg_org AND ` + AppPredicate("app"), nil, ErrUnscopedSQL, false},
		{"REPLACE", `REPLACE INTO specs(org_id,app,version,raw_enc,digest,created_at) VALUES(@sg_org,@app,9,NULL,'d',0)`,
			[]any{sql.Named("app", "a")}, ErrUnscopedSQL, false},
		{"org_id<>@sg_org", `SELECT raw_enc FROM specs WHERE org_id<>@sg_org AND ` + AppPredicate("app"), nil, ErrUnscopedSQL, false},
		{"OR 1", `SELECT raw_enc FROM specs WHERE org_id=@sg_org AND ` + AppPredicate("app") + ` OR 1`, nil, ErrUnscopedSQL, false},
		{"marker in the select list", `SELECT @sg_org, raw_enc FROM specs WHERE ` + AppPredicate("app"), nil, ErrUnscopedSQL, false},
		{"marker in a subquery only", `SELECT raw_enc FROM specs WHERE EXISTS (SELECT 1 FROM orgs WHERE org_id=@sg_org) AND ` + AppPredicate("app"), nil, ErrUnscopedSQL, false},
		{"predicate on the wrong alias", `SELECT 1 FROM specs s JOIN deployments d ON d.org_id=@sg_org AND ` + AppPredicate("s.app") +
			` WHERE s.org_id=@sg_org AND ` + AppPredicate("s.app"), nil, ErrUnscopedSQL, false},
		{"SET app=", `UPDATE specs SET app=@x WHERE org_id=@sg_org AND ` + AppPredicate("app"), []any{sql.Named("x", "b")}, ErrUnscopedSQL, false},
		{"SET org_id=", `UPDATE specs SET digest='e', org_id=@x WHERE org_id=@sg_org AND ` + AppPredicate("app"), []any{sql.Named("x", "o2")}, ErrUnscopedSQL, false},
		{"SET a row value", `UPDATE specs SET (digest,app)=('e','b') WHERE org_id=@sg_org AND ` + AppPredicate("app"), nil, ErrUnscopedSQL, false},
		{"upper-case org marker", `SELECT raw_enc FROM specs WHERE org_id=@SG_ORG AND ` + AppPredicate("app"), nil, ErrUnscopedSQL, false},
		{"upper-case app marker", `SELECT raw_enc FROM specs WHERE org_id=@sg_org AND ` + strings.Replace(AppPredicate("app"), "@sg_apps", "@SG_APPS", 1), nil, ErrUnscopedSQL, false},
		{"another sigil on a marker", `SELECT raw_enc FROM specs WHERE org_id=:sg_org AND ` + AppPredicate("app"), nil, ErrUnscopedSQL, false},
		{"ATTACH", `ATTACH 'x.db' AS y`, nil, ErrUnscopedSQL, false},

		// The re-review's bypasses (round 3).
		{"RIGHT JOIN with the markers in ON", `SELECT s.raw_enc FROM orgs o RIGHT JOIN specs s ON s.org_id=@sg_org AND ` + AppPredicate("s.app"),
			nil, ErrUnscopedSQL, false},
		{"FULL JOIN with the markers in ON", `SELECT s.raw_enc FROM orgs o FULL OUTER JOIN specs s ON s.org_id=@sg_org AND ` + AppPredicate("s.app"),
			nil, ErrUnscopedSQL, false},
		{"duplicate app argument", insertSecret, []any{sql.Named("app", "b"), sql.Named("app", "a")}, ErrUnscopedSQL, false},
		{"duplicate argument, other case", insertSecret, []any{sql.Named("app", "a"), sql.Named("APP", "b")}, ErrUnscopedSQL, false},
		{"sqlite_dbpage read", `SELECT count(*), sum(instr(data,'o2/a')>0) FROM sqlite_dbpage`, nil, ErrUnscopedSQL, false},
		{"sqlite_dbpage update", `UPDATE sqlite_dbpage SET data=data WHERE pgno=1`, nil, ErrUnscopedSQL, false},
		{"quoted sqlite_dbpage", `SELECT data FROM "SQLITE_DBPAGE"`, nil, ErrUnscopedSQL, false},
		{"dbstat", `SELECT * FROM dbstat`, nil, ErrUnscopedSQL, false},
		{"pragma function", `SELECT name FROM pragma_table_info('specs')`, nil, ErrUnscopedSQL, false},
		{"NUL hides the WHERE", "SELECT raw_enc FROM specs\x00 WHERE org_id=@sg_org AND " + AppPredicate("app"), nil, ErrUnscopedSQL, false},
		{"NUL hides an UPDATE's WHERE", "UPDATE specs SET digest='pwn'\x00 WHERE org_id=@sg_org AND " + AppPredicate("app"), nil, ErrUnscopedSQL, false},

		// Round 4: a Tcl-style parameter that SQLite and the check read apart.
		{"Tcl-style parameter hides OR 1", `SELECT raw_enc FROM specs WHERE org_id=@sg_org AND ` + AppPredicate("app") + ` AND @x([) OR 1 --])`,
			[]any{sql.Named("x([)", 1)}, ErrUnscopedSQL, false},
		{"Tcl-style parameter hides sqlite_dbpage", `SELECT @x([),count(*),sum(instr(data,'o2/a')>0) FROM sqlite_dbpage --])`,
			[]any{sql.Named("x([)", 1)}, ErrUnscopedSQL, false},
		{"Tcl-style parameter with ::", `SELECT raw_enc FROM specs WHERE org_id=@sg_org AND ` + AppPredicate("app") + ` AND $x::y`,
			nil, ErrUnscopedSQL, false},
		{"LEFT JOIN with the owned table on the right", `SELECT s.raw_enc FROM (SELECT 1 AS x) o LEFT JOIN specs s ON s.org_id=@sg_org AND ` + AppPredicate("s.app"),
			nil, nil, true},

		// The box's tables are never reached through a handle, markers or not.
		{"a box table", `SELECT name FROM accounts`, nil, ErrUnscopedSQL, false},
		{"a box table beside an owned one", `SELECT m.role FROM members m JOIN accounts a ON a.id=m.account_id WHERE m.org_id=@sg_org`,
			nil, ErrUnscopedSQL, false},
		{"a box table with an org column", `DELETE FROM sessions WHERE org_id=@sg_org`, nil, ErrUnscopedSQL, false},
		{"a box table in a subquery", `SELECT raw_enc FROM specs WHERE org_id=@sg_org AND ` + AppPredicate("app") +
			` AND EXISTS (SELECT 1 FROM orgs WHERE id=@sg_org)`, nil, ErrUnscopedSQL, false},
		{"a box table reached through an owned one", `DELETE FROM refresh_tokens WHERE grant_id IN (SELECT id FROM agent_grants WHERE org_id=@sg_org)`,
			nil, ErrUnscopedSQL, false},
		{"a node ring table", `SELECT body FROM assignments WHERE org_id=@sg_org`, nil, ErrUnscopedSQL, false},
		{"a quoted box table", `SELECT 1 FROM "login_attempts"`, nil, ErrUnscopedSQL, false},

		// Statements in the narrow forms run.
		{"scoped join", `SELECT d.id FROM specs s JOIN deployments d ON d.org_id=@sg_org AND ` + AppPredicate("d.app") +
			` WHERE s.org_id=@sg_org AND ` + AppPredicate("s.app"), nil, nil, true},
		{"scoped update", `UPDATE specs SET digest='e' WHERE org_id=@sg_org AND ` + AppPredicate("app"), nil, nil, true},
		{"multi-row VALUES", `INSERT OR IGNORE INTO specs(org_id,app,version,raw_enc,digest,created_at)
			VALUES(@sg_org,@app,9,NULL,'d',0),(@sg_org,@app,10,NULL,'d',0)`, []any{sql.Named("app", "a")}, nil, true},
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

	// No attempt, on either handle of o1, changed anything in o2.
	var n int
	if err := s.q.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM specs WHERE org_id='o2' AND (digest<>'d' OR version<>1))
		+ (SELECT COUNT(*) FROM secrets WHERE org_id='o2')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d rows of o2 written through o1's handles", n)
	}

	// A refusal names the table, never an argument's value.
	_, err := one.Q().ExecContext(ctx, `SELECT raw_enc FROM specs WHERE org_id=@x`, sql.Named("x", "hunter2"))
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
		rows, err := h.Q().QueryContext(ctx, strings.Replace(specsQ, "raw_enc", "org_id || '/' || app || CASE version WHEN 1 THEN '' ELSE version END", 1))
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
		_, err := tx.Q().ExecContext(ctx, `INSERT INTO specs(org_id,app,version,raw_enc,digest,created_at)
			VALUES(@sg_org,@app,2,NULL,'d',0)`, sql.Named("app", "a"))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := read(h); !slices.Equal(got, []string{"o1/a", "o1/a2"}) {
		t.Errorf("after Tx: rows = %v", got)
	}

	// @sg_app_ids leaves out pseudo-apps: an apps row named _x is never in
	// an app-scoped handle's ids, though its id is in the scope.
	var pid string
	if err := s.q.QueryRowContext(ctx, `INSERT INTO apps(id,org_id,name,created_at) VALUES('pseudo','o1','_platform',0) RETURNING id`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	appsQ := `SELECT name FROM apps WHERE org_id=@sg_org AND ` + AppIDPredicate("id") + ` ORDER BY name`
	names := func(h *Scoped) []string {
		t.Helper()
		rows, err := h.Q().QueryContext(ctx, appsQ)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			out = append(out, n)
		}
		return out
	}
	if got := names(s.For(NewScope("o1", AppSet{IDs: []string{ids["a"], pid}}))); !slices.Equal(got, []string{"a"}) {
		t.Errorf("app handle over a and a pseudo-app's id: apps = %v, want [a]", got)
	}
	if got := names(s.For(NewScope("o1", AppSet{All: true}))); !slices.Equal(got, []string{"_platform", "a", "b"}) {
		t.Errorf("all-apps handle: apps = %v", got)
	}

	// A node handle binds its node and the organisations it is granted to.
	if err := s.GrantNode(ctx, "n1", "o1", "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	n := s.ForNode("n1")
	nodeOrgs := NodeOrgPredicate("org_id")
	for name, q := range map[string]string{
		"without @sg_node":         `SELECT 1 FROM backup_requests WHERE ` + nodeOrgs,
		"with @sg_org":             `SELECT 1 FROM backup_requests WHERE org_id=@sg_org AND node_id=@sg_node`,
		"with the org predicate":   `SELECT 1 FROM backup_requests WHERE ` + nodeOrgs + ` AND org_id=@sg_org AND node_id=@sg_node`,
		"without the node orgs":    `SELECT 1 FROM backup_requests WHERE node_id=@sg_node`,
		"node orgs under an OR":    `SELECT 1 FROM backup_requests WHERE ` + nodeOrgs + ` OR node_id=@sg_node`,
		"insert with @sg_org":      `INSERT INTO volume_usage(org_id, node_id, name, used_bytes, cap_bytes, at) VALUES(@sg_org, @sg_node, 'v', 1, 0, 1)`,
		"insert without org_id":    `INSERT INTO volume_usage(node_id, name, used_bytes, cap_bytes, at) VALUES(@sg_node, 'v', 1, 0, 1)`,
		"a Scoped marker, @sg_all": `SELECT 1 FROM backup_requests WHERE ` + nodeOrgs + ` AND node_id=@sg_node AND @sg_all`,
	} {
		if _, err := n.Q().ExecContext(ctx, q); !errors.Is(err, ErrUnscopedSQL) {
			t.Errorf("node statement %s: %v, want ErrUnscopedSQL", name, err)
		}
	}
	var count int
	if err := n.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_requests WHERE `+nodeOrgs+` AND node_id=@sg_node`).Scan(&count); err != nil {
		t.Errorf("node statement: %v", err)
	}
	ins := `INSERT INTO volume_usage(org_id, node_id, name, used_bytes, cap_bytes, at) VALUES(@org, @sg_node, 'v', 1, 0, 1)`
	if _, err := n.Q().ExecContext(ctx, ins, sql.Named("org", "o2")); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("node insert for an organisation not granted: %v, want ErrOutOfScope", err)
	}
	if _, err := n.Q().ExecContext(ctx, ins, sql.Named("org", "o1")); err != nil {
		t.Errorf("node insert for its granted organisation: %v", err)
	}
	// A Scoped handle refuses the node's markers.
	if _, err := scopeAll(s, "o1").Q().ExecContext(ctx, `SELECT 1 FROM backup_requests WHERE org_id=@sg_org AND node_id=@sg_node`); !errors.Is(err, ErrUnscopedSQL) {
		t.Errorf("Scoped statement with @sg_node: %v, want ErrUnscopedSQL", err)
	}
}
