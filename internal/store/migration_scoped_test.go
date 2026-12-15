package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// openAtVersion builds a database holding migrations 0001..max only, runs
// fn on it, then opens it with Open so the later migrations run over what
// fn put there.
func openAtVersion(t *testing.T, max int, fn func(db *sql.DB)) *Store {
	t.Helper()
	p := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", "file:"+filepath.ToSlash(p))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, name := range migrationNames(t) {
		num, _, _ := strings.Cut(name, "_")
		v, _ := strconv.Atoi(num)
		if v > max {
			continue
		}
		body, _ := migrationFS.ReadFile("migrations/" + name)
		if _, err := raw.Exec(string(body)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations VALUES(?,?,0)`, v, name); err != nil {
			t.Fatal(err)
		}
	}
	fn(raw)
	sealOldVault(t, raw)
	raw.Close()
	s, err := Open(p, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestMigration0020(t *testing.T) {
	s := openAtVersion(t, 19, func(db *sql.DB) {
		for _, q := range []string{
			`INSERT INTO orgs(id,slug,name,created_at) VALUES('default','default','default',1)`,
			`INSERT INTO members(org_id,account_id,role) VALUES('default','a-owner','owner'),('default','a-admin','admin'),
				('default','a-deployer','deployer'),('default','a-viewer','viewer')`,
			`INSERT INTO specs(org_id,app,version,raw,digest,created_at) VALUES('default','galerie',1,x'00','d',1),
				('default','galerie',2,x'00','d',2),('default','shop',1,x'00','d',3)`,
			`INSERT INTO secrets(org_id,app,name,ciphertext,source,set_by,set_at) VALUES('default','_platform','TUNNEL',x'00','set','o',1),
				('default','draft','KEY',x'00','set','o',1)`,
			`INSERT INTO approval_holds(id,org_id,grant_id,account_id,method,request_hash,state,created_at,expires_at)
				VALUES('h-pending','default','g','a-owner','Deploy','r','pending',1,9),
				('h-approved','default','g','a-owner','Deploy','r','approved',1,9),
				('h-denied','default','g','a-owner','Deploy','r','denied',1,9)`,
			`INSERT INTO api_tokens(hash,id,org_id,account_id,kind,scopes,created_at) VALUES('th','t1','default','a-owner','personal','read',1)`,
			`INSERT INTO agent_grants(id,org_id,account_id,client_id,scopes,created_at,expires_at) VALUES('g','default','a-owner','c','read',1,9)`,
			`INSERT INTO oauth_codes(hash,kind,client_id,expires_at) VALUES('ch','code','c',9)`,
			`INSERT INTO invites(hash,org_id,role,created_by,expires_at) VALUES('ih','default','viewer','a-owner',9)`,
			`INSERT INTO audit(org_id,seq,actor,action,target,data,at,prev_hash,hash) VALUES('default',1,'o','deploy','galerie','{}',1,'','x')`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	})
	ctx := context.Background()

	for _, m := range []struct{ account, role string }{
		{"a-owner", "owner"}, {"a-admin", "admin"}, {"a-deployer", "deployer"}, {"a-viewer", "viewer"},
	} {
		bs, err := scopeAll(s, "default").Bindings(ctx, m.account)
		if err != nil {
			t.Fatal(err)
		}
		if len(bs) != 1 {
			t.Fatalf("%s: bindings = %+v, want one", m.account, bs)
		}
		b := bs[0]
		if b.OrgID != "default" || b.PrincipalKind != "account" || b.PrincipalID != m.account || b.RoleID != m.role ||
			b.ScopeKind != "org" || b.ScopeID != "" || b.CreatedBy != "migration" || b.CreatedAt.IsZero() {
			t.Errorf("%s: binding = %+v", m.account, b)
		}
		if mem, err := scopeAll(s, "default").Member(ctx, m.account); err != nil || mem.AccountID != m.account {
			t.Errorf("%s: member = %+v, %v", m.account, mem, err)
		}
	}

	var names []string
	rows, err := s.q.QueryContext(ctx, `SELECT name, id, created_at FROM apps WHERE org_id='default' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for rows.Next() {
		var name, id string
		var at int64
		if err := rows.Scan(&name, &id, &at); err != nil {
			t.Fatal(err)
		}
		// 0020 gave them its own time; 0022 then marks them as older
		// than every audit entry from before app ids (created_at 0).
		if len(id) != 16 || ids[id] || at != 0 {
			t.Errorf("app %s: id %q, created_at %d", name, id, at)
		}
		ids[id] = true
		names = append(names, name)
	}
	rows.Close()
	if got := strings.Join(names, " "); got != "draft galerie shop" {
		t.Errorf("apps = %q, want draft galerie shop (no _platform)", got)
	}

	for id, want := range map[string]string{"h-pending": "expired", "h-approved": "expired", "h-denied": "denied"} {
		h, err := s.Hold(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if h.State != want || h.AppID != "" {
			t.Errorf("hold %s: state %q app %q, want %q and no app", id, h.State, h.AppID, want)
		}
	}

	for _, q := range []string{
		`SELECT apps FROM api_tokens`, `SELECT apps FROM agent_grants`, `SELECT apps FROM oauth_codes`,
		`SELECT apps FROM invites`, `SELECT app_id FROM approval_holds`, `SELECT app_id FROM audit`,
	} {
		rows, err := s.q.QueryContext(ctx, q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		n := 0
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			if v != "" {
				t.Errorf("%s: %q, want ''", q, v)
			}
			n++
		}
		rows.Close()
		if n == 0 {
			t.Errorf("%s: no rows to check", q)
		}
	}
	// Every app limit from before loads as every app (nil).
	if tok, err := s.APIToken(ctx, "th"); err != nil || tok.Apps != nil {
		t.Errorf("token apps = %#v, %v", tok.Apps, err)
	}
	if g, err := s.Grant(ctx, "g"); err != nil || g.Apps != nil {
		t.Errorf("grant apps = %#v, %v", g.Apps, err)
	}

	for _, idx := range []string{"role_bindings_principal", "audit_app"} {
		var n int
		if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&n); err != nil || n != 1 {
			t.Errorf("index %s: %d, %v", idx, n, err)
		}
	}
	for _, table := range []string{"roles", "role_permissions"} {
		var n int
		if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows, %v; built-in roles have no rows", table, n, err)
		}
	}
}

// A member whose role is not a built-in one gets no binding: the upgrade
// never grants what the role did not.
func TestMigration0020SkipsUnknownRoles(t *testing.T) {
	s := openAtVersion(t, 19, func(db *sql.DB) {
		if _, err := db.Exec(`INSERT INTO members(org_id,account_id,role) VALUES('default','a-odd','superuser'),('default','a-none','')`); err != nil {
			t.Fatal(err)
		}
	})
	for _, acc := range []string{"a-odd", "a-none"} {
		bs, err := scopeAll(s, "default").Bindings(context.Background(), acc)
		if err != nil || len(bs) != 0 {
			t.Errorf("%s: bindings = %+v, %v", acc, bs, err)
		}
	}
}
