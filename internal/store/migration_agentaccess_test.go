package store

import (
	"context"
	"database/sql"
	"testing"
)

// migrationN1 is the number of N1_agent_access.sql, the migration that
// moves agent grants into agent_access and empties agent_grants (renumber
// with the file).
const migrationN1 = 23

// TestMigrationN1MovesGrants: every grant moves to agent_access with its
// id, scopes, apps and times, in careful mode with no auto entries and
// marked as set by the upgrade, labelled with its client's name (its
// client id when the client is gone), and agent_grants is left empty.
func TestMigrationN1MovesGrants(t *testing.T) {
	s := openAtVersion(t, migrationN1-1, func(db *sql.DB) {
		for _, q := range []string{
			`INSERT INTO oauth_clients(id,name,redirect_uris,first_party,created_at) VALUES('c-reg','Galerie helper','[]',0,1)`,
			`INSERT INTO agent_grants(id,org_id,account_id,client_id,scopes,created_at,expires_at,last_used,apps)
				VALUES('g1','o1','a1','sheerglass-cli','read,deploy',10,20,15,''),
				('g2','o1','a2','c-reg','admin',11,21,0,'["app-x"]'),
				('g3','o2','a1','c-gone','read',12,22,13,'[]')`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	})
	type row struct {
		org, account, client, scopes, apps, label, mode, auto string
		upgrade                                               int
		created, expires, used                                int64
	}
	want := map[string]row{
		"g1": {"o1", "a1", "sheerglass-cli", "read,deploy", "", "SheerGlass CLI", "careful", "[]", 1, 10, 20, 15},
		"g2": {"o1", "a2", "c-reg", "admin", `["app-x"]`, "Galerie helper", "careful", "[]", 1, 11, 21, 0},
		"g3": {"o2", "a1", "c-gone", "read", "[]", "c-gone", "careful", "[]", 1, 12, 22, 13},
	}
	rows, err := s.q.QueryContext(context.Background(), `SELECT id,org_id,account_id,client_id,scopes,apps,label,mode,auto_actions,
		set_by_upgrade,created_at,expires_at,last_used FROM agent_access`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]row{}
	for rows.Next() {
		var id string
		var r row
		if err := rows.Scan(&id, &r.org, &r.account, &r.client, &r.scopes, &r.apps, &r.label, &r.mode, &r.auto,
			&r.upgrade, &r.created, &r.expires, &r.used); err != nil {
			t.Fatal(err)
		}
		got[id] = r
	}
	rows.Close()
	if len(got) != len(want) {
		t.Fatalf("agent_access = %+v", got)
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s = %+v, want %+v", id, got[id], w)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM agent_grants`); n != 0 {
		t.Errorf("agent_grants keeps %d rows", n)
	}
	c, err := s.OAuthClient(context.Background(), "sheerglass-token")
	if err != nil || c.Name != "Pasted agent token" || !c.FirstParty {
		t.Errorf("sheerglass-token client = %+v, %v", c, err)
	}
	// The moved grants read through the store as they were, apps included.
	g, err := s.Grant(context.Background(), "g2")
	if err != nil || g.Label != "Galerie helper" || g.Mode != ModeCareful || !g.SetByUpgrade || len(g.Apps) != 1 || g.Apps[0] != "app-x" {
		t.Errorf("Grant(g2) = %+v, %v", g, err)
	}
}

// TestGrantModeFailsClosed: a row with an empty or unknown mode reads as
// careful.
func TestGrantModeFailsClosed(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mkGrant(t, s, "g1", "o1", "a1", "c1")
	for _, mode := range []string{"", "turbo", "AUTO"} {
		if _, err := s.q.ExecContext(ctx, `UPDATE agent_access SET mode=? WHERE id='g1'`, mode); err != nil {
			t.Fatal(err)
		}
		if g, err := s.Grant(ctx, "g1"); err != nil || g.Mode != ModeCareful {
			t.Errorf("mode %q reads %q, %v", mode, g.Mode, err)
		}
	}
}

// TestSetGrantMode: the mode and auto entries change, set_by_upgrade
// clears, and another organisation's grant is not found.
func TestSetGrantMode(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	mkGrant(t, s, "g1", "o1", "a1", "c1")
	if _, err := s.q.ExecContext(ctx, `UPDATE agent_access SET set_by_upgrade=1 WHERE id='g1'`); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "o2").SetGrantMode(ctx, "g1", ModeAuto, []string{"restart"}); err == nil {
		t.Fatal("another organisation's grant changed")
	}
	if err := scopeAll(s, "o1").SetGrantMode(ctx, "g1", ModeAuto, []string{"restart", "rollback"}); err != nil {
		t.Fatal(err)
	}
	g, err := s.Grant(ctx, "g1")
	if err != nil || g.Mode != ModeAuto || len(g.AutoActions) != 2 || g.SetByUpgrade {
		t.Errorf("after SetGrantMode = %+v, %v", g, err)
	}
	if err := scopeAll(s, "o1").SetGrantMode(ctx, "g1", ModeCareful, nil); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.Grant(ctx, "g1"); g.Mode != ModeCareful || len(g.AutoActions) != 0 || g.AutoActions == nil {
		t.Errorf("back to careful = %+v", g)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM agent_grants`); n != 0 {
		t.Errorf("agent_grants has %d rows", n)
	}
}
