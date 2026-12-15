package store

import (
	"context"
	"database/sql"
	"testing"
)

// TestMigrationCIDeploy: a database at 0022 with a deployment and an
// approval hold in each of two organisations. After 0023 every deployment
// reads Source "" (a person's, read as cli) and every hold CIRule, CISHA
// and DecidedBy ""; the CI tables are there and empty.
func TestMigrationCIDeploy(t *testing.T) {
	s := openAtVersion(t, 22, func(db *sql.DB) {
		for _, q := range []string{
			`INSERT INTO orgs(id,slug,name,created_at) VALUES('o1','one','one',1),('o2','two','two',1)`,
			`INSERT INTO deployments(org_id,id,app,spec_version,images,state,error,actor,started_at,finished_at)
				VALUES('o1','d1','shop',1,'{}','done','','alice',1,2),('o2','d2','shop',1,'{}','failed','x','bob',3,4)`,
			`INSERT INTO approval_holds(id,org_id,grant_id,account_id,method,summary,request_hash,state,created_at,expires_at,app_id)
				VALUES('h1','o1','g1','a1','Deploy','s','x','pending',1,2,'id-shop'),('h2','o2','g2','a2','Deploy','s','y','approved',1,2,'')`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	})
	ctx := context.Background()
	for _, c := range []struct{ org, id, actor string }{{"o1", "d1", "alice"}, {"o2", "d2", "bob"}} {
		d, err := scopeAll(s, c.org).Deployment(ctx, c.id)
		if err != nil || d.Source != "" || d.Actor != c.actor {
			t.Errorf("%s's %s = %+v, %v; want Source \"\", actor %s", c.org, c.id, d, err, c.actor)
		}
	}
	for _, id := range []string{"h1", "h2"} {
		h, err := s.Hold(ctx, id)
		if err != nil || h.CIRule != "" || h.CISHA != "" || h.DecidedBy != "" {
			t.Errorf("hold %s = %+v, %v; want no CI rule, sha or decider", id, h, err)
		}
	}
	for _, table := range []string{"ci_rules", "ci_deploys", "ci_jti"} {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s after 0023: %d rows, %v; want an empty table", table, n, err)
		}
	}
}
