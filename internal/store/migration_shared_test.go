package store

import (
	"bytes"
	"context"
	"database/sql"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestMigration0021: a database at 0020 with org d (nodes box and far) and
// org a (node box2). d's galerie runs web and a postgres db with a media
// volume and its default network on box; shop runs web; draft has a
// secret only. After 0021 the nodes are the box's, granted to their old
// organisations, and every object the fragments name is recorded.
func TestMigration0021(t *testing.T) {
	galerie := `{"containers":[{"name":"sg-galerie-web"},{"name":"sg-galerie-db"},{"name":"other-x"}],
		"volumes":[{"name":"sg-galerie-media"},{"name":"sg-galerie-db-pgdata"}],
		"networks":[{"name":"sg-galerie-default"}]}`
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	s := openAtVersion(t, 20, func(db *sql.DB) {
		for _, q := range []string{
			`INSERT INTO orgs(id,slug,name,created_at) VALUES('d','default','default',1),('a','acme','acme',1)`,
			`INSERT INTO nodes(org_id,id,name,arch,location,availability,cpus,memory_mb,disks,gpus,last_seen,public_key,key_id,key_at,rolling)
				VALUES('d','n-box','box','amd64','','',2,2048,'[]','[]',5,'pk','kid',6,1),
				('d','n-far','far','arm64','','',1,1024,'[]','[]',7,'','',0,0),
				('a','n-box2','box2','amd64','','',1,512,'[]','[]',8,'','',0,0)`,
			`INSERT INTO assignments(org_id,node_id,generation,body) VALUES('d','n-box',9,x'7b7d'),('a','n-box2',3,x'7b7d')`,
			`INSERT INTO node_tokens(org_id,node_id,hash,created_at) VALUES('d','n-box','th1',1),('a','n-box2','th2',2)`,
			`INSERT INTO join_tokens(org_id,hash,created_at,used_at,node_id,replace_node) VALUES('d','jh1',1,2,'n-box',''),
				('a','jh2',3,0,'','box2')`,
			`INSERT INTO node_reports(org_id,node_id,body,at) VALUES('d','n-box','{"r":1}',4)`,
			`INSERT INTO apps(id,org_id,name,created_at) VALUES('id-galerie','d','galerie',1),('id-shop','d','shop',1),
				('id-draft','d','draft',1),('id-ab','d','a-b',1),('id-a','d','a',1)`,
			`INSERT INTO app_fragments(org_id,app,node_id,fragment,deployment,generation,settled) VALUES
				('d','galerie','n-box','` + galerie + `','dep',1,1),
				('d','galerie','n-far','` + galerie + `','dep',1,1),
				('d','shop','n-far','{"containers":[{"name":"sg-shop-web"}],"networks":[{"name":"sg-shop-default"}]}','dep',1,1),
				('d','a','n-box','{"containers":[{"name":"sg-a-b-c"}]}','dep',1,1),
				('d','a-b','n-far','{"containers":[{"name":"sg-a-b-c"}]}','dep',1,1),
				('d','ghost','n-far','{"containers":[{"name":"sg-ghost-web"}]}','dep',1,1),
				('d','shop','n-box','not json','dep',1,1)`,
			`INSERT INTO secrets(org_id,app,name,ciphertext,source,set_by,set_at) VALUES('d','draft','KEY',x'00','set','o',1)`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	})
	ctx := context.Background()

	strs := func(q string) []string {
		t.Helper()
		rows, err := s.db.QueryContext(ctx, q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
		return out
	}

	if got, want := strs(`SELECT node_id||'/'||org_id||'/'||created_by FROM node_grants ORDER BY node_id, org_id`),
		[]string{"n-box/d/migration", "n-box2/a/migration", "n-far/d/migration"}; !slices.Equal(got, want) {
		t.Errorf("node_grants = %v, want %v", got, want)
	}
	if got, want := strs(`SELECT hash||'/'||grant_org||'/'||used_at||'/'||node_id||'/'||replace_node FROM join_tokens ORDER BY hash`),
		[]string{"jh1/d/2/n-box/", "jh2/a/0//box2"}; !slices.Equal(got, want) {
		t.Errorf("join_tokens = %v, want %v", got, want)
	}
	if got, want := strs(`SELECT id||'/'||name||'/'||arch||'/'||cpus||'/'||last_seen||'/'||public_key||'/'||key_id||'/'||key_at||'/'||rolling||'/'||renames
		FROM nodes ORDER BY id`),
		[]string{"n-box/box/amd64/2/5/pk/kid/6/1/0", "n-box2/box2/amd64/1/8///0/0/0", "n-far/far/arm64/1/7///0/0/0"}; !slices.Equal(got, want) {
		t.Errorf("nodes = %v, want %v", got, want)
	}
	if got, want := strs(`SELECT node_id||'/'||generation FROM assignments ORDER BY node_id`), []string{"n-box/9", "n-box2/3"}; !slices.Equal(got, want) {
		t.Errorf("assignments = %v, want %v", got, want)
	}
	if got, want := strs(`SELECT node_id||'/'||hash FROM node_tokens ORDER BY node_id`), []string{"n-box/th1", "n-box2/th2"}; !slices.Equal(got, want) {
		t.Errorf("node_tokens = %v, want %v", got, want)
	}
	if got, want := strs(`SELECT node_id||'/'||body||'/'||at FROM node_reports`), []string{`n-box/{"r":1}/4`}; !slices.Equal(got, want) {
		t.Errorf("node_reports = %v, want %v", got, want)
	}

	// The store's operations see the migrated rows.
	if id, name, err := s.NodeTokenByHash(ctx, "th2"); err != nil || id != "n-box2" || name != "box2" {
		t.Errorf("NodeTokenByHash(th2) = %s %s %v", id, name, err)
	}
	if ns, err := s.Nodes(ctx, "d"); err != nil || len(ns) != 2 || ns[0].Name != "box" || ns[1].Name != "far" {
		t.Errorf("Nodes(d) = %+v %v, want box and far", ns, err)
	}
	if on, err := s.NodeRolling(ctx, "n-box"); err != nil || !on {
		t.Errorf("NodeRolling(n-box) = %v %v, want true", on, err)
	}

	objs := map[string]string{}
	rows, err := s.db.QueryContext(ctx, `SELECT app_id, kind, ref, name, origin, next_name, created_at FROM objects`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var app, kind, ref, name, origin, next string
		var at int64
		if err := rows.Scan(&app, &kind, &ref, &name, &origin, &next, &at); err != nil {
			t.Fatal(err)
		}
		if origin != "migration" || next != "" || at == 0 {
			t.Errorf("object %s: origin %q next %q created_at %d, want migration, none, the migration's time", name, origin, next, at)
		}
		objs[app+" "+kind+" "+ref] = name
	}
	rows.Close()
	// a's and a-b's sg-a-b-c is one name: one of the two is recorded, the
	// other skipped, and the migration does not stop.
	clash := 0
	for _, k := range []string{"id-a container b-c", "id-ab container c"} {
		if objs[k] == "sg-a-b-c" {
			clash++
			delete(objs, k)
		}
	}
	if clash != 1 {
		t.Errorf("the clashing name sg-a-b-c is recorded %d times, want once", clash)
	}
	if l := logged.String(); !strings.Contains(l, "1 object name(s) unrecorded") || !strings.Contains(l, "container sg-a-b-c") {
		t.Errorf("the skipped name is not logged at start: %q", l)
	}
	want := map[string]string{
		"id-galerie container web":    "sg-galerie-web",
		"id-galerie container db":     "sg-galerie-db",
		"id-galerie volume media":     "sg-galerie-media",
		"id-galerie volume db-pgdata": "sg-galerie-db-pgdata",
		"id-galerie network default":  "sg-galerie-default",
		"id-shop container web":       "sg-shop-web",
		"id-shop network default":     "sg-shop-default",
	}
	if !maps.Equal(objs, want) {
		t.Errorf("objects = %v, want %v", objs, want)
	}

	if got, want := strs(`SELECT name||'/'||names||'/'||rename_gen FROM apps ORDER BY name`),
		[]string{"a/legacy/0", "a-b/legacy/0", "draft/prefixed/0", "galerie/legacy/0", "shop/legacy/0"}; !slices.Equal(got, want) {
		t.Errorf("apps = %v, want %v", got, want)
	}
	if got := strs(`SELECT host FROM host_assignments`); len(got) != 0 {
		t.Errorf("host_assignments = %v, want empty", got)
	}
}
