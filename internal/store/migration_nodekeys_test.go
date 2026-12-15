package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// 0017 adds the node key columns; a node registered before it has no key.
var testNow = time.Unix(1700000000, 0)

func TestMigration0017AppliesOverPredecessor(t *testing.T) {
	names := migrationNames(t)
	if len(names) < 17 || names[16] != "0017_node_keys.sql" {
		t.Fatalf("migration 17 = %v, want 0017_node_keys.sql", names)
	}
	ctx := context.Background()
	db, err := openDB(filepath.Join(t.TempDir(), "step.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i, name := range names[:17] {
		if i == 16 {
			if _, err := db.ExecContext(ctx, `INSERT INTO nodes(org_id,id,name,arch,location,availability,cpus,memory_mb,disks,gpus,last_seen)
				VALUES('default','n1','n1','amd64','','',1,1,'[]','[]',0)`); err != nil {
				t.Fatal(err)
			}
		}
		body, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	var pub, id string
	var at int64
	if err := db.QueryRow(`SELECT public_key,key_id,key_at FROM nodes WHERE id='n1'`).Scan(&pub, &id, &at); err != nil {
		t.Fatal(err)
	}
	if pub != "" || id != "" || at != 0 {
		t.Errorf("an existing node got key %q %q %d, want none", pub, id, at)
	}
}

func TestNodeKeyStore(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"), testOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	n := Node{ID: "n1", Name: "n1", Arch: "amd64"}
	if err := s.UpsertNode(ctx, n); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantNode(ctx, "n1", "default", "test", testNow); err != nil {
		t.Fatal(err)
	}
	if p, k, err := s.NodeKey(ctx, "n1"); err != nil || p != "" || k != "" {
		t.Fatalf("fresh NodeKey = %q %q %v", p, k, err)
	}
	if ch, rot, err := s.SetNodeKey(ctx, "n1", "AAA", "id1", testNow); err != nil || !ch || rot {
		t.Fatalf("first set = %v %v %v", ch, rot, err)
	}
	if ch, rot, err := s.SetNodeKey(ctx, "n1", "AAA", "id1", testNow); err != nil || ch || rot {
		t.Fatalf("same set = %v %v %v", ch, rot, err)
	}
	// A re-registration upserts the node and must not blank the key.
	if err := s.UpsertNode(ctx, n); err != nil {
		t.Fatal(err)
	}
	if p, k, _ := s.NodeKey(ctx, "n1"); p != "AAA" || k != "id1" {
		t.Errorf("UpsertNode blanked the key: %q %q", p, k)
	}
	if ch, rot, err := s.SetNodeKey(ctx, "n1", "BBB", "id2", testNow); err != nil || !ch || !rot {
		t.Fatalf("change = %v %v %v", ch, rot, err)
	}
	nodes, err := s.Nodes(ctx, "default")
	if err != nil || len(nodes) != 1 || nodes[0].PublicKey != "BBB" || nodes[0].KeyID != "id2" {
		t.Errorf("Nodes = %+v, %v", nodes, err)
	}
	if _, _, err := s.SetNodeKey(ctx, "nosuch", "AAA", "id1", testNow); err == nil {
		t.Error("key set on an unknown node")
	}
}
