package store

import (
	"context"
	"testing"
)

// A record of the pair's state volumes that can't be read is told, never
// an error: the rest of the join reads. An update keeps the damaged record
// as it is, unless it clears StatesUnreadable, which writes its States.
func TestTailnetStatesUnreadable(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.UpsertNode(ctx, Node{ID: "n1", Name: "n1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE nodes SET tailnet_states='{bad', tailnet_server='abc' WHERE id='n1'`); err != nil {
		t.Fatal(err)
	}
	j, err := s.NodeTailnetJoin(ctx, "n1")
	if err != nil || !j.StatesUnreadable || j.States != nil || j.Server != "abc" {
		t.Fatalf("read = %+v, %v", j, err)
	}
	if _, err := s.UpdateNodeTailnetJoin(ctx, "n1", func(j *TailnetJoin) { j.KeyGen = 4; j.States = append(j.States, "x") }); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := s.db.QueryRowContext(ctx, `SELECT tailnet_states FROM nodes WHERE id='n1'`).Scan(&raw); err != nil || raw != "{bad" {
		t.Fatalf("the damaged record became %q (%v)", raw, err)
	}
	if j, _ := s.NodeTailnetJoin(ctx, "n1"); j.KeyGen != 4 || !j.StatesUnreadable {
		t.Fatalf("after an update: %+v", j)
	}
	if _, err := s.UpdateNodeTailnetJoin(ctx, "n1", func(j *TailnetJoin) { j.StatesUnreadable, j.States = false, []string{"y"} }); err != nil {
		t.Fatal(err)
	}
	if j, err := s.NodeTailnetJoin(ctx, "n1"); err != nil || j.StatesUnreadable || len(j.States) != 1 || j.States[0] != "y" || j.KeyGen != 4 {
		t.Fatalf("after the repair: %+v, %v", j, err)
	}
}
