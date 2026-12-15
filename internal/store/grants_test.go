package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// Granting is idempotent, grants list sorted, revoking an unknown grant is
// ErrNotFound, and Nodes(org) lists only the nodes granted to org.
func TestNodeGrantStoreOps(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Unix(0, 5)
	for _, n := range []Node{{ID: "n1", Name: "b"}, {ID: "n2", Name: "a"}, {ID: "n3", Name: "c"}} {
		if err := s.UpsertNode(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := s.GrantNode(ctx, "n1", "o2", "op", at); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.GrantNode(ctx, "n1", "o1", "op", at); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantNode(ctx, "n2", "o1", "op", at); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM node_grants WHERE node_id='n1' AND org_id='o2'`).Scan(&rows); err != nil || rows != 1 {
		t.Errorf("granting twice: %d rows %v, want one", rows, err)
	}
	if g, err := s.NodeGrants(ctx, "n1"); err != nil || !slices.Equal(g, []string{"o1", "o2"}) {
		t.Errorf("NodeGrants(n1) = %v %v, want [o1 o2]", g, err)
	}
	if g, err := s.NodeGrants(ctx, "n3"); err != nil || len(g) != 0 {
		t.Errorf("NodeGrants(n3) = %v %v, want none", g, err)
	}
	names := func(org string) []string {
		t.Helper()
		ns, err := s.Nodes(ctx, org)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, n := range ns {
			out = append(out, n.Name)
		}
		return out
	}
	if got := names("o1"); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("Nodes(o1) = %v, want [a b] (by name)", got)
	}
	if got := names("o2"); !slices.Equal(got, []string{"b"}) {
		t.Errorf("Nodes(o2) = %v, want [b]", got)
	}
	if n, err := s.NodeCount(ctx, "o1"); err != nil || n != 2 {
		t.Errorf("NodeCount(o1) = %d %v, want 2", n, err)
	}
	if err := s.RevokeNodeGrant(ctx, "n3", "o1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoking an unknown grant: %v, want ErrNotFound", err)
	}
	if err := s.RevokeNodeGrant(ctx, "n1", "o2"); err != nil {
		t.Fatal(err)
	}
	if got := names("o2"); len(got) != 0 {
		t.Errorf("Nodes(o2) after revoke = %v, want none", got)
	}
	if err := s.RevokeNodeGrant(ctx, "n1", "o2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoking twice: %v, want ErrNotFound", err)
	}
	all, err := s.AllNodes(ctx)
	if err != nil || len(all) != 3 || all[0].Name != "a" || all[2].Name != "c" {
		t.Errorf("AllNodes = %+v %v, want a, b, c", all, err)
	}
}

// A node handle reaches the rows of the organisations its node is granted
// to, on its node alone: n1 is granted o1, n2 o1 and o2, and both hold runs
// of both organisations.
func TestNodeHandleSeesOnlyGrantedOrgs(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	seedScoped(t, s)
	for _, n := range []string{"n1", "n2"} {
		if err := s.UpsertNode(ctx, Node{ID: n, Name: n}); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range [][2]string{{"n1", "o1"}, {"n2", "o1"}, {"n2", "o2"}} {
		if err := s.GrantNode(ctx, g[0], g[1], "op", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	for _, org := range []string{"o1", "o2"} {
		for _, node := range []string{"n1", "n2"} {
			r := sampleRun(org + "-" + node)
			r.Org, r.App, r.NodeID = org, "a", node
			if err := scopeAll(s, org).InsertRun(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
	}
	pending := func(node string) []string {
		t.Helper()
		rs, err := s.ForNode(node).PendingRuns(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rs {
			out = append(out, r.Org+"/"+r.ID)
		}
		slices.Sort(out)
		return out
	}
	if got := pending("n1"); !slices.Equal(got, []string{"o1/o1-n1"}) {
		t.Errorf("n1's pending runs = %v, want o1's on n1 alone", got)
	}
	if got := pending("n2"); !slices.Equal(got, []string{"o1/o1-n2", "o2/o2-n2"}) {
		t.Errorf("n2's pending runs = %v, want o1's and o2's on n2", got)
	}
	if got, err := s.ForNode("n2").Orgs(ctx); err != nil || !slices.Equal(got, []string{"o1", "o2"}) {
		t.Errorf("n2's Orgs = %v %v, want [o1 o2]", got, err)
	}
	// The cleanup history: each organisation's app a is on both nodes.
	for _, org := range []string{"o1", "o2"} {
		if err := scopeAll(s, org).PutDeployment(ctx, Deployment{ID: "hist-" + org, App: "a", SpecVersion: 1, State: "done", StartedAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		for _, node := range []string{"n1", "n2"} {
			if _, err := s.q.ExecContext(ctx, `INSERT OR REPLACE INTO app_fragments(org_id,app,node_id,fragment,deployment,generation) VALUES(?,'a',?,'{}','x',1)`, org, node); err != nil {
				t.Fatal(err)
			}
		}
	}
	history := func(node string) []string {
		t.Helper()
		ds, err := s.ForNode(node).NodeDeployments(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, d := range ds {
			out = append(out, d.Org+"/"+d.ID)
		}
		return out
	}
	if got := history("n1"); !slices.Equal(got, []string{"o1/hist-o1"}) {
		t.Errorf("n1's deployment history = %v, want o1's alone", got)
	}
	if got := history("n2"); !slices.Equal(got, []string{"o1/hist-o1", "o2/hist-o2"}) {
		t.Errorf("n2's deployment history = %v, want o1's and o2's", got)
	}
	if _, err := s.ForNode("n1").Run(ctx, "o2-n1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("n1 reads o2's run on n1: %v, want ErrNotFound", err)
	}
	if _, err := s.ForNode("n2").Run(ctx, "o1-n1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("n2 reads o1's run on n1: %v, want ErrNotFound", err)
	}
	r := BackupRun{App: "a", Resource: "db", Target: "t", Kind: "backup", OK: true, At: time.Now()}
	if err := s.ForNode("n1").PutBackupRun(ctx, "o2", r); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("n1's PutBackupRun for o2: %v, want ErrOutOfScope", err)
	}
	if err := s.ForNode("n2").PutBackupRun(ctx, "o2", r); err != nil {
		t.Errorf("n2's PutBackupRun for o2: %v", err)
	}
	if err := s.ForNode("n1").PutVolumeUsage(ctx, "o2", []VolumeUsage{{Name: "v"}}, time.Now()); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("n1's PutVolumeUsage for o2: %v, want ErrOutOfScope", err)
	}

	// A grant revoked is gone from a new handle at once.
	if err := s.RevokeNodeGrant(ctx, "n2", "o2"); err != nil {
		t.Fatal(err)
	}
	if got := pending("n2"); !slices.Equal(got, []string{"o1/o1-n2"}) {
		t.Errorf("n2's pending runs after o2's grant ended = %v, want o1's alone", got)
	}
	if got := history("n2"); !slices.Equal(got, []string{"o1/hist-o1"}) {
		t.Errorf("n2's deployment history after o2's grant ended = %v, want o1's alone", got)
	}
}

// Node names are the box's: NodeIDByName finds a name whichever
// organisation the node is granted to (registration refuses a name taken
// anywhere: TestRegisterNameFreeBoxWide in internal/api).
func TestNodeIDByNameBoxWide(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.UpsertNode(ctx, Node{ID: "n1", Name: "box"}); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantNode(ctx, "n1", "o1", "op", time.Now()); err != nil {
		t.Fatal(err)
	}
	if id, err := s.NodeIDByName(ctx, "box"); err != nil || id != "n1" {
		t.Errorf("NodeIDByName(box) = %s %v, want n1", id, err)
	}
}
