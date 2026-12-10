package store

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"
)

// RollingNodeReports names one organisation's rolling nodes' reports: two
// organisations hold a node of the same id, rolling in one alone, and a
// second node that is not rolling.
func TestRollingNodeReportsStayInOrg(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	shop, err := s.CreateOrg(ctx, "shop", "shop")
	if err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"default", shop.ID} {
		for _, id := range []string{"n1", "n2"} {
			if err := s.UpsertNode(ctx, org, Node{ID: id, Name: id, Arch: "amd64"}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.DB().Exec(`INSERT INTO node_reports(org_id, node_id, body, at) VALUES(?,?,?,0)`,
				org, id, org+"/"+id); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.SetNodeRolling(ctx, "default", "n1", true); err != nil {
		t.Fatal(err)
	}
	got, err := s.RollingNodeReports(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].NodeID != "n1" || got[0].Body != "default/n1" {
		t.Errorf("default's rolling reports = %+v, want default/n1 alone", got)
	}
	if got, err := s.RollingNodeReports(ctx, shop.ID); err != nil || len(got) != 0 {
		t.Errorf("shop's rolling reports = %+v, %v; want none (its n1 is not rolling)", got, err)
	}
}

// nodeWorld seeds orgs o1 and o2 (apps a and b each) with nodes n1 and n2
// each, and, for every (org, node, app), a queued run, a backup request
// and an import with the id "<node>-<app>": the same ids in both orgs.
// It returns o1's app ids by name.
func nodeWorld(t *testing.T, s *Store) map[string]string {
	t.Helper()
	ctx := context.Background()
	ids := seedScoped(t, s)
	now := time.Now().UnixNano()
	for _, org := range []string{"o1", "o2"} {
		for _, node := range []string{"n1", "n2"} {
			if err := s.UpsertNode(ctx, org, Node{ID: node, Name: node, Arch: "amd64"}); err != nil {
				t.Fatal(err)
			}
			for _, app := range []string{"a", "b"} {
				id := node + "-" + app
				r := sampleRun(id)
				r.Org, r.App, r.NodeID = org, app, node
				if err := scopeAll(s, org).InsertRun(ctx, r); err != nil {
					t.Fatal(err)
				}
				if _, err := s.DB().Exec(`INSERT INTO backup_requests(org_id, id, node_id, app, resource, kind, actor, created_at)
					VALUES(?,?,?,?,'db','backup','owner',?)`, org, id, node, app, now); err != nil {
					t.Fatal(err)
				}
				if _, err := s.DB().Exec(`INSERT INTO imports(org_id, id, node_id, app, resource, spec, actor, created_at)
					VALUES(?,?,?,?,'db','{}','owner',?)`, org, id, node, app, now); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	return ids
}

// rowOf reads one column of org's row id in table, raw.
func rowOf(t *testing.T, s *Store, q, org, id string) any {
	t.Helper()
	var v any
	if err := s.DB().QueryRow(q, org, id).Scan(&v); err != nil {
		t.Fatalf("%s (%s %s): %v", q, org, id, err)
	}
	return v
}

// Each NodeScoped method reaches only its own node's rows of its own
// organisation: never another node's of the same organisation, nor the
// same node id's in another organisation.
func TestNodeScopedOnlyOwnNode(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	nodeWorld(t, s)
	n1 := s.ForNode("o1", "n1")
	at := time.Now()
	runState := func(org, id string) any {
		return rowOf(t, s, `SELECT state || '/' || COALESCE(fetched_at,0) || '/' || output_len FROM runs WHERE org_id=? AND id=?`, org, id)
	}
	untouched := func(what string) {
		t.Helper()
		for _, org := range []string{"o1", "o2"} {
			for _, id := range []string{"n2-a", "n2-b"} {
				if got := runState(org, id); got != "queued/0/0" {
					t.Errorf("%s: %s's run %s is %v", what, org, id, got)
				}
			}
		}
	}

	// Runs.
	if r, err := n1.Run(ctx, "n1-a"); err != nil || r.Org != "o1" || r.NodeID != "n1" {
		t.Errorf("Run of its own: %+v %v", r, err)
	}
	if _, err := n1.Run(ctx, "n2-a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Run of n2's: %v, want ErrNotFound", err)
	}
	pend, err := n1.PendingRuns(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range pend {
		got = append(got, r.Org+"/"+r.NodeID+"/"+r.ID)
	}
	if !slices.Equal(got, []string{"o1/n1/n1-a", "o1/n1/n1-b"}) && !slices.Equal(got, []string{"o1/n1/n1-b", "o1/n1/n1-a"}) {
		t.Errorf("PendingRuns = %v, want o1's n1-a and n1-b", got)
	}
	if ok, err := n1.ClaimRun(ctx, "n2-a", at); err != nil || ok {
		t.Errorf("ClaimRun of n2's: %v %v, want false", ok, err)
	}
	if ok, err := n1.ClaimRun(ctx, "n1-a", at); err != nil || !ok {
		t.Errorf("ClaimRun of its own: %v %v", ok, err)
	}
	if err := n1.StartRun(ctx, "n2-a", at); !errors.Is(err, ErrNotFound) {
		t.Errorf("StartRun of n2's: %v, want ErrNotFound", err)
	}
	if err := n1.StartRun(ctx, "n1-a", at); err != nil {
		t.Errorf("StartRun of its own: %v", err)
	}
	if _, err := n1.AppendRunOutput(ctx, "n2-a", 0, []byte("x")); !errors.Is(err, ErrNotFound) {
		t.Errorf("AppendRunOutput to n2's: %v, want ErrNotFound", err)
	}
	if n, err := n1.AppendRunOutput(ctx, "n1-a", 0, []byte("x")); err != nil || n != 1 {
		t.Errorf("AppendRunOutput to its own: %d %v", n, err)
	}
	if err := n1.FinishRun(ctx, "n2-b", RunFailed, nil, "", at); !errors.Is(err, ErrNotFound) {
		t.Errorf("FinishRun of n2's: %v, want ErrNotFound", err)
	}
	if err := n1.FinishRun(ctx, "n1-b", RunFailed, nil, "", at); err != nil {
		t.Errorf("FinishRun of its own: %v", err)
	}
	untouched("after node n1's run work")
	if got := runState("o1", "n1-b"); got != "failed/0/0" {
		t.Errorf("o1's n1-b is %v, want failed", got)
	}
	for _, id := range []string{"n1-a", "n1-b"} {
		if got := runState("o2", id); got != "queued/0/0" {
			t.Errorf("o2's %s (same node id, other org) is %v", id, got)
		}
	}

	// Backup requests and runs.
	reqs, err := n1.PendingBackupRequests(ctx, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 2 || reqs[0].ID[:3] != "n1-" || reqs[1].ID[:3] != "n1-" {
		t.Errorf("PendingBackupRequests = %+v, want n1's two", reqs)
	}
	if err := n1.FinishBackupRequest(ctx, "n2-a", at); err != nil {
		t.Fatal(err)
	}
	if err := n1.FinishBackupRequest(ctx, "n1-a", at); err != nil {
		t.Fatal(err)
	}
	reqDone := `SELECT done_at<>0 FROM backup_requests WHERE org_id=? AND id=?`
	for _, c := range []struct {
		org, id string
		done    bool
	}{{"o1", "n1-a", true}, {"o1", "n2-a", false}, {"o2", "n1-a", false}} {
		if got := rowOf(t, s, reqDone, c.org, c.id); got != boolInt64(c.done) {
			t.Errorf("backup request %s/%s done = %v, want %v", c.org, c.id, got, c.done)
		}
	}
	for i := range 3 { // o2 is three runs ahead
		if _, err := s.DB().Exec(`INSERT INTO backup_runs(org_id, seq, node_id, app, resource, target, kind, ok, error, size_bytes, at)
			VALUES('o2', ?, 'n1', 'a', 'db', 'local', 'backup', 1, '', 0, 0)`, i+1); err != nil {
			t.Fatal(err)
		}
	}
	if err := n1.PutBackupRun(ctx, BackupRun{App: "b", Resource: "db", Target: "local", Kind: "backup", OK: true, At: at}); err != nil {
		t.Fatal(err)
	}
	var runOrg, runNode, runApp string
	var seq int
	if err := s.DB().QueryRow(`SELECT org_id, node_id, app, seq FROM backup_runs WHERE org_id='o1'`).Scan(&runOrg, &runNode, &runApp, &seq); err != nil {
		t.Fatal(err)
	}
	if runNode != "n1" || runApp != "b" || seq != 1 {
		t.Errorf("node n1's backup run: node %s app %s seq %d, want n1 b 1 (o1's own sequence)", runNode, runApp, seq)
	}
	var o2Runs int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM backup_runs WHERE org_id='o2'`).Scan(&o2Runs); err != nil || o2Runs != 3 {
		t.Errorf("o2's backup runs: %d %v, want 3", o2Runs, err)
	}

	// Imports.
	ims, err := n1.PendingImports(ctx, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(ims) != 2 || ims[0].ID[:3] != "n1-" || ims[1].ID[:3] != "n1-" || ims[0].Spec != "{}" {
		t.Errorf("PendingImports = %+v, want n1's two", ims)
	}
	if err := n1.FinishImport(ctx, "n2-a", true, "", "{}", at); !errors.Is(err, ErrNotFound) {
		t.Errorf("FinishImport of n2's: %v, want ErrNotFound", err)
	}
	if err := n1.FinishImport(ctx, "n1-a", true, "", "{}", at); err != nil {
		t.Errorf("FinishImport of its own: %v", err)
	}
	imDone := `SELECT done_at<>0 FROM imports WHERE org_id=? AND id=?`
	for _, c := range []struct {
		org, id string
		done    bool
	}{{"o1", "n1-a", true}, {"o1", "n2-a", false}, {"o2", "n1-a", false}} {
		if got := rowOf(t, s, imDone, c.org, c.id); got != boolInt64(c.done) {
			t.Errorf("import %s/%s done = %v, want %v", c.org, c.id, got, c.done)
		}
	}

	// Volume usage.
	for _, r := range [][]string{{"o1", "n1", "old"}, {"o1", "n2", "kept2"}, {"o2", "n1", "kepto2"}} {
		if _, err := s.DB().Exec(`INSERT INTO volume_usage(org_id, node_id, name, used_bytes, cap_bytes, at) VALUES(?,?,?,7,0,0)`,
			r[0], r[1], r[2]); err != nil {
			t.Fatal(err)
		}
	}
	if err := n1.PutVolumeUsage(ctx, []VolumeUsage{{Name: "v", UsedBytes: 1}, {Name: "v", UsedBytes: 3, CapBytes: 4}}, at); err != nil {
		t.Fatal(err)
	}
	vols := map[string]string{}
	rows, err := s.DB().Query(`SELECT org_id||'/'||node_id||'/'||name, used_bytes||'/'||cap_bytes FROM volume_usage`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		vols[k] = v
	}
	rows.Close()
	if want := map[string]string{"o1/n1/v": "3/4", "o1/n2/kept2": "7/0", "o2/n1/kepto2": "7/0"}; !maps.Equal(vols, want) {
		t.Errorf("volume usage = %v, want %v", vols, want)
	}

	// The node ring's own rows.
	if _, err := s.SetNodeRolling(ctx, "o2", "n1", true); err != nil {
		t.Fatal(err)
	}
	if on, err := n1.Rolling(ctx); err != nil || on {
		t.Errorf("Rolling = %v %v, want false (o2's n1 rolls, not o1's)", on, err)
	}
	if _, err := s.PutAssignment(ctx, "o2", "n1", []byte(`{"o2":1}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := n1.Assignment(ctx); !errors.Is(err, ErrNotFound) {
		t.Errorf("Assignment before any of o1's: %v, want ErrNotFound", err)
	}
	if g, err := n1.PutAssignment(ctx, []byte(`{"o1":1}`)); err != nil || g != 1 {
		t.Errorf("PutAssignment = %d %v, want generation 1", g, err)
	}
	if b, _, err := n1.Assignment(ctx); err != nil || string(b) != `{"o1":1}` {
		t.Errorf("Assignment = %s %v", b, err)
	}
	if b, g, err := s.Assignment(ctx, "o2", "n1"); err != nil || string(b) != `{"o2":1}` || g != 1 {
		t.Errorf("o2's n1 assignment = %s %d %v, want unchanged", b, g, err)
	}
	if _, _, err := s.SetNodeKey(ctx, "o2", "n1", "pub-o2", "key-o2", at); err != nil {
		t.Fatal(err)
	}
	if k, id, err := n1.NodeKey(ctx); err != nil || k != "" || id != "" {
		t.Errorf("NodeKey = %q %q %v, want none (o2's n1 has the key)", k, id, err)
	}
}

func boolInt64(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// A node handle with no organisation or no node refuses every operation,
// and only an all-apps handle gives one (Scoped.ForNode).
func TestNodeScopedRefusesWithoutNode(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ids := nodeWorld(t, s)
	appOnly := s.For(NewScope("o1", AppSet{IDs: []string{ids["a"]}}))
	for name, nc := range map[string]*NodeScoped{
		"no org":          s.ForNode("", "n1"),
		"no node":         s.ForNode("o1", ""),
		"from an app set": appOnly.ForNode("n1"),
	} {
		at := time.Now()
		calls := map[string]error{}
		_, calls["Run"] = nc.Run(ctx, "n1-a")
		_, calls["PendingRuns"] = nc.PendingRuns(ctx)
		_, calls["ClaimRun"] = nc.ClaimRun(ctx, "n1-a", at)
		calls["StartRun"] = nc.StartRun(ctx, "n1-a", at)
		calls["FinishRun"] = nc.FinishRun(ctx, "n1-a", RunFailed, nil, "", at)
		_, calls["AppendRunOutput"] = nc.AppendRunOutput(ctx, "n1-a", 0, []byte("x"))
		_, calls["PendingBackupRequests"] = nc.PendingBackupRequests(ctx, time.Unix(0, 0))
		calls["FinishBackupRequest"] = nc.FinishBackupRequest(ctx, "n1-a", at)
		calls["PutBackupRun"] = nc.PutBackupRun(ctx, BackupRun{App: "a"})
		_, calls["PendingImports"] = nc.PendingImports(ctx, time.Unix(0, 0))
		calls["FinishImport"] = nc.FinishImport(ctx, "n1-a", true, "", "", at)
		calls["PutVolumeUsage"] = nc.PutVolumeUsage(ctx, nil, at)
		_, calls["Rolling"] = nc.Rolling(ctx)
		_, _, calls["Assignment"] = nc.Assignment(ctx)
		_, calls["PutAssignment"] = nc.PutAssignment(ctx, []byte("{}"))
		_, _, calls["NodeKey"] = nc.NodeKey(ctx)
		for m, err := range calls {
			if !errors.Is(err, ErrOutOfScope) {
				t.Errorf("%s: %s = %v, want ErrOutOfScope", name, m, err)
			}
		}
	}
	if got := scopeAll(s, "o1").ForNode("n1"); got.Org() != "o1" || got.Node() != "n1" {
		t.Errorf("all-apps ForNode = %s/%s, want o1/n1", got.Org(), got.Node())
	}
}

// The Scoped run and backup operations the node ring left: a handle on
// app a of o1 reaches neither app b's run nor o2's.
func TestScopedRunOutputFinishAndBackupRunInScope(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ids := nodeWorld(t, s)
	at := time.Now()
	appA := s.For(NewScope("o1", AppSet{IDs: []string{ids["a"]}}))
	for _, org := range []string{"o1", "o2"} {
		if _, err := s.ForNode(org, "n1").AppendRunOutput(ctx, "n1-b", 0, []byte(org)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ForNode(org, "n1").AppendRunOutput(ctx, "n1-a", 0, []byte(org+"-a")); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := appA.RunOutput(ctx, "n1-b", 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("RunOutput of app b's run on a handle on a: %v, want ErrNotFound", err)
	}
	if data, _, _, err := appA.RunOutput(ctx, "n1-a", 0); err != nil || string(data) != "o1-a" {
		t.Errorf("RunOutput of app a's run = %q %v, want o1's", data, err)
	}
	if err := appA.FinishRun(ctx, "n1-b", RunStopped, nil, "", at); !errors.Is(err, ErrNotFound) {
		t.Errorf("FinishRun of app b's run on a handle on a: %v, want ErrNotFound", err)
	}
	if err := appA.FinishRun(ctx, "n1-a", RunStopped, nil, "", at); err != nil {
		t.Errorf("FinishRun of app a's run: %v", err)
	}
	for _, c := range [][2]string{{"o1", "n1-b"}, {"o2", "n1-a"}, {"o2", "n1-b"}} {
		if got := rowOf(t, s, `SELECT state FROM runs WHERE org_id=? AND id=?`, c[0], c[1]); got != "queued" {
			t.Errorf("%s's run %s is %v, want queued", c[0], c[1], got)
		}
	}
	if got := rowOf(t, s, `SELECT state FROM runs WHERE org_id=? AND id=?`, "o1", "n1-a"); got != "stopped" {
		t.Errorf("o1's run n1-a is %v, want stopped", got)
	}

	// The control plane's own backup run needs every app.
	if err := appA.PutBackupRun(ctx, BackupRun{App: "a", At: at}); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("PutBackupRun on a handle on a: %v, want ErrOutOfScope", err)
	}
	if err := scopeAll(s, "o2").PutBackupRun(ctx, BackupRun{App: "_platform", Resource: "state", At: at}); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "o1").PutBackupRun(ctx, BackupRun{App: "_platform", Resource: "state", At: at}); err != nil {
		t.Fatal(err)
	}
	var org, node, app string
	var seq int
	if err := s.DB().QueryRow(`SELECT org_id, node_id, app, seq FROM backup_runs WHERE org_id='o1'`).Scan(&org, &node, &app, &seq); err != nil {
		t.Fatal(err)
	}
	if node != "" || app != "_platform" || seq != 1 {
		t.Errorf("o1's own backup run: node %q app %q seq %d, want no node, _platform, 1", node, app, seq)
	}
}

// The node ring's named operations each name one organisation's rows: o1
// and o2 both hold a node n1, both named box.
func TestNodeRingOperationsStayInOrg(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, org := range []string{"o1", "o2"} {
		if err := s.UpsertNode(ctx, org, Node{ID: "n1", Name: "box", Arch: "amd64"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UpsertNode(ctx, "o2", Node{ID: "n0", Name: "other", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	// Node tokens.
	for org, h := range map[string]string{"o1": "h1", "o2": "h2"} {
		if err := s.PutNodeToken(ctx, org, "n1", h, now); err != nil {
			t.Fatal(err)
		}
	}
	for h, want := range map[string]string{"h1": "o1/n1/box", "h2": "o2/n1/box"} {
		org, id, name, err := s.NodeTokenByHash(ctx, h)
		if err != nil || org+"/"+id+"/"+name != want {
			t.Errorf("NodeTokenByHash(%s) = %s/%s/%s %v, want %s", h, org, id, name, err, want)
		}
	}
	if _, _, _, err := s.NodeTokenByHash(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown node token: %v", err)
	}
	if err := s.PutNodeToken(ctx, "o1", "ghost", "h3", now); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.NodeTokenByHash(ctx, "h3"); !errors.Is(err, ErrNotFound) {
		t.Errorf("token of a node that is gone: %v, want ErrNotFound", err)
	}
	if err := s.PutNodeToken(ctx, "o1", "n1", "h4", now); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.NodeTokenByHash(ctx, "h1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("replaced token still works: %v", err)
	}
	if org, _, _, err := s.NodeTokenByHash(ctx, "h2"); err != nil || org != "o2" {
		t.Errorf("o2's token after o1's was replaced: %s %v", org, err)
	}

	// Names.
	if id, err := s.NodeIDByName(ctx, "o2", "other"); err != nil || id != "n0" {
		t.Errorf("NodeIDByName(o2, other) = %s %v", id, err)
	}
	if _, err := s.NodeIDByName(ctx, "o1", "other"); !errors.Is(err, ErrNotFound) {
		t.Errorf("NodeIDByName(o1, other): %v, want ErrNotFound (o2's name)", err)
	}

	// Last seen, reports, generations.
	if err := s.TouchNode(ctx, "o1", "n1", now); err != nil {
		t.Fatal(err)
	}
	seen := func(org string) time.Time {
		ns, err := s.Nodes(ctx, org)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range ns {
			if n.ID == "n1" {
				return n.LastSeen
			}
		}
		t.Fatalf("%s has no n1", org)
		return time.Time{}
	}
	if !seen("o1").Equal(now.UTC()) || !seen("o2").IsZero() {
		t.Errorf("last seen: o1 %v, o2 %v; want o1's alone", seen("o1"), seen("o2"))
	}
	if err := s.PutNodeReport(ctx, "o1", "n1", "first", now); err != nil {
		t.Fatal(err)
	}
	if err := s.PutNodeReport(ctx, "o1", "n1", "second", now); err != nil {
		t.Fatal(err)
	}
	if r, err := s.NodeReports(ctx, "o1"); err != nil || len(r) != 1 || r[0].Body != "second" {
		t.Errorf("o1's reports = %+v %v", r, err)
	}
	if r, err := s.NodeReports(ctx, "o2"); err != nil || len(r) != 0 {
		t.Errorf("o2's reports = %+v %v, want none", r, err)
	}
	for range 2 {
		if _, err := s.PutAssignment(ctx, "o2", "n1", []byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	if g, err := s.AssignmentGeneration(ctx, "o1", "n1"); err != nil || g != 0 {
		t.Errorf("o1's generation = %d %v, want 0 (none)", g, err)
	}
	if g, err := s.AssignmentGeneration(ctx, "o2", "n1"); err != nil || g != 2 {
		t.Errorf("o2's generation = %d %v, want 2", g, err)
	}

	// Join tokens.
	if err := s.PutJoinToken(ctx, "o1", "ja", now, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.PutJoinToken(ctx, "o2", "jb", now, "box"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutJoinToken(ctx, "o1", "jold", now.Add(-2*time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	if org, replace, err := s.ConsumeJoinToken(ctx, "jb", now, time.Hour); err != nil || org != "o2" || replace != "box" {
		t.Errorf("ConsumeJoinToken(jb) = %s %q %v, want o2 box", org, replace, err)
	}
	if _, _, err := s.ConsumeJoinToken(ctx, "jb", now, time.Hour); !errors.Is(err, ErrNotFound) {
		t.Errorf("a used join token: %v, want ErrNotFound", err)
	}
	if _, _, err := s.ConsumeJoinToken(ctx, "jold", now, time.Hour); !errors.Is(err, ErrJoinTokenExpired) {
		t.Errorf("an old join token: %v, want ErrJoinTokenExpired", err)
	}
	if org, _, err := s.ConsumeJoinToken(ctx, "jold", now, 3*time.Hour); err != nil || org != "o1" {
		t.Errorf("an expired token stays unused: %s %v", org, err)
	}
	if err := s.SetJoinTokenNode(ctx, "o1", "jb", "n1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetJoinTokenNode(ctx, "o1", "ja", "n1"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"o1", "ja", "n1"}, {"o2", "jb", ""}} {
		if got := rowOf(t, s, `SELECT node_id FROM join_tokens WHERE org_id=? AND hash=?`, c[0], c[1]); got != c[2] {
			t.Errorf("join token %s/%s node = %v, want %q", c[0], c[1], got, c[2])
		}
	}
}
