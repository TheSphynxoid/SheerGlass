package store

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"
)

// RollingNodeReports names the reports of an organisation's granted
// rolling nodes: n1 (granted to default) rolls, n2 (granted to default and
// shop) does not, n3 (granted to shop alone) rolls.
func TestRollingNodeReportsStayInOrg(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	shop, err := s.CreateOrg(ctx, "shop", "shop")
	if err != nil {
		t.Fatal(err)
	}
	grants := map[string][]string{"n1": {"default"}, "n2": {"default", shop.ID}, "n3": {shop.ID}}
	for _, id := range []string{"n1", "n2", "n3"} {
		if err := s.UpsertNode(ctx, Node{ID: id, Name: id, Arch: "amd64"}); err != nil {
			t.Fatal(err)
		}
		for _, org := range grants[id] {
			if err := s.GrantNode(ctx, id, org, "test", time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.PutNodeReport(ctx, id, "report/"+id, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"n1", "n3"} {
		if _, err := s.SetNodeRolling(ctx, id, true); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.RollingNodeReports(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].NodeID != "n1" || got[0].Body != "report/n1" {
		t.Errorf("default's rolling reports = %+v, want n1's alone", got)
	}
	if got, err := s.RollingNodeReports(ctx, shop.ID); err != nil || len(got) != 1 || got[0].NodeID != "n3" {
		t.Errorf("shop's rolling reports = %+v, %v; want n3's alone", got, err)
	}
	if got, err := s.NodeReports(ctx, shop.ID); err != nil || len(got) != 2 || got[0].NodeID != "n2" || got[1].NodeID != "n3" {
		t.Errorf("shop's reports = %+v, %v; want n2's and n3's", got, err)
	}
}

// nodeWorld seeds orgs o1 and o2 (apps a and b each), the box's nodes n1
// (granted to o1) and n2 (granted to o1 and o2), and, for every (org,
// node, app), a queued run, a backup request and an import with the id
// "<node>-<app>": the same ids in both orgs. o2's rows on n1 are of an
// organisation n1 is not granted to. It returns o1's app ids by name.
func nodeWorld(t *testing.T, s *Store) map[string]string {
	t.Helper()
	ctx := context.Background()
	ids := seedScoped(t, s)
	now := time.Now().UnixNano()
	for _, node := range []string{"n1", "n2"} {
		if err := s.UpsertNode(ctx, Node{ID: node, Name: node, Arch: "amd64"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range [][2]string{{"n1", "o1"}, {"n2", "o1"}, {"n2", "o2"}} {
		if err := s.GrantNode(ctx, g[0], g[1], "test", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	for _, org := range []string{"o1", "o2"} {
		for _, node := range []string{"n1", "n2"} {
			for _, app := range []string{"a", "b"} {
				id := node + "-" + app
				r := sampleRun(id)
				r.Org, r.App, r.NodeID = org, app, node
				if err := scopeAll(s, org).InsertRun(ctx, r); err != nil {
					t.Fatal(err)
				}
				if _, err := s.db.Exec(`INSERT INTO backup_requests(org_id, id, node_id, app, resource, kind, actor, created_at)
					VALUES(?,?,?,?,'db','backup','owner',?)`, org, id, node, app, now); err != nil {
					t.Fatal(err)
				}
				if err := execPlain(s, `INSERT INTO imports(org_id, id, node_id, app, resource, spec, actor, created_at)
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
	if err := s.db.QueryRow(q, org, id).Scan(&v); err != nil {
		t.Fatalf("%s (%s %s): %v", q, org, id, err)
	}
	return v
}

// Each NodeScoped method reaches only its own node's rows of the
// organisations it is granted to: never another node's, nor the rows on
// its node of an organisation it is not granted to.
func TestNodeScopedOnlyOwnNode(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	nodeWorld(t, s)
	n1 := s.ForNode("n1")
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
			t.Errorf("o2's %s (on n1, not granted to o2) is %v", id, got)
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
	if err := n1.FinishBackupRequest(ctx, "o1", "n2-a", at); err != nil {
		t.Fatal(err)
	}
	if err := n1.FinishBackupRequest(ctx, "o1", "n1-a", at); err != nil {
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
		if err := execPlain(s, `INSERT INTO backup_runs(org_id, seq, node_id, app, resource, target, kind, ok, error, size_bytes, at)
			VALUES('o2', ?, 'n1', 'a', 'db', 'local', 'backup', 1, '', 0, 0)`, i+1); err != nil {
			t.Fatal(err)
		}
	}
	if err := n1.PutBackupRun(ctx, "o1", BackupRun{App: "b", Resource: "db", Target: "local", Kind: "backup", OK: true, At: at}); err != nil {
		t.Fatal(err)
	}
	if err := n1.PutBackupRun(ctx, "o2", BackupRun{App: "b", Resource: "db", Target: "local", Kind: "backup", OK: true, At: at}); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("PutBackupRun for o2, not granted n1: %v, want ErrOutOfScope", err)
	}
	var runOrg, runNode, runApp string
	var seq int
	if err := s.db.QueryRow(`SELECT org_id, node_id, app, seq FROM backup_runs WHERE org_id='o1'`).Scan(&runOrg, &runNode, &runApp, &seq); err != nil {
		t.Fatal(err)
	}
	if runNode != "n1" || runApp != "b" || seq != 1 {
		t.Errorf("node n1's backup run: node %s app %s seq %d, want n1 b 1 (o1's own sequence)", runNode, runApp, seq)
	}
	var o2Runs int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM backup_runs WHERE org_id='o2'`).Scan(&o2Runs); err != nil || o2Runs != 3 {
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
		if _, err := s.db.Exec(`INSERT INTO volume_usage(org_id, node_id, name, used_bytes, cap_bytes, at) VALUES(?,?,?,7,0,0)`,
			r[0], r[1], r[2]); err != nil {
			t.Fatal(err)
		}
	}
	if err := n1.PutVolumeUsage(ctx, "o1", []VolumeUsage{{Name: "v", UsedBytes: 1}, {Name: "v", UsedBytes: 3, CapBytes: 4}}, at); err != nil {
		t.Fatal(err)
	}
	if err := n1.PutVolumeUsage(ctx, "o2", nil, at); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("PutVolumeUsage for o2, not granted n1: %v, want ErrOutOfScope", err)
	}
	vols := map[string]string{}
	rows, err := s.db.Query(`SELECT org_id||'/'||node_id||'/'||name, used_bytes||'/'||cap_bytes FROM volume_usage`)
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

	// The node ring's own rows: the handle's node's, never another node's.
	if _, err := s.SetNodeRolling(ctx, "n2", true); err != nil {
		t.Fatal(err)
	}
	if on, err := n1.Rolling(ctx); err != nil || on {
		t.Errorf("Rolling = %v %v, want false (n2 rolls, not n1)", on, err)
	}
	if _, err := s.PutAssignment(ctx, "n2", []byte(`{"n2":1}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := n1.Assignment(ctx); !errors.Is(err, ErrNotFound) {
		t.Errorf("Assignment before any of n1's: %v, want ErrNotFound", err)
	}
	if g, err := n1.PutAssignment(ctx, []byte(`{"n1":1}`)); err != nil || g != 1 {
		t.Errorf("PutAssignment = %d %v, want generation 1", g, err)
	}
	if b, _, err := n1.Assignment(ctx); err != nil || string(b) != `{"n1":1}` {
		t.Errorf("Assignment = %s %v", b, err)
	}
	if b, g, err := s.Assignment(ctx, "n2"); err != nil || string(b) != `{"n2":1}` || g != 1 {
		t.Errorf("n2's assignment = %s %d %v, want unchanged", b, g, err)
	}
	if _, _, err := s.SetNodeKey(ctx, "n2", "pub-n2", "key-n2", at); err != nil {
		t.Fatal(err)
	}
	if k, id, err := n1.NodeKey(ctx); err != nil || k != "" || id != "" {
		t.Errorf("NodeKey = %q %q %v, want none (n2 has the key)", k, id, err)
	}
}

func boolInt64(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// Settling sees only an unsettled fragment on its own node, of an
// organisation the node is granted to, whose deployment of the same app is
// still running.
func TestSettlingOnlyOwnNodeAndGrantedOrgs(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	nodeWorld(t, s)
	exec := func(q string, args ...any) {
		t.Helper()
		if err := execPlain(s, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	dep := func(org, app, id, state string) {
		t.Helper()
		exec(`INSERT INTO deployments(org_id,id,app,spec_version,images,state,error,actor,started_at,finished_at)
			VALUES(?,?,?,1,'{}',?,'','x',1,0)`, org, id, app, state)
	}
	frag := func(org, app, node, deployment string, settled int) {
		t.Helper()
		exec(`INSERT OR REPLACE INTO app_fragments(org_id,app,node_id,fragment,deployment,generation,settled)
			VALUES(?,?,?,'{}',?,1,?)`, org, app, node, deployment, settled)
	}
	want := func(step string, n1, n2 bool) {
		t.Helper()
		for node, w := range map[string]bool{"n1": n1, "n2": n2} {
			got, err := s.ForNode(node).Settling(ctx)
			if err != nil || got != w {
				t.Errorf("%s: %s Settling = %v, %v; want %v", step, node, got, err, w)
			}
		}
	}
	want("nothing deployed", false, false)

	// o2 is not granted to n1: its running deployment there is not n1's.
	dep("o2", "a", "d-o2-a", "running")
	frag("o2", "a", "n1", "d-o2-a", 0)
	want("o2's fragment on n1", false, false)

	// A fragment on the other node is that node's.
	dep("o1", "a", "d-o1-a", "running")
	frag("o1", "a", "n2", "d-o1-a", 0)
	want("o1's fragment on n2", false, true)
	frag("o1", "a", "n2", "d-o1-a", 1)
	want("settled on n2", false, false)

	// A finished deployment, or one of another app with the same id, waits
	// on nothing.
	dep("o1", "b", "d-o1-b", "done")
	frag("o1", "b", "n1", "d-o1-b", 0)
	frag("o1", "a", "n1", "d-o1-b", 0)
	want("done deployment on n1", false, false)

	frag("o1", "a", "n1", "d-o1-a", 0)
	want("running deployment on n1", true, false)
}

// A node handle with no node refuses every operation.
func TestNodeScopedRefusesWithoutNode(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	nodeWorld(t, s)
	for name, nc := range map[string]*NodeScoped{
		"no node": s.ForNode(""),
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
		calls["FinishBackupRequest"] = nc.FinishBackupRequest(ctx, "o1", "n1-a", at)
		calls["PutBackupRun"] = nc.PutBackupRun(ctx, "o1", BackupRun{App: "a"})
		_, calls["PendingImports"] = nc.PendingImports(ctx, time.Unix(0, 0))
		calls["FinishImport"] = nc.FinishImport(ctx, "n1-a", true, "", "", at)
		calls["PutVolumeUsage"] = nc.PutVolumeUsage(ctx, "o1", nil, at)
		_, calls["Orgs"] = nc.Orgs(ctx)
		_, calls["Rolling"] = nc.Rolling(ctx)
		_, calls["Settling"] = nc.Settling(ctx)
		_, _, calls["Assignment"] = nc.Assignment(ctx)
		_, calls["PutAssignment"] = nc.PutAssignment(ctx, []byte("{}"))
		_, _, calls["NodeKey"] = nc.NodeKey(ctx)
		for m, err := range calls {
			if !errors.Is(err, ErrOutOfScope) {
				t.Errorf("%s: %s = %v, want ErrOutOfScope", name, m, err)
			}
		}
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
		for _, id := range []string{"n1-b", "n1-a"} {
			out := org
			if id == "n1-a" {
				out = org + "-a"
			}
			if err := execPlain(s, `UPDATE runs SET output=?, output_len=? WHERE org_id=? AND id=?`, []byte(out), len(out), org, id); err != nil {
				t.Fatal(err)
			}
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
	if err := s.db.QueryRow(`SELECT org_id, node_id, app, seq FROM backup_runs WHERE org_id='o1'`).Scan(&org, &node, &app, &seq); err != nil {
		t.Fatal(err)
	}
	if node != "" || app != "_platform" || seq != 1 {
		t.Errorf("o1's own backup run: node %q app %q seq %d, want no node, _platform, 1", node, app, seq)
	}
}

// The node ring's named operations are the box's, keyed by node.
func TestNodeRingOperations(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, n := range []Node{{ID: "n1", Name: "box", Arch: "amd64"}, {ID: "n0", Name: "other", Arch: "amd64"}} {
		if err := s.UpsertNode(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.GrantNode(ctx, "n1", "o1", "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantNode(ctx, "n0", "o2", "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	// Node tokens.
	for id, h := range map[string]string{"n1": "h1", "n0": "h2"} {
		if err := s.PutNodeToken(ctx, id, h, now); err != nil {
			t.Fatal(err)
		}
	}
	for h, want := range map[string]string{"h1": "n1/box", "h2": "n0/other"} {
		id, name, err := s.NodeTokenByHash(ctx, h)
		if err != nil || id+"/"+name != want {
			t.Errorf("NodeTokenByHash(%s) = %s/%s %v, want %s", h, id, name, err, want)
		}
	}
	if _, _, err := s.NodeTokenByHash(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown node token: %v", err)
	}
	if err := s.PutNodeToken(ctx, "ghost", "h3", now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.NodeTokenByHash(ctx, "h3"); !errors.Is(err, ErrNotFound) {
		t.Errorf("token of a node that is gone: %v, want ErrNotFound", err)
	}
	if err := s.PutNodeToken(ctx, "n1", "h4", now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.NodeTokenByHash(ctx, "h1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("replaced token still works: %v", err)
	}
	if id, _, err := s.NodeTokenByHash(ctx, "h2"); err != nil || id != "n0" {
		t.Errorf("n0's token after n1's was replaced: %s %v", id, err)
	}

	// Names are the box's.
	if id, err := s.NodeIDByName(ctx, "other"); err != nil || id != "n0" {
		t.Errorf("NodeIDByName(other) = %s %v", id, err)
	}
	if _, err := s.NodeIDByName(ctx, "nosuch"); !errors.Is(err, ErrNotFound) {
		t.Errorf("NodeIDByName(nosuch): %v, want ErrNotFound", err)
	}

	// Last seen, reports, generations.
	if err := s.TouchNode(ctx, "n1", now); err != nil {
		t.Fatal(err)
	}
	all, err := s.AllNodes(ctx)
	if err != nil || len(all) != 2 || all[0].ID != "n1" || all[1].ID != "n0" {
		t.Fatalf("AllNodes = %+v %v, want box then other", all, err)
	}
	if !all[0].LastSeen.Equal(now.UTC()) || !all[1].LastSeen.IsZero() {
		t.Errorf("last seen: n1 %v, n0 %v; want n1's alone", all[0].LastSeen, all[1].LastSeen)
	}
	if err := s.PutNodeReport(ctx, "n1", "first", now); err != nil {
		t.Fatal(err)
	}
	if err := s.PutNodeReport(ctx, "n1", "second", now); err != nil {
		t.Fatal(err)
	}
	if r, err := s.NodeReports(ctx, "o1"); err != nil || len(r) != 1 || r[0].Body != "second" {
		t.Errorf("o1's reports = %+v %v", r, err)
	}
	if r, err := s.NodeReports(ctx, "o2"); err != nil || len(r) != 0 {
		t.Errorf("o2's reports = %+v %v, want none", r, err)
	}
	for range 2 {
		if _, err := s.PutAssignment(ctx, "n0", []byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	if g, err := s.AssignmentGeneration(ctx, "n1"); err != nil || g != 0 {
		t.Errorf("n1's generation = %d %v, want 0 (none)", g, err)
	}
	if g, err := s.AssignmentGeneration(ctx, "n0"); err != nil || g != 2 {
		t.Errorf("n0's generation = %d %v, want 2", g, err)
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
	if err := s.SetJoinTokenNode(ctx, "ja", "n1"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"o1", "ja", "n1"}, {"o2", "jb", ""}} {
		if got := rowOf(t, s, `SELECT node_id FROM join_tokens WHERE grant_org=? AND hash=?`, c[0], c[1]); got != c[2] {
			t.Errorf("join token %s/%s node = %v, want %q", c[0], c[1], got, c[2])
		}
	}
}
