package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Two requests for one node are both pending, oldest first; a run naming
// the first finishes only it, and another node never finishes it.
func TestCleanupRequestsQueue(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	t0 := time.Unix(1000, 0)
	for i, id := range []string{"cr-b", "cr-a"} { // inserted out of name order
		if err := s.PutCleanupRequest(ctx, id, "n1", "op", t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutCleanupRequest(ctx, "cr-other", "n2", "op", t0); err != nil {
		t.Fatal(err)
	}
	if got, err := s.PendingCleanupRequests(ctx, "n1"); err != nil || !slices.Equal(got, []string{"cr-b", "cr-a"}) {
		t.Fatalf("n1 pending = %v %v, want [cr-b cr-a]", got, err)
	}
	if err := s.FinishCleanupRequest(ctx, "n2", "cr-b", t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("n2 finishing n1's request: %v, want ErrNotFound", err)
	}
	if err := s.FinishCleanupRequest(ctx, "n1", "cr-b", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishCleanupRequest(ctx, "n1", "cr-b", t0.Add(2*time.Minute)); err != nil {
		t.Errorf("a retried finish: %v", err)
	}
	if got, err := s.PendingCleanupRequests(ctx, "n1"); err != nil || !slices.Equal(got, []string{"cr-a"}) {
		t.Errorf("n1 pending after finishing cr-b = %v %v, want [cr-a]", got, err)
	}
	if got, err := s.PendingCleanupRequests(ctx, "n2"); err != nil || !slices.Equal(got, []string{"cr-other"}) {
		t.Errorf("n2 pending = %v %v, want [cr-other]", got, err)
	}
}

// A run is recorded once, under its node; the same id again is ErrExists
// from its node and ErrNotFound from another, and changes nothing.
func TestCleanupRunsPerNode(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	t0 := time.Unix(2000, 0).UTC()
	r := model.CleanupResult{RunID: "run-1", OK: true, FreedBytes: 30, Started: t0, Finished: t0.Add(time.Second),
		Removed: []model.RemovedImage{{Ref: "registry.example.net/shop/web:v1", ID: "sha256:aa", SizeBytes: 30}}}
	if err := s.PutCleanupRun(ctx, "n1", r); err != nil {
		t.Fatal(err)
	}
	if err := s.PutCleanupRun(ctx, "n1", r); !errors.Is(err, ErrExists) {
		t.Errorf("the same run again: %v, want ErrExists", err)
	}
	other := r
	other.Error, other.OK = "forged", false
	if err := s.PutCleanupRun(ctx, "n2", other); !errors.Is(err, ErrNotFound) {
		t.Errorf("n2 with n1's run id: %v, want ErrNotFound", err)
	}
	later := model.CleanupResult{RunID: "run-2", OK: false, Error: "engine unreachable", Started: t0.Add(time.Hour), Finished: t0.Add(time.Hour)}
	if err := s.PutCleanupRun(ctx, "n1", later); err != nil {
		t.Fatal(err)
	}
	runs, err := s.CleanupRuns(ctx, "n1", 10)
	if err != nil || len(runs) != 2 {
		t.Fatalf("n1's runs = %+v %v", runs, err)
	}
	if runs[0].RunID != "run-2" || runs[0].OK || runs[0].Error != "engine unreachable" || len(runs[0].Removed) != 0 {
		t.Errorf("newest run = %+v", runs[0])
	}
	if got := runs[1]; got.RunID != "run-1" || !got.OK || got.FreedBytes != 30 || !slices.Equal(got.Removed, r.Removed) ||
		!got.Started.Equal(t0) {
		t.Errorf("first run = %+v", got)
	}
	if runs, err := s.CleanupRuns(ctx, "n2", 10); err != nil || len(runs) != 0 {
		t.Errorf("n2's runs = %+v %v, want none", runs, err)
	}
	if runs, err := s.CleanupRuns(ctx, "n1", 1); err != nil || len(runs) != 1 || runs[0].RunID != "run-2" {
		t.Errorf("n1's newest run = %+v %v", runs, err)
	}
}

// A node's deployment history holds the done and running deployments of the apps with
// a fragment on it, in the organisations it is granted to, newest first and
// at most perApp; never another node's app or an ungranted organisation's.
func TestNodeDeploymentsOnlyGrantedOrgs(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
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
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.q.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, org := range []string{"o1", "o2"} {
		for _, app := range []string{"a", "b"} {
			sc := scopeAll(s, org)
			if _, err := sc.PutSpec(ctx, app, []byte("spec-"+org+"-"+app), "d"); err != nil {
				t.Fatal(err)
			}
			for i, state := range []string{"done", "done", "failed", "done", "running"} {
				d := Deployment{ID: org + "-" + app + "-" + string(rune('1'+i)), App: app, SpecVersion: 1, State: state,
					Images:    map[string]string{"web": "registry.example.net/" + app + ":" + string(rune('1'+i))},
					StartedAt: time.Unix(int64(100+i), 0)}
				if err := sc.PutDeployment(ctx, d); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	// o1's a and o2's a are on n2; o1's b on n1. o2's grant to n1 is none:
	// a fragment there (left behind) is never read.
	exec(`INSERT INTO app_fragments(org_id,app,node_id,fragment,deployment,generation) VALUES('o1','b','n1','{}','x',1)`)
	exec(`INSERT INTO app_fragments(org_id,app,node_id,fragment,deployment,generation) VALUES('o1','a','n2','{}','x',1)`)
	exec(`INSERT INTO app_fragments(org_id,app,node_id,fragment,deployment,generation) VALUES('o2','a','n2','{}','x',1)`)
	exec(`INSERT INTO app_fragments(org_id,app,node_id,fragment,deployment,generation) VALUES('o2','b','n1','{}','x',1)`)

	ids := func(node string, per int) []string {
		t.Helper()
		ds, err := s.ForNode(node).NodeDeployments(ctx, per)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, d := range ds {
			if string(d.Spec) != "spec-"+d.Org+"-"+d.App {
				t.Errorf("%s: spec %q", d.ID, d.Spec)
			}
			if d.Running != strings.HasSuffix(d.ID, "-5") {
				t.Errorf("%s: Running = %v", d.ID, d.Running)
			}
			out = append(out, d.ID)
		}
		return out
	}
	if got, want := ids("n1", 20), []string{"o1-b-4", "o1-b-2", "o1-b-1", "o1-b-5"}; !slices.Equal(got, want) {
		t.Errorf("n1's history = %v, want %v", got, want)
	}
	if got, want := ids("n2", 2), []string{"o1-a-4", "o1-a-2", "o1-a-5", "o2-a-4", "o2-a-2", "o2-a-5"}; !slices.Equal(got, want) {
		t.Errorf("n2's history, 2 per app = %v, want %v", got, want)
	}
	if _, err := s.ForNode("").NodeDeployments(ctx, 3); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("a handle with no node: %v, want ErrOutOfScope", err)
	}
}

// PruneCleanup keeps a node's newest runs and its recent ones, every
// pending request, and never touches another node's rows.
func TestPruneCleanup(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	t0 := time.Unix(10000, 0).UTC()
	for i := range 5 {
		at := t0.Add(time.Duration(i) * time.Hour)
		for _, n := range []string{"n1", "n2"} {
			if err := s.PutCleanupRun(ctx, n, model.CleanupResult{RunID: n + "-run-" + string(rune('0'+i)), OK: true, Started: at, Finished: at}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, r := range []struct {
		id   string
		at   time.Time
		done bool
	}{{"old-done", t0, true}, {"old-pending", t0, false}, {"new-done", t0.Add(10 * time.Hour), true}} {
		if err := s.PutCleanupRequest(ctx, r.id, "n1", "op", r.at); err != nil {
			t.Fatal(err)
		}
		if r.done {
			if err := s.FinishCleanupRequest(ctx, "n1", r.id, r.at); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Keep 3 runs, and nothing finished before t0+2h30m: runs 3 and 4.
	if err := s.PruneCleanup(ctx, "n1", 3, t0.Add(150*time.Minute)); err != nil {
		t.Fatal(err)
	}
	ids := func(n string) []string {
		rs, err := s.CleanupRuns(ctx, n, 0)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rs {
			out = append(out, r.RunID)
		}
		return out
	}
	if got := ids("n1"); !slices.Equal(got, []string{"n1-run-4", "n1-run-3"}) {
		t.Errorf("n1's runs = %v", got)
	}
	if got := ids("n2"); len(got) != 5 {
		t.Errorf("n2's runs = %v, want all 5", got)
	}
	if err := s.PruneCleanup(ctx, "n1", 1, t0); err != nil {
		t.Fatal(err)
	}
	if got := ids("n1"); !slices.Equal(got, []string{"n1-run-4"}) {
		t.Errorf("n1's runs, keeping 1 = %v", got)
	}
	var reqs []string
	rows, err := s.q.QueryContext(ctx, `SELECT id FROM cleanup_requests ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		reqs = append(reqs, id)
	}
	if !slices.Equal(reqs, []string{"new-done", "old-pending"}) {
		t.Errorf("requests left = %v, want the recent one and the pending one", reqs)
	}
	if p, _ := s.PendingCleanupRequests(ctx, "n1"); !slices.Equal(p, []string{"old-pending"}) {
		t.Errorf("pending after prune = %v", p)
	}
}
