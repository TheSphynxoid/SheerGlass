package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// emptyDB is a migrated database with nothing in it. Running every migration
// for each test takes most of the package's time under the race detector.
var emptyDB = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "store-test-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	s, err := Open(filepath.Join(dir, "state.db"), testOptions)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	copied := filepath.Join(dir, "copy.db")
	if err := s.Backup(context.Background(), copied); err != nil {
		return nil, err
	}
	return os.ReadFile(copied)
})

// openTest is a new store, opened over a copy of emptyDB.
func openTest(t *testing.T) *Store {
	t.Helper()
	b, err := emptyDB()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSpecVersionsIncrease(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	v1, err := scopeAll(s, "default").PutSpec(ctx, "galerie", []byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	v2, err := scopeAll(s, "default").PutSpec(ctx, "galerie", []byte("b"))
	if err != nil {
		t.Fatal(err)
	}
	if v1 != 1 || v2 != 2 {
		t.Fatalf("versions = %d, %d", v1, v2)
	}
	raw, v, err := scopeAll(s, "default").LatestSpec(ctx, "galerie")
	if err != nil || string(raw) != "b" || v != 2 {
		t.Fatalf("latest = %q %d %v", raw, v, err)
	}
	if raw, err := scopeAll(s, "default").Spec(ctx, "galerie", 1); err != nil || string(raw) != "a" {
		t.Fatalf("spec 1 = %q %v", raw, err)
	}
	if _, err := scopeAll(s, "default").Spec(ctx, "galerie", 3); !errors.Is(err, ErrNotFound) {
		t.Fatalf("spec 3: %v", err)
	}
	if _, err := scopeAll(s, "other").Spec(ctx, "galerie", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other org's spec: %v", err)
	}
}

func TestOrgIsolation(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := scopeAll(s, "default").PutSpec(ctx, "galerie", []byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "default").PutOverride(ctx, "galerie", "env.X", "1", "me"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(ctx, Node{ID: "n1", Name: "n1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantNode(ctx, "n1", "default", "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "default").PutDeployment(ctx, Deployment{ID: "d1", OrgID: "default", App: "galerie", State: "pending"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := scopeAll(s, "other").LatestSpec(ctx, "galerie"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("spec leaked: %v", err)
	}
	if o, _ := scopeAll(s, "other").Overrides(ctx, "galerie"); len(o) != 0 {
		t.Fatal("override leaked")
	}
	if n, _ := s.Nodes(ctx, "other"); len(n) != 0 {
		t.Fatal("node leaked")
	}
	if n, _ := s.Nodes(ctx, "default"); len(n) != 1 {
		t.Fatal("granted node missing in default")
	}
	if d, _ := scopeAll(s, "other").Deployments(ctx, "galerie"); len(d) != 0 {
		t.Fatal("deployment leaked")
	}
	if o, _ := scopeAll(s, "default").Overrides(ctx, "galerie"); len(o) != 1 {
		t.Fatal("override missing in default")
	}
}

func TestAssignmentGenerationIncreases(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	g1, err := s.PutAssignment(ctx, "n1", []byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	g2, err := s.PutAssignment(ctx, "n1", []byte("b"))
	if err != nil {
		t.Fatal(err)
	}
	if g2 <= g1 {
		t.Fatalf("gen %d !> %d", g2, g1)
	}
	a, g, err := s.Assignment(ctx, "n1")
	if err != nil || string(a) != "b" || g != g2 {
		t.Fatalf("got %q %d %v", a, g, err)
	}
}

func TestMigrationsIdempotent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(p, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scopeAll(s, "default").PutSpec(context.Background(), "a", []byte("x")); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(p, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, v, err := scopeAll(s, "default").LatestSpec(context.Background(), "a"); err != nil || v != 1 {
		t.Fatalf("%d %v", v, err)
	}
	files, _ := migrationFS.ReadDir("migrations")
	want := len(files)
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil || n != want {
		t.Fatalf("migrations rows = %d %v", n, err)
	}
}

func TestNodeAndDeploymentRoundTrip(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	seen := time.Unix(1700000000, 0).UTC()
	n := Node{ID: "n1", Name: "box", Arch: "amd64", CPUs: 4, MemoryMB: 8192, LastSeen: seen,
		Disks: []Disk{{Mount: "/", SizeBytes: 10, FreeBytes: 5}}, GPUs: []GPU{{Model: "x", MemoryMB: 8}}}
	if err := s.UpsertNode(ctx, n); err != nil {
		t.Fatal(err)
	}
	n.CPUs = 8
	if err := s.UpsertNode(ctx, n); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantNode(ctx, "n1", "default", "test", seen); err != nil {
		t.Fatal(err)
	}
	ns, err := s.Nodes(ctx, "default")
	if err != nil || len(ns) != 1 || ns[0].CPUs != 8 || len(ns[0].Disks) != 1 || ns[0].GPUs[0].Model != "x" || !ns[0].LastSeen.Equal(seen) {
		t.Fatalf("%+v %v", ns, err)
	}
	d := Deployment{ID: "d1", OrgID: "default", App: "g", SpecVersion: 1, Images: map[string]string{"web": "img"}, State: "pending", Actor: "me", StartedAt: seen}
	if err := scopeAll(s, "default").PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
	d.State = "done"
	d.FinishedAt = seen.Add(time.Minute)
	if err := scopeAll(s, "default").PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
	ds, err := scopeAll(s, "default").Deployments(ctx, "g")
	if err != nil || len(ds) != 1 || ds[0].State != "done" || ds[0].Images["web"] != "img" || !ds[0].FinishedAt.Equal(seen.Add(time.Minute)) {
		t.Fatalf("%+v %v", ds, err)
	}
}

func TestDeploymentByIDAndWarnings(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := scopeAll(s, "default").PutDeployment(ctx, Deployment{ID: "d1", OrgID: "default", App: "g", State: "running"}); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "default").SetDeploymentWarnings(ctx, "d1", []string{"no dns"}); err != nil {
		t.Fatal(err)
	}
	d, err := scopeAll(s, "default").Deployment(ctx, "d1")
	if err != nil || d.App != "g" || len(d.Warnings) != 1 || d.Warnings[0] != "no dns" {
		t.Fatalf("%+v %v", d, err)
	}
	// A later state change keeps the warnings it read.
	d.State = "done"
	if err := scopeAll(s, "default").PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
	if d, err = scopeAll(s, "default").Deployment(ctx, "d1"); err != nil || d.State != "done" || len(d.Warnings) != 1 {
		t.Fatalf("%+v %v", d, err)
	}
	if _, err := scopeAll(s, "other").Deployment(ctx, "d1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("other org: err = %v", err)
	}
	if err := scopeAll(s, "default").SetDeploymentWarnings(ctx, "nope", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id: err = %v", err)
	}
}

func TestTxRollbackAndBackup(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	boom := errors.New("boom")
	err := s.Tx(ctx, func(tx *Store) error {
		if _, err := scopeAll(tx, "default").PutSpec(ctx, "a", []byte("x")); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, _, err := scopeAll(s, "default").LatestSpec(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rollback failed: %v", err)
	}
	if err := s.Tx(ctx, func(tx *Store) error {
		_, err := scopeAll(tx, "default").PutSpec(ctx, "a", []byte("x"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "bk.db")
	if err := s.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	b, err := Open(dest, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, v, err := scopeAll(b, "default").LatestSpec(ctx, "a"); err != nil || v != 1 {
		t.Fatalf("backup: %d %v", v, err)
	}
}

func TestPragmas(t *testing.T) {
	s := openTest(t)
	var mode string
	var busy int
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q %v", mode, err)
	}
	if err := s.db.QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil || busy != 5000 {
		t.Fatalf("busy_timeout = %d %v", busy, err)
	}
}

func TestConcurrentReadThenWriteTx(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := s.db.Exec(`CREATE TABLE chain (v INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	const n = 50
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			errs <- s.Tx(ctx, func(tx *Store) error {
				var max int
				if err := tx.q.QueryRowContext(ctx, `SELECT COALESCE(MAX(v),0) FROM chain`).Scan(&max); err != nil {
					return err
				}
				_, err := tx.q.ExecContext(ctx, `INSERT INTO chain(v) VALUES(?)`, max+1)
				return err
			})
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	var cnt, mx int
	if err := s.db.QueryRow(`SELECT COUNT(*), MAX(v) FROM chain`).Scan(&cnt, &mx); err != nil || cnt != n || mx != n {
		t.Fatalf("count=%d max=%d %v", cnt, mx, err)
	}
}

func TestRaiseGeneration(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	// No assignment yet: the counter is created at gen.
	old, raised, err := s.RaiseGeneration(ctx, "n1", 7)
	if err != nil || !raised || old != 0 {
		t.Fatalf("raise on empty = %d %v %v", old, raised, err)
	}
	if g, err := s.PutAssignment(ctx, "n1", []byte("a")); err != nil || g != 8 {
		t.Fatalf("next generation = %d, %v; want 8", g, err)
	}
	// Raising keeps the body; a lower value is a no-op.
	if old, raised, err := s.RaiseGeneration(ctx, "n1", 20); err != nil || !raised || old != 8 {
		t.Fatalf("raise = %d %v %v", old, raised, err)
	}
	if _, raised, err := s.RaiseGeneration(ctx, "n1", 5); err != nil || raised {
		t.Fatalf("lower raise = %v %v", raised, err)
	}
	b, g, err := s.Assignment(ctx, "n1")
	if err != nil || string(b) != "a" || g != 20 {
		t.Fatalf("assignment = %q %d %v", b, g, err)
	}
}

func TestDeploymentsLimit(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i, id := range []string{"d1", "d2", "d3"} {
		if err := scopeAll(s, "default").PutDeployment(ctx, Deployment{ID: id, OrgID: "default", App: "g", State: "done", StartedAt: at.Add(time.Duration(i) * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	two, err := scopeAll(s, "default").DeploymentsLimit(ctx, "g", 2)
	if err != nil || len(two) != 2 || two[0].ID != "d3" || two[1].ID != "d2" {
		t.Fatalf("limit 2 = %+v, %v", two, err)
	}
	if all, err := scopeAll(s, "default").DeploymentsLimit(ctx, "g", 0); err != nil || len(all) != 3 {
		t.Fatalf("no limit = %d, %v", len(all), err)
	}
}

func TestDeploymentCommitRoundTrip(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	c := strings.Repeat("ab", 20) + "-dirty"
	if err := scopeAll(s, "default").PutDeployment(ctx, Deployment{ID: "d1", OrgID: "default", App: "g", State: "done", Commit: c}); err != nil {
		t.Fatal(err)
	}
	if err := scopeAll(s, "default").PutDeployment(ctx, Deployment{ID: "d2", OrgID: "default", App: "g", State: "done"}); err != nil {
		t.Fatal(err)
	}
	d, err := scopeAll(s, "default").Deployment(ctx, "d1")
	if err != nil || d.Commit != c {
		t.Fatalf("%+v %v", d, err)
	}
	ds, err := scopeAll(s, "default").Deployments(ctx, "g")
	if err != nil || len(ds) != 2 {
		t.Fatal(ds, err)
	}
	for _, d := range ds {
		if (d.ID == "d1") != (d.Commit == c) {
			t.Errorf("%s commit = %q", d.ID, d.Commit)
		}
	}
}

func TestStoreNodeRolling(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.UpsertNode(ctx, Node{ID: "n1", Name: "n1"}); err != nil {
		t.Fatal(err)
	}
	if on, err := s.NodeRolling(ctx, "n1"); err != nil || on {
		t.Fatalf("default = %v %v, want false", on, err)
	}
	if ch, err := s.SetNodeRolling(ctx, "n1", true); err != nil || !ch {
		t.Fatalf("set true = %v %v, want changed", ch, err)
	}
	if ch, err := s.SetNodeRolling(ctx, "n1", true); err != nil || ch {
		t.Fatalf("set true again = %v %v, want unchanged", ch, err)
	}
	if on, err := s.NodeRolling(ctx, "n1"); err != nil || !on {
		t.Fatalf("rolling = %v %v, want true", on, err)
	}
	if ch, err := s.SetNodeRolling(ctx, "n1", false); err != nil || !ch {
		t.Fatalf("set false = %v %v, want changed", ch, err)
	}
	if _, err := s.NodeRolling(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown node: %v", err)
	}
	if _, err := s.SetNodeRolling(ctx, "nope", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("set on an unknown node: %v", err)
	}
	// Renames, the same way.
	if on, err := s.NodeRenames(ctx, "n1"); err != nil || on {
		t.Fatalf("renames default = %v %v, want false", on, err)
	}
	if ch, err := s.SetNodeRenames(ctx, "n1", true); err != nil || !ch {
		t.Fatalf("renames set true = %v %v, want changed", ch, err)
	}
	if ch, err := s.SetNodeRenames(ctx, "n1", true); err != nil || ch {
		t.Fatalf("renames set true again = %v %v, want unchanged", ch, err)
	}
	if on, err := s.NodeRenames(ctx, "n1"); err != nil || !on {
		t.Fatalf("renames = %v %v, want true", on, err)
	}
	if on, err := s.NodeRolling(ctx, "n1"); err != nil || on {
		t.Fatalf("rolling after renames = %v %v, want false", on, err)
	}
	if _, err := s.SetNodeRenames(ctx, "nope", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("renames on an unknown node: %v", err)
	}
}

// scopeAll is a handle on every app of org, for the repository methods'
// tests.
func scopeAll(s *Store, org string) *Scoped { return s.For(NewScope(org, AppSet{All: true})) }

// scopedPair is org o1's handles over seedScoped's data: one on app a
// alone, one on every app.
func scopedPair(t *testing.T, s *Store) (one, every *Scoped) {
	t.Helper()
	ids := seedScoped(t, s)
	return s.For(NewScope("o1", AppSet{IDs: []string{ids["a"]}})), s.For(NewScope("o1", AppSet{All: true}))
}

// Every spec, override, deployment and app statement on the handle sees
// only its organisation's rows and, on an app handle, only its apps': o1's
// all-apps handle never reaches o2, o1's app-a handle never reaches b.
func TestSpecsOverridesDeploymentsStayInScope(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	one, every := scopedPair(t, s)
	for _, org := range []string{"o1", "o2"} {
		for _, app := range []string{"a", "b"} {
			h := scopeAll(s, org)
			if err := h.PutOverride(ctx, app, "web.env.X", org+"/"+app, "t"); err != nil {
				t.Fatal(err)
			}
			if err := h.PutDeployment(ctx, Deployment{ID: "d-" + app, App: app, State: "done", Actor: org + "/" + app}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Reads: o1's all-apps handle sees o1's b, never o2's.
	if raw, v, err := every.LatestSpec(ctx, "b"); err != nil || string(raw) != "o1/b" || v != 1 {
		t.Errorf("every LatestSpec(b) = %q, %d, %v", raw, v, err)
	}
	if raw, err := every.Spec(ctx, "b", 1); err != nil || string(raw) != "o1/b" {
		t.Errorf("every Spec(b) = %q, %v", raw, err)
	}
	if o, err := every.Overrides(ctx, "b"); err != nil || len(o) != 1 || o[0].Value != "o1/b" {
		t.Errorf("every Overrides(b) = %+v, %v", o, err)
	}
	if d, err := every.Deployment(ctx, "d-b"); err != nil || d.Actor != "o1/b" || d.OrgID != "o1" {
		t.Errorf("every Deployment(d-b) = %+v, %v", d, err)
	}
	if ds, err := every.Deployments(ctx, "b"); err != nil || len(ds) != 1 || ds[0].Actor != "o1/b" {
		t.Errorf("every Deployments(b) = %+v, %v", ds, err)
	}
	// The app-a handle reaches a and nothing of b.
	if raw, _, err := one.LatestSpec(ctx, "a"); err != nil || string(raw) != "o1/a" {
		t.Errorf("one LatestSpec(a) = %q, %v", raw, err)
	}
	if _, _, err := one.LatestSpec(ctx, "b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("one LatestSpec(b): err = %v", err)
	}
	if _, err := one.Spec(ctx, "b", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("one Spec(b): err = %v", err)
	}
	if o, err := one.Overrides(ctx, "b"); err != nil || len(o) != 0 {
		t.Errorf("one Overrides(b) = %+v, %v", o, err)
	}
	if _, err := one.Deployment(ctx, "d-b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("one Deployment(d-b): err = %v", err)
	}
	if ds, err := one.DeploymentsLimit(ctx, "b", 5); err != nil || len(ds) != 0 {
		t.Errorf("one DeploymentsLimit(b) = %+v, %v", ds, err)
	}
	if d, err := one.Deployment(ctx, "d-a"); err != nil || d.Actor != "o1/a" {
		t.Errorf("one Deployment(d-a) = %+v, %v", d, err)
	}
	// Apps, their ids and count.
	names := func(as []App) []string {
		var out []string
		for _, a := range as {
			out = append(out, a.OrgID+"/"+a.Name)
		}
		return out
	}
	if as, err := every.Apps(ctx); err != nil || strings.Join(names(as), ",") != "o1/a,o1/b" {
		t.Errorf("every Apps = %v, %v", names(as), err)
	}
	if as, err := one.Apps(ctx); err != nil || strings.Join(names(as), ",") != "o1/a" {
		t.Errorf("one Apps = %v, %v", names(as), err)
	}
	if n, err := every.AppCount(ctx); err != nil || n != 2 {
		t.Errorf("every AppCount = %d, %v", n, err)
	}
	if n, err := one.AppCount(ctx); err != nil || n != 1 {
		t.Errorf("one AppCount = %d, %v", n, err)
	}
	if _, err := one.AppIDByName(ctx, "b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("one AppIDByName(b): err = %v", err)
	}
	o2b, _ := s.AppIDByName(ctx, "o2", "b")
	if id, err := every.AppIDByName(ctx, "b"); err != nil || id == o2b {
		t.Errorf("every AppIDByName(b) = %q (o2's %q), %v", id, o2b, err)
	}
	if a, err := every.EnsureApp(ctx, "b"); err != nil || a.ID == o2b {
		t.Errorf("every EnsureApp(b) = %+v (o2's %q), %v", a, o2b, err)
	}
	// Writes outside the app-a handle are refused or reach nothing.
	if _, err := one.EnsureApp(ctx, "b"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("one EnsureApp(b): err = %v", err)
	}
	if _, err := one.EnsureApp(ctx, "c"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("one EnsureApp(new c): err = %v", err)
	}
	if _, err := every.EnsureApp(ctx, "_platform"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("every EnsureApp(_platform): err = %v", err)
	}
	if _, err := one.PutSpec(ctx, "b", []byte("x")); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("one PutSpec(b): err = %v", err)
	}
	if err := one.PutOverride(ctx, "b", "web.env.X", "x", "t"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("one PutOverride(b): err = %v", err)
	}
	if err := one.DeleteOverride(ctx, "b", "web.env.X"); !errors.Is(err, ErrNotFound) {
		t.Errorf("one DeleteOverride(b): err = %v", err)
	}
	if err := one.PutDeployment(ctx, Deployment{ID: "d-b", App: "b", State: "failed"}); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("one PutDeployment(b): err = %v", err)
	}
	if err := one.SetDeploymentWarnings(ctx, "d-b", []string{"x"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("one SetDeploymentWarnings(d-b): err = %v", err)
	}
	if err := every.PutDeployment(ctx, Deployment{ID: "d-a", OrgID: "o2", App: "a"}); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("every PutDeployment(of o2): err = %v", err)
	}
	// o1's all-apps writes change o1 alone.
	if _, err := every.PutSpec(ctx, "b", []byte("o1/b2")); err != nil {
		t.Fatal(err)
	}
	if err := every.PutOverride(ctx, "b", "web.env.X", "changed", "t"); err != nil {
		t.Fatal(err)
	}
	if err := every.SetDeploymentWarnings(ctx, "d-b", []string{"w"}); err != nil {
		t.Fatal(err)
	}
	if err := every.PutDeployment(ctx, Deployment{ID: "d-b", App: "b", State: "failed", Actor: "changed"}); err != nil {
		t.Fatal(err)
	}
	if err := every.DeleteOverride(ctx, "a", "web.env.X"); err != nil {
		t.Fatal(err)
	}
	o2 := scopeAll(s, "o2")
	for _, app := range []string{"a", "b"} {
		if raw, v, err := o2.LatestSpec(ctx, app); err != nil || string(raw) != "o2/"+app || v != 1 {
			t.Errorf("o2 LatestSpec(%s) = %q, %d, %v", app, raw, v, err)
		}
		if o, err := o2.Overrides(ctx, app); err != nil || len(o) != 1 || o[0].Value != "o2/"+app {
			t.Errorf("o2 Overrides(%s) = %+v, %v", app, o, err)
		}
		if d, err := o2.Deployment(ctx, "d-"+app); err != nil || d.Actor != "o2/"+app || d.State != "done" || len(d.Warnings) != 0 {
			t.Errorf("o2 Deployment(d-%s) = %+v, %v", app, d, err)
		}
	}
	if d, err := every.Deployment(ctx, "d-b"); err != nil || d.Actor != "changed" || len(d.Warnings) != 0 {
		t.Errorf("o1 d-b after PutDeployment = %+v, %v", d, err)
	}
}

// Rescope gives a handle of another scope on the same organisation bound
// where the handle is: inside Tx, writes through it join the transaction
// and roll back with it. A scope on another organisation refuses
// everything.
func TestScopedRescope(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := scopeAll(s, "o1").EnsureApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	none := s.For(NewScope("o1", AppSet{}))
	if err := none.CheckApp("shop"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("a no-app handle reaches shop: %v", err)
	}
	if err := none.Rescope(NewScope("o1", AppSet{All: true})).CheckApp("shop"); err != nil {
		t.Fatalf("rescoped to every app: %v", err)
	}
	other := none.Rescope(NewScope("o2", AppSet{All: true}))
	if err := other.CheckApp("shop"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("a rescope to another organisation reaches shop: %v", err)
	}
	if _, err := other.Apps(ctx); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("a rescope to another organisation reads: %v", err)
	}
	boom := errors.New("boom")
	err := none.Tx(ctx, func(tx *Scoped) error {
		all := tx.Rescope(NewScope("o1", AppSet{All: true}))
		if all.st != tx.st || !all.st.tx {
			t.Fatal("the rescoped handle is not bound to the transaction")
		}
		if _, err := all.EnsureApp(ctx, "blog"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Tx err = %v", err)
	}
	if apps, err := scopeAll(s, "o1").Apps(ctx); err != nil || len(apps) != 1 || apps[0].Name != "shop" {
		t.Fatalf("after the rollback: %v, %v", apps, err)
	}
}

// IsFull knows SQLite's own word for a disk without room.
func TestIsFull(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	s.db.SetMaxOpenConns(1) // the limit is the connection's
	// No fewer pages than it has now.
	for _, q := range []string{`CREATE TABLE filler (b BLOB)`, `PRAGMA max_page_count = 1`} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO filler VALUES (zeroblob(4 << 20))`)
	if !IsFull(fmt.Errorf("append: %w", err)) {
		t.Fatalf("not told as full: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO nowhere VALUES (1)`); err == nil || IsFull(err) {
		t.Fatalf("told as full: %v", err)
	}
	if IsFull(nil) {
		t.Fatal("no error is full")
	}
}
