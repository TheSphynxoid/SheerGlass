package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSpecVersionsIncrease(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	v1, err := s.PutSpec(ctx, "default", "galerie", []byte("a"), "d1")
	if err != nil {
		t.Fatal(err)
	}
	v2, err := s.PutSpec(ctx, "default", "galerie", []byte("b"), "d2")
	if err != nil {
		t.Fatal(err)
	}
	if v1 != 1 || v2 != 2 {
		t.Fatalf("versions = %d, %d", v1, v2)
	}
	raw, v, err := s.LatestSpec(ctx, "default", "galerie")
	if err != nil || string(raw) != "b" || v != 2 {
		t.Fatalf("latest = %q %d %v", raw, v, err)
	}
	if raw, err := s.Spec(ctx, "default", "galerie", 1); err != nil || string(raw) != "a" {
		t.Fatalf("spec 1 = %q %v", raw, err)
	}
	if _, err := s.Spec(ctx, "default", "galerie", 3); !errors.Is(err, ErrNotFound) {
		t.Fatalf("spec 3: %v", err)
	}
	if _, err := s.Spec(ctx, "other", "galerie", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other org's spec: %v", err)
	}
}

func TestOrgIsolation(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := s.PutSpec(ctx, "default", "galerie", []byte("a"), "d"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOverride(ctx, "default", "galerie", "env.X", "1", "me"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(ctx, "default", Node{ID: "n1", Name: "n1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutAssignment(ctx, "default", "n1", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutDeployment(ctx, Deployment{ID: "d1", OrgID: "default", App: "galerie", State: "pending"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LatestSpec(ctx, "other", "galerie"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("spec leaked: %v", err)
	}
	if o, _ := s.Overrides(ctx, "other", "galerie"); len(o) != 0 {
		t.Fatal("override leaked")
	}
	if n, _ := s.Nodes(ctx, "other"); len(n) != 0 {
		t.Fatal("node leaked")
	}
	if _, _, err := s.Assignment(ctx, "other", "n1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("assignment leaked: %v", err)
	}
	if d, _ := s.Deployments(ctx, "other", "galerie"); len(d) != 0 {
		t.Fatal("deployment leaked")
	}
	if o, _ := s.Overrides(ctx, "default", "galerie"); len(o) != 1 {
		t.Fatal("override missing in default")
	}
}

func TestAssignmentGenerationIncreases(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	g1, err := s.PutAssignment(ctx, "default", "n1", []byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	g2, err := s.PutAssignment(ctx, "default", "n1", []byte("b"))
	if err != nil {
		t.Fatal(err)
	}
	if g2 <= g1 {
		t.Fatalf("gen %d !> %d", g2, g1)
	}
	a, g, err := s.Assignment(ctx, "default", "n1")
	if err != nil || string(a) != "b" || g != g2 {
		t.Fatalf("got %q %d %v", a, g, err)
	}
}

func TestMigrationsIdempotent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutSpec(context.Background(), "default", "a", []byte("x"), "d"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, v, err := s.LatestSpec(context.Background(), "default", "a"); err != nil || v != 1 {
		t.Fatalf("%d %v", v, err)
	}
	files, _ := migrationFS.ReadDir("migrations")
	want := len(files)
	var n int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil || n != want {
		t.Fatalf("migrations rows = %d %v", n, err)
	}
}

func TestNodeAndDeploymentRoundTrip(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	seen := time.Unix(1700000000, 0).UTC()
	n := Node{ID: "n1", Name: "box", Arch: "amd64", CPUs: 4, MemoryMB: 8192, LastSeen: seen,
		Disks: []Disk{{Mount: "/", SizeBytes: 10, FreeBytes: 5}}, GPUs: []GPU{{Model: "x", MemoryMB: 8}}}
	if err := s.UpsertNode(ctx, "default", n); err != nil {
		t.Fatal(err)
	}
	n.CPUs = 8
	if err := s.UpsertNode(ctx, "default", n); err != nil {
		t.Fatal(err)
	}
	ns, err := s.Nodes(ctx, "default")
	if err != nil || len(ns) != 1 || ns[0].CPUs != 8 || len(ns[0].Disks) != 1 || ns[0].GPUs[0].Model != "x" || !ns[0].LastSeen.Equal(seen) {
		t.Fatalf("%+v %v", ns, err)
	}
	d := Deployment{ID: "d1", OrgID: "default", App: "g", SpecVersion: 1, Images: map[string]string{"web": "img"}, State: "pending", Actor: "me", StartedAt: seen}
	if err := s.PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
	d.State = "done"
	d.FinishedAt = seen.Add(time.Minute)
	if err := s.PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
	ds, err := s.Deployments(ctx, "default", "g")
	if err != nil || len(ds) != 1 || ds[0].State != "done" || ds[0].Images["web"] != "img" || !ds[0].FinishedAt.Equal(seen.Add(time.Minute)) {
		t.Fatalf("%+v %v", ds, err)
	}
}

func TestDeploymentByIDAndWarnings(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.PutDeployment(ctx, Deployment{ID: "d1", OrgID: "default", App: "g", State: "running"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDeploymentWarnings(ctx, "default", "d1", []string{"no dns"}); err != nil {
		t.Fatal(err)
	}
	d, err := s.Deployment(ctx, "default", "d1")
	if err != nil || d.App != "g" || len(d.Warnings) != 1 || d.Warnings[0] != "no dns" {
		t.Fatalf("%+v %v", d, err)
	}
	// A later state change keeps the warnings it read.
	d.State = "done"
	if err := s.PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
	if d, err = s.Deployment(ctx, "default", "d1"); err != nil || d.State != "done" || len(d.Warnings) != 1 {
		t.Fatalf("%+v %v", d, err)
	}
	if _, err := s.Deployment(ctx, "other", "d1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("other org: err = %v", err)
	}
	if err := s.SetDeploymentWarnings(ctx, "default", "nope", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id: err = %v", err)
	}
}

func TestTxRollbackAndBackup(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	boom := errors.New("boom")
	err := s.Tx(ctx, func(tx *Store) error {
		if _, err := tx.PutSpec(ctx, "default", "a", []byte("x"), "d"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, _, err := s.LatestSpec(ctx, "default", "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rollback failed: %v", err)
	}
	if err := s.Tx(ctx, func(tx *Store) error {
		_, err := tx.PutSpec(ctx, "default", "a", []byte("x"), "d")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "bk.db")
	if err := s.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	b, err := Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, v, err := b.LatestSpec(ctx, "default", "a"); err != nil || v != 1 {
		t.Fatalf("backup: %d %v", v, err)
	}
}

func TestPragmas(t *testing.T) {
	s := openTest(t)
	var mode string
	var busy int
	if err := s.DB().QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q %v", mode, err)
	}
	if err := s.DB().QueryRow(`PRAGMA busy_timeout`).Scan(&busy); err != nil || busy != 5000 {
		t.Fatalf("busy_timeout = %d %v", busy, err)
	}
}

func TestConcurrentReadThenWriteTx(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := s.DB().Exec(`CREATE TABLE chain (v INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	const n = 50
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			errs <- s.Tx(ctx, func(tx *Store) error {
				var max int
				if err := tx.Q().QueryRowContext(ctx, `SELECT COALESCE(MAX(v),0) FROM chain`).Scan(&max); err != nil {
					return err
				}
				_, err := tx.Q().ExecContext(ctx, `INSERT INTO chain(v) VALUES(?)`, max+1)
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
	if err := s.DB().QueryRow(`SELECT COUNT(*), MAX(v) FROM chain`).Scan(&cnt, &mx); err != nil || cnt != n || mx != n {
		t.Fatalf("count=%d max=%d %v", cnt, mx, err)
	}
}

func TestRaiseGeneration(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	// No assignment yet: the counter is created at gen.
	old, raised, err := s.RaiseGeneration(ctx, "default", "n1", 7)
	if err != nil || !raised || old != 0 {
		t.Fatalf("raise on empty = %d %v %v", old, raised, err)
	}
	if g, err := s.PutAssignment(ctx, "default", "n1", []byte("a")); err != nil || g != 8 {
		t.Fatalf("next generation = %d, %v; want 8", g, err)
	}
	// Raising keeps the body; a lower value is a no-op.
	if old, raised, err := s.RaiseGeneration(ctx, "default", "n1", 20); err != nil || !raised || old != 8 {
		t.Fatalf("raise = %d %v %v", old, raised, err)
	}
	if _, raised, err := s.RaiseGeneration(ctx, "default", "n1", 5); err != nil || raised {
		t.Fatalf("lower raise = %v %v", raised, err)
	}
	b, g, err := s.Assignment(ctx, "default", "n1")
	if err != nil || string(b) != "a" || g != 20 {
		t.Fatalf("assignment = %q %d %v", b, g, err)
	}
}

func TestDeploymentsLimit(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i, id := range []string{"d1", "d2", "d3"} {
		if err := s.PutDeployment(ctx, Deployment{ID: id, OrgID: "default", App: "g", State: "done", StartedAt: at.Add(time.Duration(i) * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	two, err := s.DeploymentsLimit(ctx, "default", "g", 2)
	if err != nil || len(two) != 2 || two[0].ID != "d3" || two[1].ID != "d2" {
		t.Fatalf("limit 2 = %+v, %v", two, err)
	}
	if all, err := s.DeploymentsLimit(ctx, "default", "g", 0); err != nil || len(all) != 3 {
		t.Fatalf("no limit = %d, %v", len(all), err)
	}
}

func TestDeploymentCommitRoundTrip(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	c := strings.Repeat("ab", 20) + "-dirty"
	if err := s.PutDeployment(ctx, Deployment{ID: "d1", OrgID: "default", App: "g", State: "done", Commit: c}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutDeployment(ctx, Deployment{ID: "d2", OrgID: "default", App: "g", State: "done"}); err != nil {
		t.Fatal(err)
	}
	d, err := s.Deployment(ctx, "default", "d1")
	if err != nil || d.Commit != c {
		t.Fatalf("%+v %v", d, err)
	}
	ds, err := s.Deployments(ctx, "default", "g")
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
	if err := s.UpsertNode(ctx, "default", Node{ID: "n1", Name: "n1"}); err != nil {
		t.Fatal(err)
	}
	if on, err := s.NodeRolling(ctx, "default", "n1"); err != nil || on {
		t.Fatalf("default = %v %v, want false", on, err)
	}
	if ch, err := s.SetNodeRolling(ctx, "default", "n1", true); err != nil || !ch {
		t.Fatalf("set true = %v %v, want changed", ch, err)
	}
	if ch, err := s.SetNodeRolling(ctx, "default", "n1", true); err != nil || ch {
		t.Fatalf("set true again = %v %v, want unchanged", ch, err)
	}
	if on, err := s.NodeRolling(ctx, "default", "n1"); err != nil || !on {
		t.Fatalf("rolling = %v %v, want true", on, err)
	}
	if ch, err := s.SetNodeRolling(ctx, "default", "n1", false); err != nil || !ch {
		t.Fatalf("set false = %v %v, want changed", ch, err)
	}
	if _, err := s.NodeRolling(ctx, "default", "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown node: %v", err)
	}
	if _, err := s.SetNodeRolling(ctx, "other", "n1", true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other org's node: %v", err)
	}
}
