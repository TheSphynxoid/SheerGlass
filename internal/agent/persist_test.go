package agent

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// oldFiles makes a state folder with what a join's --reset-state leaves and
// what must stay.
func oldFiles(t *testing.T, dir string) {
	t.Helper()
	for _, n := range []string{"assignment.json.bak-1700000000", "assignment.json.bak-1800000000", "assignment.json.bak-x1",
		"assignment.json.bak-", "keep.bak-1"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("secret env"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "assignment.json.bak-1900000000"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func fileNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// The assignments a join set aside hold secret values: they go, but only
// once the current one was applied without an error, and only regular files
// named assignment.json.bak-<digits>; assignment.json and node.key* stay.
func TestOldAssignmentsRemoved(t *testing.T) {
	t.Run("after a failed apply they stay", func(t *testing.T) {
		dir := t.TempDir()
		oldFiles(t, dir)
		fs := newFakeServer(t, asg(3, "sg-a-web"))
		rt := &fakeRuntime{applyErr: errors.New("the engine said no")}
		a := newTestAgent(t, fs.srv.URL, dir, rt)
		runFor(t, a, func() bool { return count(rt.appliedGens(), 3) >= 1 && fs.reportCount() > 0 })
		for _, n := range []string{"assignment.json.bak-1700000000", "assignment.json.bak-1800000000"} {
			if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
				t.Errorf("%s went after a failed apply: %v", n, err)
			}
		}
	})
	t.Run("after a good apply they go", func(t *testing.T) {
		dir := t.TempDir()
		oldFiles(t, dir)
		fs := newFakeServer(t, asg(3, "sg-a-web"))
		rt := &fakeRuntime{}
		a := newTestAgent(t, fs.srv.URL, dir, rt)
		runFor(t, a, func() bool {
			_, err := os.Stat(filepath.Join(dir, "assignment.json.bak-1700000000"))
			return os.IsNotExist(err)
		})
		want := []string{"assignment.json", "assignment.json.bak-", "assignment.json.bak-1900000000", "assignment.json.bak-x1",
			"keep.bak-1"}
		got := fileNames(t, dir)
		for _, w := range want {
			found := false
			for _, g := range got {
				found = found || g == w
			}
			if !found {
				t.Errorf("%s was removed: %v", w, got)
			}
		}
		for _, g := range got {
			if g == "assignment.json.bak-1800000000" {
				t.Error("an old assignment is left")
			}
		}
	})
	t.Run("after an interrupted join", func(t *testing.T) {
		dir := t.TempDir()
		if err := persist(dir, asg(9, "sg-a-web")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, NodeIDFile), []byte("n-old"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := PrepareJoin(dir, "n-1", true, time.Unix(1700000000, 0)); err != nil {
			t.Fatal(err)
		}
		// The join stopped here; the agent runs with a new assignment.
		fs := newFakeServer(t, asg(1, "sg-a-web"))
		rt := &fakeRuntime{}
		a := newTestAgent(t, fs.srv.URL, dir, rt)
		runFor(t, a, func() bool {
			_, err := os.Stat(filepath.Join(dir, "assignment.json.bak-1700000000"))
			return os.IsNotExist(err)
		})
	})
}

// Only regular files named assignment.json.bak-<digits> go: never
// assignment.json, a node key, a folder or a link.
func TestRemoveOldAssignmentsNames(t *testing.T) {
	dir := t.TempDir()
	keep := []string{"assignment.json", "node.key", "node.key.next", "node.key.prev", "assignment.json.bak-1a", "assignment.json.bak-"}
	for _, n := range append([]string{"assignment.json.bak-17"}, keep...) {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "assignment.json.bak-18"), 0o700); err != nil {
		t.Fatal(err)
	}
	removed, err := removeOldAssignments(dir)
	if err != nil || len(removed) != 1 {
		t.Fatalf("removed %v, %v", removed, err)
	}
	got := fileNames(t, dir)
	for _, k := range append(keep, "assignment.json.bak-18") {
		found := false
		for _, g := range got {
			found = found || g == k
		}
		if !found {
			t.Errorf("%s was removed", k)
		}
	}
}
