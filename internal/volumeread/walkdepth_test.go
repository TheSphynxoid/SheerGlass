package volumeread

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A walk goes no deeper than MaxWalkDepth: the directories below are
// counted, not walked, so a deep chain an app makes in its volume costs the
// walk no more than the cap. Each entry's depth is told, and its path built
// only when asked for.
func TestWalkStopsAtItsDepthAndCounts(t *testing.T) {
	old := MaxWalkDepth
	MaxWalkDepth = 3
	t.Cleanup(func() { MaxWalkDepth = old })
	dir := t.TempDir()
	deep := filepath.Join(dir, "a", "b", "c", "d", "e")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "b", "f"), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var seen []string
	var size int64
	skipped, err := Walk(context.Background(), root, func(e WalkEntry) error {
		seen = append(seen, e.Path()+"@"+string(rune('0'+e.Depth)))
		if e.Info.Mode().IsRegular() {
			size += e.Info.Size()
		}
		return nil
	})
	if got := strings.Join(seen, " "); err != nil || got != "a@1 a/b@2 a/b/c@3 a/b/c/d@4 a/b/f@3" || skipped != 1 || size != 5 {
		t.Errorf("walked %q, skipped %d, size %d, %v", got, skipped, size, err)
	}
}
