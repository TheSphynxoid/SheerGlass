//go:build unix

package volumeread

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A walk reaches each directory from the one it was listed in, never by
// its path again: a directory on the way swapped for a link while the walk
// is below it leads the walk nowhere else, not even inside the volume.
func TestWalkGoesOnFromTheDirectoryItListed(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"a/b/f", "x/b/elsewhere"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(f)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var seen []string
	err = walkPaths(context.Background(), root, func(p string) {
		seen = append(seen, p)
		if p == "a/b" {
			// a is now a link to x: the walk is already in a.
			if err := os.Rename(filepath.Join(dir, "a"), filepath.Join(dir, "a-was")); err != nil {
				t.Error(err)
			}
			if err := os.Symlink("x", filepath.Join(dir, "a")); err != nil {
				t.Error(err)
			}
		}
	})
	if want := []string{"a", "a/b", "a/b/f", "x", "x/b", "x/b/elsewhere"}; err != nil || !slices.Equal(seen, want) {
		t.Errorf("walked %q, %v; want %q", seen, err, want)
	}
}

// walkPaths is Walk giving each entry's path.
func walkPaths(ctx context.Context, root *os.Root, fn func(p string)) error {
	_, err := Walk(ctx, root, func(e WalkEntry) error {
		fn(e.Path())
		return nil
	})
	return err
}
