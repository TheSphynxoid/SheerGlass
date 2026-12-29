package docker

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Driver.RouteRead is a test's: no file of the program sets it, so the
// agent reads a namespace's routes from the host's proc filesystem alone
// (fail closed where it can't), never from a stand-in.
func TestRouteReadSetOnlyByTests(t *testing.T) {
	set := regexp.MustCompile(`\bRouteRead\s*(:|=[^=])`)
	root := filepath.Join("..", "..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("the repository's root is not %s: %v", root, err)
	}
	seen := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n != "." && n != ".." && (strings.HasPrefix(n, ".") || n == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		seen++
		for _, line := range strings.Split(string(b), "\n") {
			if l := strings.TrimSpace(line); !strings.HasPrefix(l, "//") && set.MatchString(l) && !strings.HasPrefix(l, "RouteRead func(") {
				t.Errorf("%s sets Driver.RouteRead: %s", p, l)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 100 {
		t.Fatalf("read %d files of the program: not the repository", seen)
	}
}
