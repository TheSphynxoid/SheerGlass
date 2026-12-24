package docker

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every removal of a container takes its anonymous volumes with it (the
// VOLUMEs of its image that nothing mounts by name): a stop-first replace,
// the old container after a roll, a stale or retired one, a run, a new one
// dropped. Each goes through removeContainer, the package's only call of
// ContainerRemove, and that one asks Docker for RemoveVolumes.
func TestEveryRemovalTakesAnonymousVolumes(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	calls := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "ContainerRemove" {
					return true
				}
				calls++
				if fn.Name.Name != "removeContainer" {
					t.Errorf("%s: %s calls ContainerRemove; remove a container through removeContainer, which takes its anonymous volumes",
						fset.Position(sel.Pos()), fn.Name.Name)
				}
				return true
			})
		}
	}
	if calls != 1 {
		t.Errorf("ContainerRemove is called %d times in the package, want once, in removeContainer", calls)
	}

	// What removeContainer asks of Docker: the container, killed if it
	// runs, and its anonymous volumes (v=1). Named volumes Docker never
	// removes with a container.
	cli, got := stopDaemon(t)
	d := newDriver(cli, t.TempDir())
	if err := d.remove(context.Background(), "abc", 0); err != nil {
		t.Fatal(err)
	}
	reqs := got()
	if len(reqs) != 2 || !strings.HasPrefix(reqs[1], "DELETE ") || !hasQuery(reqs[1], "force", "1") || !hasQuery(reqs[1], "v", "1") {
		t.Errorf("requests %q, want a stop, then DELETE …/containers/abc with force=1 and v=1", reqs)
	}
}
