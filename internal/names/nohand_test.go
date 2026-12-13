package names

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// nameByHandAllowed are the files still allowed to build a name from "sg-",
// each with its reason.
var nameByHandAllowed = map[string]string{
	// Root code: the run container's name moves to RunSpec in Task 3 of A2b.
	"internal/runtime/docker/run.go": "root code; its run name comes from the server in the next change",
}

// TestNoNameBuiltByHand: no code outside this package builds an object's
// name by concatenating onto "sg-".
func TestNoNameBuiltByHand(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	hits := map[string]int{}
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "internal/names/") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				b, ok := n.(*ast.BinaryExpr)
				if !ok || b.Op != token.ADD {
					return true
				}
				if lit, ok := b.X.(*ast.BasicLit); ok && lit.Kind == token.STRING && (lit.Value == `"sg-"` || lit.Value == "`sg-`") {
					if nameByHandAllowed[rel] != "" {
						hits[rel]++
					} else {
						t.Errorf("%s: an object name is built by hand; use internal/names", fset.Position(b.Pos()))
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for f := range nameByHandAllowed {
		if hits[f] == 0 {
			t.Errorf("%s is allowlisted but builds no name by hand: remove it from nameByHandAllowed", f)
		}
	}
}
