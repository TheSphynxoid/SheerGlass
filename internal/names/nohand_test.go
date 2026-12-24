package names

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// nameByHandAllowed are the files still allowed to build a name from "sg-",
// each with its reason.
var nameByHandAllowed = map[string]string{}

// builders are the calls that make one string of their arguments: a name
// prefix given to one is a name built by hand.
var builders = map[string]bool{"Sprintf": true, "Sprint": true, "Join": true, "Concat": true, "Fprintf": true, "Appendf": true}

// isNamePrefix reports whether lit is a string literal that starts an
// object's name: "sg-" and on, with no space (a sentence that starts with a
// fixed name, "sg-otel on ...", builds no name).
func isNamePrefix(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	return err == nil && strings.HasPrefix(s, "sg-") && !strings.ContainsAny(s, " \t\n")
}

// builtByHand lists where f builds an object's name from a literal "sg-"
// prefix: an operand of +, or an argument of a call that joins or formats
// strings (fmt.Sprintf("sg-%s", ...), path.Join, strings.Join, ...).
func builtByHand(fset *token.FileSet, f *ast.File) []token.Position {
	var found []token.Position
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BinaryExpr:
			if n.Op == token.ADD && (isNamePrefix(n.X) || isNamePrefix(n.Y)) {
				found = append(found, fset.Position(n.Pos()))
			}
		case *ast.CallExpr:
			name := ""
			switch fun := n.Fun.(type) {
			case *ast.SelectorExpr:
				name = fun.Sel.Name
			case *ast.Ident:
				name = fun.Name
			}
			if !builders[name] {
				return true
			}
			for _, a := range n.Args {
				if isNamePrefix(a) {
					found = append(found, fset.Position(n.Pos()))
					break
				}
			}
		case *ast.CompositeLit: // []string{"sg-", x} given to a join
			if _, ok := n.Type.(*ast.ArrayType); ok {
				for _, e := range n.Elts {
					if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING && (lit.Value == `"sg-"` || lit.Value == "`sg-`") {
						found = append(found, fset.Position(n.Pos()))
						break
					}
				}
			}
		}
		return true
	})
	return found
}

// TestNoNameBuiltByHand: no code outside this package builds an object's
// name onto "sg-": by concatenating, formatting or joining.
func TestNoNameBuiltByHand(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	hits := map[string]int{}
	files := 0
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
			files++
			for _, at := range builtByHand(fset, f) {
				if nameByHandAllowed[rel] != "" {
					hits[rel]++
				} else {
					t.Errorf("%s: an object name is built by hand; use internal/names", at)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 100 {
		t.Errorf("only %d files read: the guard looks in the wrong place", files)
	}
	for f := range nameByHandAllowed {
		if hits[f] == 0 {
			t.Errorf("%s is allowlisted but builds no name by hand: remove it from nameByHandAllowed", f)
		}
	}
}

// The guard still sees every form of a name built by hand, and none of the
// ways a fixed name is only named.
func TestNoNameBuiltByHandProbe(t *testing.T) {
	const probe = `package probe
import ("fmt"; "path"; "strings")
var a = "sg-" + app
var b = "sg-run-" + app
var c = fmt.Sprintf("sg-%s-%s", org, app)
var d = path.Join("sg-", app)
var e = strings.Join([]string{"sg-", org, app}, "")
var f = prefix + "sg-" + app
var g = fmt.Sprint("sg-", app)
var h = "sg-" + org + "-" + app
` + "var i = `sg-` + app\n" + `
var okA = "sg-edge"
var okB = "sg-otel on " + node + " has the Docker socket"
var okC = fmt.Errorf("container %s is gone", "sg-edge")
var okD = strings.HasPrefix(name, "sg-")
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "probe.go", probe, 0)
	if err != nil {
		t.Fatal(err)
	}
	lines := map[int]bool{}
	for _, at := range builtByHand(fset, f) {
		lines[at.Line] = true
	}
	for i, l := range strings.Split(probe, "\n") {
		want := strings.HasPrefix(l, "var ") && !strings.HasPrefix(l, "var ok")
		if lines[i+1] != want {
			t.Errorf("probe line %d %q: seen %v, want %v", i+1, l, lines[i+1], want)
		}
	}
}
