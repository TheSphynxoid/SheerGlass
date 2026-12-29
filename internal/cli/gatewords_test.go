package cli

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// gateConstants are internal/api's Gate* string constants: name -> word.
func gateConstants(t *testing.T) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, "../api", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, d := range f.Decls {
				g, ok := d.(*ast.GenDecl)
				if !ok || g.Tok != token.CONST {
					continue
				}
				for _, sp := range g.Specs {
					vs := sp.(*ast.ValueSpec)
					for i, n := range vs.Names {
						if !strings.HasPrefix(n.Name, "Gate") || i >= len(vs.Values) {
							continue
						}
						if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							w, _ := strconv.Unquote(lit.Value)
							out[n.Name] = w
						}
					}
				}
			}
		}
	}
	if len(out) < 10 {
		t.Fatalf("only %d gate words found: %v", len(out), out)
	}
	return out
}

// access show knows every gate word of internal/api's (a new one fails
// here until gateLine says it), and says "every request gets 403" only of
// a word with which composition closes the host.
func TestAccessShowKnowsEveryGateWord(t *testing.T) {
	stays := map[string]bool{"verifier-not-listening": true, "closed-until-deploy": true, "token-not-admitted": true}
	for name, w := range gateConstants(t) {
		l := gateLine(w)
		if l == "" || strings.Contains(l, "doesn't know") || !strings.Contains(l, "("+w+")") {
			t.Errorf("%s (%s): %q", name, w, l)
		}
		if stays[w] == strings.Contains(l, "every request gets 403") {
			t.Errorf("%s (%s): %q", name, w, l)
		}
	}
	if l := gateLine("a-word-of-later"); !strings.Contains(l, "doesn't know") {
		t.Errorf("an unknown word: %q", l)
	}
}
