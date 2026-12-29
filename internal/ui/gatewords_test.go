package ui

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

// The Domains page knows every gate word of internal/api's (a new one
// fails here until gateNote says it), and says a node's word closes the
// whole host only when composition closes it: verifier-not-listening
// leaves the routes, so ips entries still admit.
func TestDomainsPageKnowsEveryGateWord(t *testing.T) {
	stays := map[string]bool{"verifier-not-listening": true, "closed-until-deploy": true, "token-not-admitted": true}
	for name, w := range gateConstants(t) {
		note, closed := gateNote(w)
		if note == "" {
			t.Errorf("%s (%s): the Domains page doesn't know it", name, w)
			continue
		}
		if !strings.Contains(note, "("+w+")") {
			t.Errorf("%s: the note %q doesn't name the word", name, note)
		}
		if closed == stays[w] {
			t.Errorf("%s (%s): host closed %v", name, w, closed)
		}
		if stays[w] && strings.Contains(note, "Every request") {
			t.Errorf("%s (%s): %q", name, w, note)
		}
	}
}
