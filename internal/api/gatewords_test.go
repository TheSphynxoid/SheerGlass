package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// gateConstants are the Gate* string constants of the package in dir (its
// non-test files): name -> word.
func gateConstants(t *testing.T, dir string) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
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

// Every gate word is said: Status's warning has a message for it, and
// install.md and agents.md name it. internal/ui and internal/cli walk the
// same constants for their own words.
func TestEveryGateWordIsSaid(t *testing.T) {
	docs := map[string]string{}
	for _, d := range []string{"install.md", "agents.md"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "docs", d))
		if err != nil {
			t.Fatal(err)
		}
		docs[d] = string(b)
	}
	for name, w := range gateConstants(t, ".") {
		_, node := gateWords[w]
		_, app := appGateWords[w]
		if node == app {
			t.Errorf("%s (%s): in gateWords %v, in appGateWords %v; want exactly one", name, w, node, app)
		}
		for d, text := range docs {
			if !strings.Contains(text, "`"+w+"`") {
				t.Errorf("%s (%s) is not named in docs/%s", name, w, d)
			}
		}
	}
}

// verifier-not-listening refuses tokens and tailnet entries only: Caddy
// matches ips entries before it asks, and the routes stay. Its warning
// says so, not that every request gets 403.
func TestNotListeningWarningSaysWhatStillAdmits(t *testing.T) {
	msg := gateWarning("web", GateNotListening)
	if strings.Contains(msg, "every request") || !strings.Contains(msg, "ips") {
		t.Errorf("the warning: %q", msg)
	}
	if msg := gateWarning("web", GatePortClash); !strings.Contains(msg, "every request") {
		t.Errorf("a node word's warning: %q", msg)
	}
}
