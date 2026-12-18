package upgrade

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// rootFiles is the code that root runs on a box and that acts in the state
// folder, which the server's user owns: this package, and the commands of
// sheerglassd that root runs there.
var rootFiles = []string{
	"*.go",
	"../../cmd/sheerglassd/update.go", "../../cmd/sheerglassd/autoupdate.go", "../../cmd/sheerglassd/claim.go",
	"../../cmd/sheerglassd/bindkey.go", "../../cmd/sheerglassd/rotatekeys.go", "../../cmd/sheerglassd/recoverykey.go",
	"../../cmd/sheerglassd/upgrade.go", "../../cmd/sheerglassd/decryptbackup.go", "../../cmd/sheerglassd/auditkey.go",
	"../../cmd/sheerglassd/statefiles.go",
}

// stateNames are what names a path in the state folder: the database, the
// master key and their folder, and the names these files give such paths.
var stateNames = []string{"StateDB", "MasterKey", "StateDir", "stateDir", "keyPath", "nextPath", "oldPath", "aside", "walAside"}

// pathCalls are the calls of package os that act on a path, following a link
// at it or in its folder.
var pathCalls = map[string]bool{"WriteFile": true, "Chmod": true, "Remove": true, "RemoveAll": true, "Open": true, "OpenFile": true,
	"ReadFile": true, "Create": true, "CreateTemp": true, "Truncate": true, "Rename": true, "Chown": true, "Lchown": true}

// rootPathCallsAllowed are the calls on a state-folder path that remain, each
// with why a link there gains nothing (file: function: call).
var rootPathCallsAllowed = map[string]string{}

// Root never acts on a path in the state folder with a plain call of package
// os, which would follow a link the folder's owner put there: it goes through
// the folder's descriptor (package safefile) or a no-follow helper
// (openNoFollow, writeAtomic). A path counts as the state folder's when it is
// made of the names in stateNames, within a function.
func TestRootActsOnUserFoldersOnlyThroughSafefile(t *testing.T) {
	var files []string
	for _, g := range rootFiles {
		m, err := filepath.Glob(g)
		if err != nil || len(m) == 0 {
			t.Fatalf("%s: %v", g, err)
		}
		for _, f := range m {
			if !strings.HasSuffix(f, "_test.go") {
				files = append(files, f)
			}
		}
	}
	fset := token.NewFileSet()
	seen := map[string]bool{}
	for _, name := range files {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		text := func(n ast.Node) string {
			return string(src[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			tainted := map[string]bool{}
			isTainted := func(e ast.Node) bool {
				s := text(e)
				for _, n := range stateNames {
					if strings.Contains(s, n) {
						return true
					}
				}
				found := false
				ast.Inspect(e, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok && tainted[id.Name] {
						found = true
					}
					return !found
				})
				return found
			}
			for changed := true; changed; {
				changed = false
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					as, ok := n.(*ast.AssignStmt)
					if !ok || len(as.Lhs) != len(as.Rhs) {
						return true
					}
					for i, l := range as.Lhs {
						if id, ok := l.(*ast.Ident); ok && id.Name != "_" && !tainted[id.Name] && isTainted(as.Rhs[i]) {
							tainted[id.Name], changed = true, true
						}
					}
					return true
				})
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "os" || !pathCalls[sel.Sel.Name] {
					return true
				}
				for _, a := range call.Args {
					if !isTainted(a) {
						continue
					}
					key := filepath.Base(name) + ": " + fn.Name.Name + ": os." + sel.Sel.Name
					seen[key] = true
					if _, ok := rootPathCallsAllowed[key]; !ok {
						t.Errorf("%s: root calls os.%s(%s) on a path in the state folder: go through safefile or a no-follow helper",
							fset.Position(call.Pos()), sel.Sel.Name, text(a))
					}
					break
				}
				return true
			})
		}
	}
	var stale []string
	for k := range rootPathCallsAllowed {
		if !seen[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	for _, k := range stale {
		t.Errorf("rootPathCallsAllowed lists %s, which is not made any more: take it off", k)
	}
}
