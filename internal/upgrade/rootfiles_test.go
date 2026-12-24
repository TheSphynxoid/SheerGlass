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

// pathCalls are the calls, by package, that act on a path, following a link
// at it or in its folder, or opening what is there whatever it is (a FIFO
// hangs the reader): those of package os, the readers and writers of the
// master key and of where it came from, SQLite's opens (a link at state.db
// is followed), and the walks of a folder (which remove what they meet).
var pathCalls = map[string]map[string]bool{
	"os": {"WriteFile": true, "Chmod": true, "Remove": true, "RemoveAll": true, "Open": true, "OpenFile": true,
		"ReadFile": true, "Create": true, "CreateTemp": true, "Truncate": true, "Rename": true, "Chown": true, "Lchown": true,
		"Link": true, "Symlink": true, "Mkdir": true, "MkdirAll": true, "MkdirTemp": true, "Chtimes": true},
	"secrets":   {"ReadMasterKey": true, "WriteMasterKey": true, "WriteNextMasterKey": true, "LoadMasterKeys": true},
	"masterkey": {"ReadSource": true, "WriteSource": true},
	"store": {"Open": true, "OpenContext": true, "CheckKey": true, "ScrubPending": true, "SchemaVersion": true, "Snapshot": true,
		"Watch": true, "FoldWAL": true, "DatabaseSize": true},
	"filepath": {"Walk": true, "WalkDir": true},
}

// rootPathCallsAllowed are the calls on a state-folder path that remain, each
// with why a link there gains nothing (file: function: call).
var rootPathCallsAllowed = map[string]string{
	"update.go: makeStage: os.MkdirTemp":   "/var/lib/sheerglass-update is root's own folder, not the server's",
	"workdir.go: clearLeftWork: os.Rename": "the working folder in Paths.Backups, root's own folder, set aside there",
	"bindkey.go: healthyWithTPM: masterkey.ReadSource": "ReadSource opens with O_NOFOLLOW|O_NONBLOCK and reads a regular file only, " +
		"4 KB at most; what it says only lets bind-key go on to remove master.key once the server started from the TPM",
	// SQLite opens the database by its name. Each is a read-only open
	// (mode=ro, immutable with an empty WAL) of a name checked just before
	// to be a regular file with one name (safefile.PlainFile); a link put
	// there since names a database that root then only reads, and the
	// folder's owner can write state.db itself anyway.
	"bindkey.go: unbindKey: store.CheckKey":            "a read-only open after safefile.PlainFile: whether the typed key opens it",
	"rehearse.go: prepareDB: store.CheckKey":           "a read-only open after safefile.PlainFile: whether the master key opens it",
	"health.go: checkScrubbed: store.ScrubPending":     "a read-only open after safefile.PlainFile: one flag, for a warning",
	"auditfiles.go: noteRollback: store.SchemaVersion": "a read-only open after regularFile (safefile.PlainFile): the schema number",
	"dbbackup.go: copyDB: store.Watch":                 "a read-only open after regularFile: SQLite's count of commits",
	"rehearse.go: prepareDB: store.DatabaseSize":       "a size, after regularFile; nothing is opened",
	"rehearse.go: prepareDB: store.SchemaVersion":      "a read-only open after regularFile: the schema number",
	"rehearse.go: rehearse: store.DatabaseSize":        "a size; nothing is opened",
	"rehearse.go: snapshot: store.Snapshot": "a read-only open after regularFile: a copy into root's own working folder, " +
		"encrypted there; a link put there since gives the backup another database, which only root reads",
	"upgrade.go: schemaGuard: store.SchemaVersion":  "a read-only open after regularFile: the schema number",
	"update.go: schemaVersion: store.SchemaVersion": "a read-only open after safefile.PlainFile: the schema number",
}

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
				pkg, ok := sel.X.(*ast.Ident)
				if !ok || !pathCalls[pkg.Name][sel.Sel.Name] {
					return true
				}
				for _, a := range call.Args {
					if !isTainted(a) {
						continue
					}
					key := filepath.Base(name) + ": " + fn.Name.Name + ": " + pkg.Name + "." + sel.Sel.Name
					seen[key] = true
					if _, ok := rootPathCallsAllowed[key]; !ok {
						t.Errorf("%s: root calls %s.%s(%s) on a path in the state folder: go through safefile or a no-follow helper, "+
							"or list it in rootPathCallsAllowed with why a link or a FIFO there gains nothing",
							fset.Position(call.Pos()), pkg.Name, sel.Sel.Name, text(a))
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
