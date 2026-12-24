package api

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// nodeTextReaders are the functions that read a node's text or redact one:
// outsideText's raw, and the redaction. Any function that calls one reads
// too (callGraph).
var nodeTextReaders = []string{"raw", "redactError", "redactWith", "redact.Secrets"}

// apiFuncs parses the package's files (tests left out): every function and
// method body by name (methods of one name share it: the graph is wider than
// the code, never narrower; Client's are left out) and the file set.
func apiFuncs(t *testing.T) (map[string][]*ast.BlockStmt, *token.FileSet, []*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	bodies := map[string][]*ast.BlockStmt{}
	var parsed []*ast.File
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
		parsed = append(parsed, f)
		for _, im := range f.Imports {
			path := strings.Trim(im.Path.Value, `"`)
			name := path[strings.LastIndex(path, "/")+1:]
			if im.Name != nil {
				name = im.Name.Name
			}
			imported[name] = true
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil && !onClient(fn) {
				bodies[fn.Name.Name] = append(bodies[fn.Name.Name], fn.Body)
			}
		}
	}
	return bodies, fset, parsed
}

// onClient reports whether fn is a method of Client, the API's client (the
// agent's and the CLI's), which the server never calls.
func onClient(fn *ast.FuncDecl) bool {
	if fn.Recv == nil || len(fn.Recv.List) != 1 {
		return false
	}
	t := fn.Recv.List[0].Type
	if st, ok := t.(*ast.StarExpr); ok {
		t = st.X
	}
	id, ok := t.(*ast.Ident)
	return ok && id.Name == "Client"
}

// imported is the names the package's files import packages under.
var imported = map[string]bool{}

// calledName is the name a call is to: a function's, a method's, or
// "pkg.Func" for another package's function.
func calledName(c *ast.CallExpr) string {
	switch fun := c.Fun.(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		if x, ok := fun.X.(*ast.Ident); ok && imported[x.Name] {
			return x.Name + "." + fun.Sel.Name // another package's: not followed
		}
		return fun.Sel.Name
	}
	return ""
}

// txBodies are the transactions in n: the function literals given to a
// call of Tx.
func txBodies(n ast.Node) []*ast.FuncLit {
	var out []*ast.FuncLit
	ast.Inspect(n, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Tx" {
			for _, a := range c.Args {
				if lit, ok := a.(*ast.FuncLit); ok {
					out = append(out, lit)
				}
			}
		}
		return true
	})
	return out
}

// readsNodeText reports the path by which n's calls reach a reader, nil when none
// does.
func readsNodeText(n ast.Node, bodies map[string][]*ast.BlockStmt, readers map[string]bool, seen map[string]bool) []string {
	var path []string
	ast.Inspect(n, func(m ast.Node) bool {
		if path != nil {
			return false
		}
		c, ok := m.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := calledName(c)
		if readers[name] {
			path = []string{name}
			return false
		}
		if name == "" || seen[name] {
			return true
		}
		seen[name] = true
		for _, b := range bodies[name] {
			if p := readsNodeText(b, bodies, readers, seen); p != nil {
				path = append([]string{name}, p...)
				return false
			}
		}
		return true
	})
	return path
}

// TestNoNodeTextInATransaction: a node's text is read and worded before any
// transaction, never inside one, on every node route: reading or redacting
// it costs time that grows with the text (and with the secrets it is
// redacted of), and a transaction holds the store's one writer for every
// organisation meanwhile. Every transaction of every function a node
// route's handler reaches is followed through its calls; none may reach
// outsideText's raw or the redaction.
func TestNoNodeTextInATransaction(t *testing.T) {
	bodies, fset, files := apiFuncs(t)
	readers := map[string]bool{}
	for _, r := range nodeTextReaders {
		readers[r] = true
	}
	// The node routes' handlers, from the route table.
	var handlers []string
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			node, h := false, ""
			for _, e := range cl.Elts {
				kv, ok := e.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, _ := kv.Key.(*ast.Ident)
				if key == nil {
					continue
				}
				switch key.Name {
				case "class":
					if v, ok := kv.Value.(*ast.Ident); ok && v.Name == "ClassNode" {
						node = true
					}
				case "h":
					if sel, ok := kv.Value.(*ast.SelectorExpr); ok {
						h = sel.Sel.Name
					}
				}
			}
			if node && h != "" {
				handlers = append(handlers, h)
			}
			return true
		})
	}
	if len(handlers) < 15 || !slices.Contains(handlers, "handleBackupResult") || !slices.Contains(handlers, "handleImportResult") {
		t.Fatalf("node handlers found: %v", handlers)
	}
	// Every function a handler reaches, transactions left out (they are
	// checked below), and the transactions in each.
	visited := map[string]bool{}
	var walk func(name string)
	walk = func(name string) {
		if visited[name] {
			return
		}
		visited[name] = true
		for _, b := range bodies[name] {
			for _, tx := range txBodies(b) {
				if p := readsNodeText(tx.Body, bodies, readers, map[string]bool{}); p != nil {
					t.Errorf("%s: a transaction in %s reads a node's text: %s", fset.Position(tx.Pos()), name, strings.Join(p, " -> "))
				}
			}
			ast.Inspect(b, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					if name := calledName(c); bodies[name] != nil {
						walk(name)
					}
				}
				return true
			})
		}
	}
	for _, h := range handlers {
		walk(h)
	}
	if !visited["recordRun"] {
		t.Error("recordRun is not reached from a node route: the walk is broken")
	}
}

// A tool's error is read up to maxToolTextRead bytes, whatever the node
// sends: what follows changes nothing, and the start of a secret that the
// bound cuts is taken out, also where the secrets taken out before it bring
// it within the kept text.
func TestToolTextReadIsBounded(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	secret := strings.Repeat("Zq7-", 250) // 1000 bytes
	if err := f.vault.Set(ctx, allApps(f.st, org), "blog", "BIG", secret, "owner"); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	take := func(text string) string {
		return svc.takeToolText(ctx, svc.eventScope(org, nil), "blog", fromOutside(text))
	}
	// Whole secrets up to just before the bound, then one the bound cuts.
	var b strings.Builder
	for b.Len()+len(secret)+2 <= maxToolTextRead-100 {
		b.WriteString(secret + "; ")
	}
	b.WriteString(strings.Repeat("x", maxToolTextRead-100-b.Len()))
	head := b.String() + secret[:100] // the bound cuts the last secret
	got := take(head + secret[100:] + strings.Repeat(" tail "+secret, 600))
	if strings.Contains(got, secret[:16]) || strings.Contains(got, "tail") || len(got) > maxRunError {
		t.Errorf("a cut secret's start or what follows the bound is kept: %d bytes, %q...", len(got), got[max(0, len(got)-120):])
	}
	if want := take(head); got != want {
		t.Errorf("what follows the bound changes the text:\n got %q\nwant %q", got, want)
	}
	// Docker past the bound is not read either.
	if got := take(strings.Repeat("y", maxToolTextRead) + " exec in sg-db: Error response from daemon: No such container: abc"); strings.HasPrefix(got, "A database tool") {
		t.Errorf("text past the bound was read: %q", got[:60])
	}
}
