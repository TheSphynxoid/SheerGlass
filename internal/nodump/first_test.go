package nodump

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"
)

// Both programs mark themselves not dumpable before they do anything else:
// before they read a config or a key, and again after an exec (the agent's
// self-upgrade), which clears the mark.
func TestFirstThingInMain(t *testing.T) {
	for _, p := range []string{"sheerglassd", "sheerglass-agent"} {
		path := filepath.Join("..", "..", "cmd", p, "main.go")
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var main *ast.FuncDecl
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "main" && fd.Recv == nil {
				main = fd
			}
		}
		if main == nil || len(main.Body.List) == 0 {
			t.Fatalf("%s: no main", p)
		}
		if !callsSet(main.Body.List[0]) {
			t.Errorf("%s: the first statement of main is not a call of nodump.Set", p)
		}
	}
}

// callsSet reports whether s calls nodump.Set: as a statement, an assignment
// or the init of an if.
func callsSet(s ast.Stmt) bool {
	var call ast.Expr
	switch s := s.(type) {
	case *ast.ExprStmt:
		call = s.X
	case *ast.AssignStmt:
		if len(s.Rhs) == 1 {
			call = s.Rhs[0]
		}
	case *ast.IfStmt:
		if s.Init != nil {
			return callsSet(s.Init)
		}
	}
	c, ok := call.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "nodump" && sel.Sel.Name == "Set"
}
