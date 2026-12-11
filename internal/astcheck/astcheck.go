// Package astcheck reads a package's source for the structural tests that
// guard it: which functions a handler reaches, which methods a type
// exports. Only tests use it.
package astcheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"sort"
	"strings"
)

// ParseDir parses the non-test Go files of the package in dir.
func ParseDir(dir string) ([]*ast.File, error) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		return nil, err
	}
	var files []*ast.File
	for _, p := range pkgs {
		for _, f := range p.Files {
			files = append(files, f)
		}
	}
	return files, nil
}

// recvName is the type name of fd's receiver (T for *T or T), "" for a
// package function.
func recvName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// ExportedMethods lists the exported methods of type recv declared in
// files, sorted.
func ExportedMethods(files []*ast.File, recv string) []string {
	var out []string
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if ok && fd.Name.IsExported() && recvName(fd) == recv {
				out = append(out, fd.Name.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Index is a package's functions: "R.name" for the methods of the
// receiver types it follows, the bare name for package functions.
type Index struct {
	funcs map[string]*ast.FuncDecl
	recvs []string
	// NotCalls, when set, names selectors that share a name in names but
	// are known not to be the method (a struct field of the same name):
	// NotCalls(in, name) true for the function key in drops the hit of a
	// selector that is not a call's function, and does not follow it (a
	// field read calls nothing). A selector in a call's function position
	// is always counted and followed: a real call is never hidden.
	NotCalls func(in, name string) bool
	// HitOn, when set, decides which selectors can be a hit at all: a
	// selector whose name is in names is a hit only when HitOn(its X) is
	// true (the selector is on the value whose methods names lists, such
	// as the service). Any other selector is followed by name, as one not
	// in names is. A package that sets it must prove HitOn sees every way
	// to that value (a test that the value is never aliased or passed on).
	HitOn func(x ast.Expr) bool
}

// NewIndex indexes files' package functions and the methods of recvs.
func NewIndex(files []*ast.File, recvs ...string) *Index {
	ix := &Index{funcs: map[string]*ast.FuncDecl{}, recvs: recvs}
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			switch r := recvName(fd); {
			case fd.Recv == nil:
				ix.funcs[fd.Name.Name] = fd
			case slices.Contains(recvs, r):
				ix.funcs[r+"."+fd.Name.Name] = fd
			}
		}
	}
	return ix
}

// Has reports whether key ("R.name" or a package function) is indexed.
func (ix *Index) Has(key string) bool { return ix.funcs[key] != nil }

// walk visits what start reaches, following calls to the package's own
// functions and to methods of the indexed receivers (by name: an
// over-approximation, never an under one), and method values passed as
// arguments. A selector whose name is in names is a hit, reported with the
// path that got there and not followed. walk stops when hit returns true.
func (ix *Index) walk(start string, names []string, hit func(name string, path []string) (stop bool)) {
	seen := map[string]bool{}
	stopped := false
	var visit func(key string, trail []string)
	follow := func(name string, trail []string) {
		for _, r := range ix.recvs {
			if stopped {
				return
			}
			visit(r+"."+name, trail)
		}
	}
	visit = func(key string, trail []string) {
		if stopped || seen[key] {
			return
		}
		seen[key] = true
		fd := ix.funcs[key]
		if fd == nil {
			return
		}
		trail = append(slices.Clip(trail), key)
		isHit := func(sel *ast.SelectorExpr) bool {
			return slices.Contains(names, sel.Sel.Name) && (ix.HitOn == nil || ix.HitOn(sel.X))
		}
		notCall := func(name string) bool {
			return slices.Contains(names, name) && ix.NotCalls != nil && ix.NotCalls(key, name)
		}
		callFuns := map[*ast.SelectorExpr]bool{}
		// Calls first, then every selector (method values such as
		// u.render or (*UI).x passed as arguments).
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if stopped {
				return false
			}
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fn := c.Fun.(type) {
			case *ast.SelectorExpr:
				callFuns[fn] = true
				if isHit(fn) {
					stopped = hit(fn.Sel.Name, trail)
					return !stopped
				}
				follow(fn.Sel.Name, trail)
			case *ast.Ident:
				visit(fn.Name, trail)
			}
			return !stopped
		})
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if stopped {
				return false
			}
			if sel, ok := n.(*ast.SelectorExpr); ok && (callFuns[sel] || !notCall(sel.Sel.Name)) {
				if isHit(sel) {
					stopped = hit(sel.Sel.Name, trail)
				} else {
					follow(sel.Sel.Name, trail)
				}
			}
			return !stopped
		})
	}
	visit(start, nil)
}

// Reaches reports the first name in names that start reaches, and the
// path that got there; "" when it reaches none.
func (ix *Index) Reaches(start string, names []string) (hit string, path []string) {
	ix.walk(start, names, func(name string, p []string) bool {
		hit, path = name, p
		return true
	})
	return hit, path
}

// ReachesAll reports every name in names that start reaches, each with a
// path that got there.
func (ix *Index) ReachesAll(start string, names []string) map[string][]string {
	out := map[string][]string{}
	ix.walk(start, names, func(name string, p []string) bool {
		if _, ok := out[name]; !ok {
			out[name] = p
		}
		return false
	})
	return out
}
