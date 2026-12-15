package ui

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// The typed guards: the ui package's own source, type-checked (against
// its dependencies' export data, from go list), so a guard sees what each
// expression is, not only what it is called.

// typedPkg is a type-checked package: its files and what the checker
// recorded.
type typedPkg struct {
	fset  *token.FileSet
	files []*ast.File
	pkg   *types.Package
	info  *types.Info
}

var (
	exportsOnce sync.Once
	exports     map[string]string
	exportsErr  error
)

// exportData maps every dependency of this package to its export data
// file (go list -export), once per test binary.
func exportData() (map[string]string, error) {
	exportsOnce.Do(func() {
		cmd := exec.Command("go", "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", ".")
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		if err := cmd.Run(); err != nil {
			exportsErr = fmt.Errorf("go list -export: %v: %s", err, errb.String())
			return
		}
		exports = map[string]string{}
		sc := bufio.NewScanner(&out)
		for sc.Scan() {
			if path, file, ok := strings.Cut(sc.Text(), "\t"); ok && file != "" {
				exports[path] = file
			}
		}
	})
	return exports, exportsErr
}

// typeCheck type-checks the non-test Go files of dir as one package, plus
// the extra sources (file name to content) a test plants. With no extra
// it checks the package as it is.
func typeCheck(t *testing.T, dir string, extra map[string]string) *typedPkg {
	t.Helper()
	p, err := typeCheckErr(t, dir, extra)
	if err != nil {
		t.Fatalf("type-checking internal/ui: %v", err)
	}
	return p
}

// typeCheckErr is typeCheck answering the checker's error.
func typeCheckErr(t *testing.T, dir string, extra map[string]string) (*typedPkg, error) {
	t.Helper()
	ex, err := exportData()
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	names, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	var files []*ast.File
	for _, n := range names {
		if strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, n, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	for name, src := range extra {
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := ex[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})
	info := &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	conf := types.Config{Importer: imp}
	pkg, err := conf.Check("github.com/TheSphynxoid/sheerglass/internal/ui", fset, files, info)
	if err != nil {
		return nil, err
	}
	return &typedPkg{fset: fset, files: files, pkg: pkg, info: info}, nil
}

// mentions reports whether t holds a value of a type match accepts,
// through pointers, slices, arrays, maps, channels, function signatures
// and unnamed structs, but not into another named type (a *UI holds the
// service, and is the point).
func mentions(t types.Type, match func(types.Type) bool) bool {
	seen := map[types.Type]bool{}
	var walk func(types.Type) bool
	walk = func(t types.Type) bool {
		if t == nil || seen[t] {
			return false
		}
		seen[t] = true
		if match(t) {
			return true
		}
		switch t := t.(type) {
		case *types.Pointer:
			return walk(t.Elem())
		case *types.Slice:
			return walk(t.Elem())
		case *types.Array:
			return walk(t.Elem())
		case *types.Map:
			return walk(t.Key()) || walk(t.Elem())
		case *types.Chan:
			return walk(t.Elem())
		case *types.Signature:
			for _, tu := range []*types.Tuple{t.Params(), t.Results()} {
				for i := 0; i < tu.Len(); i++ {
					if walk(tu.At(i).Type()) {
						return true
					}
				}
			}
		case *types.Struct:
			for i := 0; i < t.NumFields(); i++ {
				if walk(t.Field(i).Type()) {
					return true
				}
			}
		case *types.Alias:
			return walk(types.Unalias(t))
		}
		return false
	}
	return walk(t)
}

// walkWithFunc visits every node of f with its parent node and the
// function declaration it is in (nil at package level).
func walkWithFunc(f *ast.File, visit func(n, parent ast.Node, fn *ast.FuncDecl)) {
	var stack []ast.Node
	var fn *ast.FuncDecl
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			if top := stack[len(stack)-1]; top == fn {
				fn = nil
			}
			stack = stack[:len(stack)-1]
			return false
		}
		if d, ok := n.(*ast.FuncDecl); ok {
			fn = d
		}
		var parent ast.Node
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		visit(n, parent, fn)
		stack = append(stack, n)
		return true
	})
}

// funcKey names fd as "Recv.name" or "name".
func funcKey(fd *ast.FuncDecl) string {
	if fd == nil {
		return "package level"
	}
	if r := funcRecv(fd); r != "" {
		return r + "." + fd.Name.Name
	}
	return fd.Name.Name
}

// gateForgeries lists every way p makes or keeps a gate value other than
// through the gate's constructor: a composite literal of a gate type (its
// type written or elided) outside the constructor, a conversion to a gate
// type, new(gate), a declared zero value (var g gate), an assignment to
// (or the address of) a gate's field, and any struct field or package
// variable whose type holds a gate (a gate kept beyond its request). Any
// use of a gate's marker type (orgGate, appGate, memberGate, listGate) but as the
// marker field of its own gate is flagged too: a type identical to a gate
// (an unnamed struct, a pointer conversion's target, a generic's
// constraint) must name the marker. And a gate (or a closure over one)
// stored in a field or package variable of another type (any, an
// interface, a func) is flagged as kept.
func gateForgeries(p *typedPkg) []string {
	gate := map[*types.TypeName]string{} // gate type -> its constructor ("UI.orgReads")
	for _, g := range gates {
		if tn, ok := p.pkg.Scope().Lookup(g.typ).(*types.TypeName); ok {
			gate[tn] = "UI." + g.ctor
		}
	}
	gateOf := func(t types.Type) *types.TypeName {
		if ptr, ok := t.(*types.Pointer); ok {
			t = ptr.Elem()
		}
		if n, ok := types.Unalias(t).(*types.Named); ok {
			if _, isGate := gate[n.Obj()]; isGate {
				return n.Obj()
			}
		}
		return nil
	}
	isGate := func(t types.Type) bool { return gateOf(t) != nil }
	var out []string
	at := func(n ast.Node, format string, args ...any) {
		out = append(out, fmt.Sprintf("%s: %s", p.fset.Position(n.Pos()), fmt.Sprintf(format, args...)))
	}
	for _, f := range p.files {
		walkWithFunc(f, func(n, parent ast.Node, fn *ast.FuncDecl) {
			switch n := n.(type) {
			case *ast.CompositeLit:
				if g := gateOf(p.info.Types[n].Type); g != nil && funcKey(fn) != gate[g] {
					at(n, "%s makes a gate %s; only %s may", funcKey(fn), g.Name(), gate[g])
				}
			case *ast.CallExpr:
				if tv := p.info.Types[n.Fun]; tv.IsType() && isGate(tv.Type) {
					at(n, "%s converts to a gate type", funcKey(fn))
				}
				if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "new" && len(n.Args) == 1 && isGate(p.info.Types[n.Args[0]].Type) {
					at(n, "%s: new of a gate type", funcKey(fn))
				}
			case *ast.ValueSpec:
				if fn == nil {
					return // a package variable: the Defs pass below reports it
				}
				for _, name := range n.Names {
					if obj := p.info.Defs[name]; obj != nil && mentions(obj.Type(), isGate) {
						at(n, "%s declares %s holding a gate", funcKey(fn), name.Name)
					}
				}
			case *ast.SelectorExpr:
				sel := p.info.Selections[n]
				if sel == nil || sel.Kind() != types.FieldVal || !isGate(sel.Recv()) {
					return
				}
				switch pa := parent.(type) {
				case *ast.AssignStmt:
					for _, l := range pa.Lhs {
						if l == n {
							at(n, "%s assigns a gate's field %s", funcKey(fn), n.Sel.Name)
						}
					}
				case *ast.IncDecStmt:
					at(n, "%s changes a gate's field %s", funcKey(fn), n.Sel.Name)
				case *ast.UnaryExpr:
					if pa.Op == token.AND {
						at(n, "%s takes the address of a gate's field %s", funcKey(fn), n.Sel.Name)
					}
				}
			}
		})
	}
	// Fields and package variables, wherever declared (struct types in
	// functions included).
	for id, obj := range p.info.Defs {
		v, ok := obj.(*types.Var)
		if !ok || !mentions(v.Type(), isGate) {
			continue
		}
		switch {
		case v.IsField():
			at(id, "field %s holds a gate", id.Name)
		case v.Parent() == p.pkg.Scope():
			at(id, "package variable %s holds a gate", id.Name)
		}
	}
	sort.Strings(out)
	return out
}

// A gate is made only by its constructor, which admits the actor first:
// no literal, conversion, new or declared zero value elsewhere, no field
// of a gate changed after it is made, and none kept in a field or a
// package variable. Each gate's underlying type is its own (a marker
// field), so a conversion from another gate does not even compile.
func TestGatesOnlyFromTheirConstructors(t *testing.T) {
	p := typeCheck(t, ".", nil)
	for _, g := range gates {
		if _, ok := p.pkg.Scope().Lookup(g.typ).(*types.TypeName); !ok {
			t.Fatalf("no gate type %s", g.typ)
		}
	}
	for _, e := range allGateForgeries(p) {
		t.Error(e)
	}
	// Distinct underlying types: no gate converts into another.
	for _, a := range gates {
		for _, b := range gates {
			ta := p.pkg.Scope().Lookup(a.typ).Type()
			tb := p.pkg.Scope().Lookup(b.typ).Type()
			if a.typ != b.typ && types.ConvertibleTo(ta, tb) {
				t.Errorf("a %s converts to a %s", a.typ, b.typ)
			}
		}
	}
}

// serviceEscapes lists every way p holds or reaches *api.Service other
// than UI.svc: a variable, field (embedded or not), parameter or result
// of a type holding it besides UI.svc and Options.Service; a named type
// built on it; and any expression of the service's type that is not
// u.svc as a selector's receiver (a call or method value the reach check
// sees) or Options.Service read as the svc: value of New's UI literal.
func serviceEscapes(p *typedPkg) []string {
	var svcField, optField *types.Var
	if ui, ok := p.pkg.Scope().Lookup("UI").Type().Underlying().(*types.Struct); ok {
		for i := 0; i < ui.NumFields(); i++ {
			if ui.Field(i).Name() == "svc" && !ui.Field(i).Embedded() {
				svcField = ui.Field(i)
			}
		}
	}
	if o, ok := p.pkg.Scope().Lookup("Options").Type().Underlying().(*types.Struct); ok {
		for i := 0; i < o.NumFields(); i++ {
			if o.Field(i).Name() == "Service" && !o.Field(i).Embedded() {
				optField = o.Field(i)
			}
		}
	}
	var out []string
	at := func(n ast.Node, format string, args ...any) {
		out = append(out, fmt.Sprintf("%s: %s", p.fset.Position(n.Pos()), fmt.Sprintf(format, args...)))
	}
	if svcField == nil || optField == nil {
		return []string{"UI.svc or Options.Service is missing, or embedded"}
	}
	isService := func(t types.Type) bool {
		if ptr, ok := t.(*types.Pointer); ok {
			t = ptr.Elem()
		}
		n, ok := types.Unalias(t).(*types.Named)
		return ok && n.Obj().Name() == "Service" && n.Obj().Pkg() != nil &&
			n.Obj().Pkg().Path() == "github.com/TheSphynxoid/sheerglass/internal/api"
	}
	for id, obj := range p.info.Defs {
		switch obj := obj.(type) {
		case *types.Var:
			if obj == svcField || obj == optField || !mentions(obj.Type(), isService) {
				continue
			}
			at(id, "%s holds the service (only UI.svc may)", id.Name)
		case *types.TypeName:
			if obj.Name() == "UI" || obj.Name() == "Options" {
				continue
			}
			if mentions(obj.Type().Underlying(), isService) || isService(obj.Type()) {
				at(id, "type %s is built on the service", id.Name)
			}
		}
	}
	for _, f := range p.files {
		var litOfUI []*ast.CompositeLit // New's &UI{...}
		walkWithFunc(f, func(n, parent ast.Node, fn *ast.FuncDecl) {
			if cl, ok := n.(*ast.CompositeLit); ok && fn != nil && funcKey(fn) == "New" {
				if nt, ok := p.info.Types[cl].Type.(*types.Named); ok && nt.Obj().Name() == "UI" {
					litOfUI = append(litOfUI, cl)
				}
			}
			e, ok := n.(ast.Expr)
			if !ok {
				return
			}
			tv, ok := p.info.Types[e]
			if !ok || !isService(tv.Type) {
				return
			}
			if tv.IsType() {
				// A type expression: only as a declaration's type (checked
				// by the objects above), never a method expression's receiver.
				if ps, ok := parent.(*ast.SelectorExpr); ok && ps.X == e {
					at(e, "%s: a method expression on the service", funcKey(fn))
				}
				if pp, ok := parent.(*ast.ParenExpr); ok && pp.X == e {
					at(e, "%s: a parenthesised service type (a method expression)", funcKey(fn))
				}
				return
			}
			if _, isParen := parent.(*ast.ParenExpr); isParen {
				at(e, "%s: the service in parentheses", funcKey(fn))
				return
			}
			sel, ok := e.(*ast.SelectorExpr)
			var field types.Object
			if ok && p.info.Selections[sel] != nil {
				field = p.info.Selections[sel].Obj()
			}
			switch {
			case field == svcField:
				if ps, ok := parent.(*ast.SelectorExpr); !ok || ps.X != e {
					at(e, "%s: u.svc used other than as a selector's receiver", funcKey(fn))
				}
			case field == optField:
				kv, ok := parent.(*ast.KeyValueExpr)
				key, _ := func() (*ast.Ident, bool) {
					if !ok {
						return nil, false
					}
					k, ok := kv.Key.(*ast.Ident)
					return k, ok
				}()
				inLit := false
				for _, cl := range litOfUI {
					for _, el := range cl.Elts {
						if el == ast.Expr(kv) {
							inLit = true
						}
					}
				}
				if !ok || key == nil || key.Name != "svc" || funcKey(fn) != "New" || !inLit {
					at(e, "%s: Options.Service read other than as New's svc: value", funcKey(fn))
				}
			default:
				at(e, "%s: an expression of the service's type other than u.svc", funcKey(fn))
			}
		})
	}
	sort.Strings(out)
	return out
}

// The UI holds the service in one field, UI.svc, set from Options.Service
// in New, and reaches it only as u.svc.<method> (a call or a method
// value): no second field, embedding, package variable, parameter, alias,
// method expression or value of its type anywhere else. So onService,
// the reach checks' HitOn, sees every service call or method value
// written in the source. (It does not follow function values: a closure
// kept in a field such as UI.series is followed only where it is written,
// as any function value is; see docs/follow-ups.md.)
func TestServiceOnlyInUISvc(t *testing.T) {
	for _, e := range serviceEscapes(typeCheck(t, ".", nil)) {
		t.Error(e)
	}
}

// The typed guards are not blind: each forgery the review planted, and
// each way to a second service handle, planted in memory beside the real
// package, is caught (or does not compile).
func TestTypedGuardsCatchPlants(t *testing.T) {
	const head = "package ui\n\nimport (\n\t\"context\"\n\n\t\"github.com/TheSphynxoid/sheerglass/internal/api\"\n)\n\nvar _ = context.Background\nvar _ api.Actor\n\n"
	// A conversion between gates does not compile: each has its own
	// underlying type.
	if _, err := typeCheckErr(t, ".", map[string]string{"plant_conv.go": head +
		"func (u *UI) forgeConv(m memberReader) orgReader { return orgReader(m) }\n"}); err == nil {
		t.Error("a conversion memberReader -> orgReader compiles")
	}
	gatePlants := map[string]string{
		"zero value with its fields set":              "func (u *UI) forgeZero() string { var o orgReader; o.u = u; return o.updateNotice() }\n",
		"a literal with the type elided":              "func (u *UI) forgeElided() []orgReader { return []orgReader{{u: u}} }\n",
		"a copy retargeted":                           "func (u *UI) forgeCopy(ar appReader) appReader { ar.app = \"y\"; return ar }\n",
		"a gate kept in a field":                      "type keepGate struct{ o orgReader }\n",
		"a gate kept in a package var":                "var keptGate []appReader\n",
		"new of a gate":                               "func forgeNew() *memberReader { return new(memberReader) }\n",
		"a literal outside the constructor":           "func (u *UI) forgeLit(a api.Actor) orgReader { return orgReader{u: u, a: a} }\n",
		"the address of a gate's field":               "func (u *UI) forgeAddr(ar appReader) *string { return &ar.app }\n",
		"an unnamed struct literal of a gate's shape": "func (u *UI) forgeShape(a api.Actor) orgReader { return struct{ gate orgGate; u *UI; a api.Actor }{u: u, a: a} }\n",
		"a pointer conversion to retarget":            "func (u *UI) forgePtr(ar appReader) appReader { p := (*struct{ gate appGate; u *UI; a api.Actor; app string })(&ar); p.app = \"y\"; return ar }\n",
		"a generic over a gate's shape":               "func mkGate[T ~struct{ gate orgGate; u *UI; a api.Actor }](u *UI, a api.Actor) T { return T{u: u, a: a} }\n",
		"a gate kept in an any field":                 "type anyHolder struct{ v any }\nfunc (u *UI) keepAny(h *anyHolder, o orgReader) { h.v = o }\n",
		"a closure over a gate kept in a package var": "var keptFn func() string\nfunc (u *UI) keepFn(o orgReader) { keptFn = func() string { return o.updateNotice() } }\n",
		"a gate kept in an interface package var":     "var keptIface interface{ updateNotice() string }\nfunc (u *UI) keepIface(o orgReader) { keptIface = o }\n",
		"a gate in a struct literal's any field":      "type anyBox struct{ v any }\nvar box = anyBox{}\nfunc (u *UI) keepLit(o orgReader) anyBox { return anyBox{v: o} }\n",
	}
	for what, src := range gatePlants {
		p := typeCheck(t, ".", map[string]string{"plant.go": head + src})
		if hits := allGateForgeries(p); !planted(hits) {
			t.Errorf("%s: not caught (%v)", what, hits)
		}
	}
	servicePlants := map[string]string{
		"a second field":            "type holder struct{ alt *api.Service }\nfunc (h holder) probe(ctx context.Context) { h.alt.Nodes(ctx, \"\") }\n",
		"an embedded service":       "type emb struct{ *api.Service }\n",
		"a package var":             "var svcCopy *api.Service\n",
		"a local alias":             "func (u *UI) alias() { s := u.svc; _ = s }\n",
		"a parameter":               "func helper(s *api.Service) {}\n",
		"a method expression":       "var nodesOf = (*api.Service).Nodes\n",
		"Options.Service elsewhere": "func peek(o Options) { o.Service.Nodes(context.Background(), \"\") }\n",
		"the service returned":      "func (u *UI) leak() any { return u.svc }\n",
	}
	for what, src := range servicePlants {
		p := typeCheck(t, ".", map[string]string{"plant.go": head + src})
		if hits := serviceEscapes(p); !planted(hits) {
			t.Errorf("%s: not caught (%v)", what, hits)
		}
	}
}

// planted reports whether some finding is in the planted file.
func planted(hits []string) bool {
	for _, h := range hits {
		if strings.HasPrefix(h, "plant.go:") {
			return true
		}
	}
	return false
}

// markerForgeries lists every use of a gate's marker type outside the
// marker field of its own gate's declaration.
func markerForgeries(p *typedPkg) []string {
	markerOf := map[string]string{"orgReader": "orgGate", "appReader": "appGate", "memberReader": "memberGate", "listReader": "listGate"}
	marker := map[types.Object]bool{}
	for _, m := range markerOf {
		if tn := p.pkg.Scope().Lookup(m); tn != nil {
			marker[tn] = true
		}
	}
	allowed := map[*ast.Ident]bool{} // the marker field's type, in each gate's own declaration
	for _, f := range p.files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, s := range gd.Specs {
				ts, ok := s.(*ast.TypeSpec)
				if !ok || markerOf[ts.Name.Name] == "" {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				for _, fl := range st.Fields.List {
					if id, ok := fl.Type.(*ast.Ident); ok && id.Name == markerOf[ts.Name.Name] && len(fl.Names) == 1 && fl.Names[0].Name == "gate" {
						allowed[id] = true
					}
				}
			}
		}
	}
	var out []string
	for id, obj := range p.info.Uses {
		if marker[obj] && !allowed[id] {
			out = append(out, fmt.Sprintf("%s: uses the gate marker %s outside its gate's declaration", p.fset.Position(id.Pos()), id.Name))
		}
	}
	if len(allowed) != len(markerOf) {
		out = append(out, fmt.Sprintf("found the marker field of %d gates, want %d", len(allowed), len(markerOf)))
	}
	sort.Strings(out)
	return out
}

// keptForgeries lists a gate, or a closure over one, stored in a field or
// a package variable (whatever its declared type: any, an interface, a
// func), by assignment or as a composite literal's keyed element.
func keptForgeries(p *typedPkg) []string {
	isGate := func(t types.Type) bool {
		if ptr, ok := t.(*types.Pointer); ok {
			t = ptr.Elem()
		}
		n, ok := types.Unalias(t).(*types.Named)
		if !ok {
			return false
		}
		for _, g := range gates {
			if n.Obj() == p.pkg.Scope().Lookup(g.typ) {
				return true
			}
		}
		return false
	}
	holdsGate := func(e ast.Expr) bool {
		if tv, ok := p.info.Types[e]; ok && mentions(tv.Type, isGate) {
			return true
		}
		found := false
		if fl, ok := e.(*ast.FuncLit); ok {
			ast.Inspect(fl.Body, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					if obj := p.info.Uses[id]; obj != nil {
						if _, isVar := obj.(*types.Var); isVar && mentions(obj.Type(), isGate) {
							found = true
						}
					}
				}
				return !found
			})
		}
		return found
	}
	// longLived reports whether e names a field or a package variable.
	longLived := func(e ast.Expr) bool {
		switch e := ast.Unparen(e).(type) {
		case *ast.SelectorExpr:
			if s := p.info.Selections[e]; s != nil {
				return s.Kind() == types.FieldVal
			}
			obj := p.info.Uses[e.Sel]
			return obj != nil && obj.Parent() == obj.Pkg().Scope()
		case *ast.Ident:
			obj := p.info.Uses[e]
			if obj == nil {
				obj = p.info.Defs[e]
			}
			v, ok := obj.(*types.Var)
			return ok && v.Parent() == p.pkg.Scope()
		case *ast.IndexExpr:
			return true // an element of a slice or map: wherever it lives, it is not a request's local
		}
		return false
	}
	var out []string
	at := func(n ast.Node, what string) {
		out = append(out, fmt.Sprintf("%s: %s", p.fset.Position(n.Pos()), what))
	}
	for _, f := range p.files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.AssignStmt:
				for i, l := range n.Lhs {
					if i < len(n.Rhs) && len(n.Lhs) == len(n.Rhs) && longLived(l) && holdsGate(n.Rhs[i]) {
						at(n, "a gate, or a closure over one, kept in a field or package variable")
					}
				}
			case *ast.ValueSpec:
				for i, name := range n.Names {
					if obj, ok := p.info.Defs[name].(*types.Var); ok && obj.Parent() == p.pkg.Scope() && i < len(n.Values) && holdsGate(n.Values[i]) {
						at(n, "a gate, or a closure over one, kept in a package variable")
					}
				}
			case *ast.CompositeLit:
				for _, el := range n.Elts {
					if kv, ok := el.(*ast.KeyValueExpr); ok {
						if v, ok := p.info.Uses[identOf(kv.Key)].(*types.Var); ok && v.IsField() && holdsGate(kv.Value) {
							at(kv, "a gate, or a closure over one, kept in a struct field")
						}
					}
				}
			}
			return true
		})
	}
	sort.Strings(out)
	return out
}

// identOf is e as an identifier, nil when it is not one.
func identOf(e ast.Expr) *ast.Ident {
	id, _ := e.(*ast.Ident)
	return id
}

// internal/ui imports no unsafe: with it, a gate's fields could be written
// through a pointer whatever the guards above see.
func TestUINoUnsafe(t *testing.T) {
	p := typeCheck(t, ".", nil)
	for _, f := range p.files {
		for _, im := range f.Imports {
			if im.Path.Value == `"unsafe"` {
				t.Errorf("%s imports unsafe", p.fset.Position(im.Pos()))
			}
		}
	}
}

// allGateForgeries is every gate finding: made, changed, kept, or a
// type built on a gate's marker.
func allGateForgeries(p *typedPkg) []string {
	out := append(gateForgeries(p), markerForgeries(p)...)
	out = append(out, keptForgeries(p)...)
	sort.Strings(out)
	return out
}
