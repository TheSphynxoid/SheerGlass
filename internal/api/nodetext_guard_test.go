package api

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/build"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The guards of text from outside (nodetext.go), over this package's
// type-checked source: only the intake reads such a text, and every body a
// node sends is decoded into types that hold its free text as outsideText.
//
// Out of their scope: code that gets at the text with reflect or unsafe,
// which no one writes by accident.

// intakeFile is the one file that may read an outsideText.
const intakeFile = "nodetext.go"

// apiExports maps every dependency of this package to its export data file.
var apiExports = sync.OnceValues(func() (map[string]string, error) {
	cmd := exec.Command("go", "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", ".")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list -export: %v: %s", err, errb.String())
	}
	exports := map[string]string{}
	for sc := bufio.NewScanner(&out); sc.Scan(); {
		if path, file, ok := strings.Cut(sc.Text(), "\t"); ok && file != "" {
			exports[path] = file
		}
	}
	return exports, nil
})

// typedAPI is this package, type-checked.
type typedAPI struct {
	fset  *token.FileSet
	files []*ast.File
	pkg   *types.Package
	info  *types.Info
	funcs map[types.Object]*ast.FuncDecl
}

// checkAPI type-checks this package's files for this system, and planted as
// one more ("" for none).
func checkAPI(t *testing.T, planted string) (*typedAPI, error) {
	t.Helper()
	exports, err := apiExports()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	p := &typedAPI{fset: token.NewFileSet(), funcs: map[types.Object]*ast.FuncDecl{}, info: &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}}
	add := func(name string, src any) {
		f, err := parser.ParseFile(p.fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		p.files = append(p.files, f)
	}
	for _, name := range dir.GoFiles {
		add(name, nil)
	}
	if planted != "" {
		add("planted.go", planted)
	}
	conf := types.Config{Importer: importer.ForCompiler(p.fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})}
	if p.pkg, err = conf.Check("github.com/TheSphynxoid/sheerglass/internal/api", p.fset, p.files, p.info); err != nil {
		return nil, err
	}
	for _, f := range p.files {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				p.funcs[p.info.Defs[fd.Name]] = fd
			}
		}
	}
	return p, nil
}

func mustCheckAPI(t *testing.T, planted string) *typedAPI {
	t.Helper()
	p, err := checkAPI(t, planted)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *typedAPI) at(n ast.Node) string { return p.fset.Position(n.Pos()).String() }

func (p *typedAPI) file(n ast.Node) string { return p.fset.Position(n.Pos()).Filename }

func (p *typedAPI) outside() types.Type { return p.pkg.Scope().Lookup("outsideText").Type() }

func (p *typedAPI) isOutside(t types.Type) bool {
	return t != nil && types.Identical(types.Unalias(t), p.outside())
}

// outsideReads lists the places out of intakeFile that read an outsideText
// (its raw method, its field, or a conversion to a type that has no guard),
// or that name the header a refusal comes in, but to set it.
func (p *typedAPI) outsideReads() []string {
	secret := map[types.Object]bool{}
	for _, name := range []string{"raw", "text"} {
		obj, _, _ := types.LookupFieldOrMethod(p.outside(), true, p.pkg, name)
		secret[obj] = true
	}
	var found []string
	for _, f := range p.files {
		if p.file(f) == intakeFile {
			continue
		}
		hit := func(n ast.Node, what string) { found = append(found, p.at(n)+": "+what) }
		mayName := map[ast.Expr]bool{} // where the header is declared or set
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.Ident:
				if obj := p.info.Uses[n]; obj != nil && secret[obj] {
					hit(n, "reads an outsideText")
				}
			case *ast.CallExpr:
				if p.info.Types[n.Fun].IsType() && len(n.Args) == 1 && p.isOutside(p.info.TypeOf(n.Args[0])) && !p.isOutside(p.info.TypeOf(n.Fun)) {
					hit(n, "converts an outsideText")
				}
			case *ast.ValueSpec:
				for i, v := range n.Values {
					if i < len(n.Names) && n.Names[i].Name == "HeaderCopyError" {
						mayName[v] = true
					}
				}
			case *ast.CompositeLit: // the node's client sets it
				if p.file(n) == "client.go" {
					for _, e := range n.Elts {
						if kv, ok := e.(*ast.KeyValueExpr); ok {
							mayName[kv.Key] = true
						}
					}
				}
			}
			if e, ok := n.(ast.Expr); ok && !mayName[e] {
				if v := p.info.Types[e].Value; v != nil && v.Kind() == constant.String && strings.EqualFold(constant.StringVal(v), HeaderCopyError) {
					hit(n, "names the refusal header (use refusalHeader)")
				}
			}
			return true
		})
	}
	return found
}

// Text from outside becomes a plain string in the intake file alone, where
// Docker's is replaced and the other tools' is redacted.
func TestOutsideTextReadOnlyAtIntake(t *testing.T) {
	for _, f := range mustCheckAPI(t, "").outsideReads() {
		t.Errorf("%s: only %s may read text from outside (take it through a take function there)", f, intakeFile)
	}
	const planted = `package api
import "net/http"
type otherText outsideText
type bare struct{ text *string }
func plantedA(c containerStateIn) string { return c.Error.raw() }
func plantedB(t outsideText) string { return *t.text }
func plantedC(t outsideText) otherText { return otherText(t) }
func plantedD(t outsideText) bare { return bare(t) }
func plantedE(t outsideText) func() string { return t.raw }
func plantedF(r *http.Request) string { return r.Header.Get(HeaderCopyError) }
func plantedG(r *http.Request) string { return r.Header.Get("x-sheerglass-error") }
func plantedH(r *http.Request) []string { return r.Header.Values("X-SheerGlass-" + "Error") }
func plantedI(r *http.Request) []string { return r.Header["X-Sheerglass-Error"] }
func plantedOK(t outsideText) bool { return t.given() && outsideText(t) == t }
`
	got := map[string]bool{}
	for _, f := range mustCheckAPI(t, planted).outsideReads() {
		line, _, _ := strings.Cut(strings.TrimPrefix(f, "planted.go:"), ":")
		got[line] = true
	}
	if want := []string{"10", "11", "12", "13", "5", "6", "7", "8", "9"}; !slices.Equal(slices.Sorted(maps.Keys(got)), want) {
		t.Errorf("the guard finds planted lines %v, want %v", slices.Sorted(maps.Keys(got)), want)
	}
}

// The compiler itself refuses what would give the text of a string kind.
func TestOutsideTextIsOpaque(t *testing.T) {
	for _, body := range []string{
		"func planted(t outsideText) string { return string(t) }",
		"func planted(t outsideText) []byte { return []byte(t) }",
		"func planted(t outsideText) []byte { return append([]byte(nil), t...) }",
		"func planted(t outsideText) int { return copy(make([]byte, 9), t) }",
		"func planted(t outsideText) string { return \"\" + t }",
		"func plain[T ~string](t T) string { return string(t) }\nfunc planted(t outsideText) string { return plain(t) }",
	} {
		if _, err := checkAPI(t, "package api\n"+body); err == nil || !strings.Contains(err.Error(), "planted.go") {
			t.Errorf("%s: compiles (%v)", body, err)
		}
	}
}

// nodeHandlers names the handlers only a node calls, and the one a machine
// registers with.
func nodeHandlers() []string {
	out := []string{"handleRegister"}
	for _, rt := range routeTable {
		if rt.class == ClassNode || reflect.DeepEqual(rt.access, nodeOnly) {
			out = append(out, routeHandlerName(rt.h))
		}
	}
	return out
}

// decoded is what handlers read of a request.
type decoded struct {
	bodies map[string]types.Type // what JSON is decoded into, by the type's name
	other  map[string]string     // any other read of the body or the headers: where
}

// nodeHeaders are the headers a node handler may read, with the reason
// each holds no free text.
var nodeHeaders = map[string]string{
	"Authorization": "a token, compared by its hash",
	HeaderCopyKind:  "file or tar, else refused",
}

// nodeRawBodies are the functions that read a node's body as it is, with
// the reason.
var nodeRawBodies = map[string]string{
	"handleRunOutputChunk": "a run's own output, kept and shown as that (logs.read)",
	"handleCopyAnswer":     "a volume's file, streamed to who asked",
	"handleLogsAnswer":     "a container's own log, streamed to who asked",
}

// decodes follows the handlers (methods of Server) through every function
// of this package that they hand the request to, or its body.
func (p *typedAPI) decodes(t *testing.T, handlers []string) decoded {
	t.Helper()
	out := decoded{bodies: map[string]types.Type{}, other: map[string]string{}}
	server := p.pkg.Scope().Lookup("Server").Type()
	isRequest := func(t types.Type) bool { return t != nil && t.String() == "*net/http.Request" }
	ofRequest := func(e ast.Expr, field string) bool {
		sel, ok := ast.Unparen(e).(*ast.SelectorExpr)
		return ok && sel.Sel.Name == field && isRequest(p.info.TypeOf(sel.X))
	}
	callee := func(c *ast.CallExpr) types.Object {
		switch f := ast.Unparen(c.Fun).(type) {
		case *ast.Ident:
			return p.info.Uses[f]
		case *ast.SelectorExpr:
			return p.info.Uses[f.Sel]
		}
		return nil
	}
	note := func(e ast.Expr) {
		typ := p.info.TypeOf(e)
		if ptr, ok := types.Unalias(typ).(*types.Pointer); ok {
			typ = ptr.Elem()
		}
		out.bodies[types.TypeString(types.Unalias(typ), func(*types.Package) string { return "" })] = typ
	}
	seen := map[types.Object]bool{}
	var visit func(obj types.Object)
	visit = func(obj types.Object) {
		fd := p.funcs[obj]
		if fd == nil || seen[obj] || fd.Name.Name == "readJSON" {
			return
		}
		seen[obj] = true
		ok := map[ast.Expr]bool{} // reads already told
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				obj := callee(n)
				if sel, isSel := ast.Unparen(n.Fun).(*ast.SelectorExpr); isSel && ofRequest(sel.X, "Header") && len(n.Args) == 1 {
					if v := p.info.Types[n.Args[0]].Value; v != nil && nodeHeaders[constant.StringVal(v)] != "" {
						ok[sel.X] = true
					}
				}
				if obj == nil || obj.Pkg() == nil {
					return true
				}
				switch {
				case obj.Pkg() == p.pkg && obj.Name() == "readJSON" && len(n.Args) == 3:
					note(n.Args[2])
				case obj.Pkg().Path() == "encoding/json" && (obj.Name() == "Decode" || obj.Name() == "Unmarshal"):
					note(n.Args[len(n.Args)-1])
				case obj.Pkg() == p.pkg:
					for _, a := range n.Args {
						if isRequest(p.info.TypeOf(a)) || ofRequest(a, "Body") || ofRequest(a, "Header") {
							visit(obj)
						}
					}
				}
			case *ast.SelectorExpr:
				if p.file(n) == intakeFile || ok[n] {
					return true
				}
				if ofRequest(n, "Body") && nodeRawBodies[fd.Name.Name] == "" {
					out.other[fd.Name.Name+" reads the body as it is"] = p.at(n)
				}
				if ofRequest(n, "Header") {
					out.other[fd.Name.Name+" reads a header that is not in nodeHeaders"] = p.at(n)
				}
			}
			return true
		})
	}
	for _, h := range handlers {
		obj, _, _ := types.LookupFieldOrMethod(types.NewPointer(server), true, p.pkg, h)
		if p.funcs[obj] == nil {
			t.Fatalf("no handler %s", h)
		}
		visit(obj)
	}
	return out
}

// shape maps each JSON path under typ to what it holds, as encoding/json
// sees it: of two fields of one name, the less nested. "text" is an
// outsideText, and "string", "bytes", "any" and "custom" are what may hold
// free text.
func (p *typedAPI) shape(typ types.Type, path string, out map[string]string, in ...types.Type) {
	typ = types.Unalias(typ)
	if p.isOutside(typ) {
		out[path] = "text"
		return
	}
	if named, ok := typ.(*types.Named); ok {
		if named.String() == "time.Time" {
			out[path] = "time"
			return
		}
		for _, m := range []string{"UnmarshalJSON", "UnmarshalText"} {
			if obj, _, _ := types.LookupFieldOrMethod(types.NewPointer(named), true, p.pkg, m); obj != nil {
				out[path] = "custom" // json.RawMessage is one
				return
			}
		}
		if slices.ContainsFunc(in, func(t types.Type) bool { return types.Identical(t, named) }) {
			return // a type in itself: its paths are told
		}
		in = append(slices.Clip(in), named)
	}
	switch u := typ.Underlying().(type) {
	case *types.Basic:
		out[path] = u.Name()
	case *types.Interface:
		out[path] = "any"
	case *types.Pointer:
		p.shape(u.Elem(), path, out, in...)
	case *types.Array:
		p.shape(u.Elem(), path+"[]", out, in...)
	case *types.Slice:
		if b, ok := u.Elem().Underlying().(*types.Basic); ok && b.Kind() == types.Byte {
			out[path] = "bytes"
			return
		}
		p.shape(u.Elem(), path+"[]", out, in...)
	case *types.Map:
		p.shape(u.Key(), path+"{key}", out, in...)
		p.shape(u.Elem(), path+"{}", out, in...)
	case *types.Struct:
		told := map[string]bool{}
		for level := []*types.Struct{u}; len(level) > 0; {
			var next []*types.Struct
			here := map[string]bool{}
			for _, st := range level {
				for i := range st.NumFields() {
					f := st.Field(i)
					tag, _, _ := strings.Cut(reflect.StructTag(st.Tag(i)).Get("json"), ",")
					ft := types.Unalias(f.Type())
					if ptr, ok := ft.(*types.Pointer); ok {
						ft = ptr.Elem()
					}
					if inner, ok := ft.Underlying().(*types.Struct); ok && f.Embedded() && tag == "" {
						next = append(next, inner)
						continue
					}
					if tag == "-" || !f.Exported() {
						continue
					}
					if tag == "" {
						tag = f.Name()
					}
					if !told[tag] {
						here[tag] = true
						p.shape(f.Type(), path+"."+tag, out, in...)
					}
				}
			}
			maps.Copy(told, here)
			level = next
		}
	default:
		out[path] = "any"
	}
}

// plainNodeStrings lists every string a node sends that is no outsideText,
// with the reason it is no free text.
var plainNodeStrings = map[string]string{
	"RegisterRequest.node.name":          "the node's name, checked at registration",
	"RegisterRequest.node.arch":          "a constant of the agent's build",
	"RegisterRequest.node.location":      "the operator's setting for the node",
	"RegisterRequest.node.availability":  "the operator's setting for the node",
	"RegisterRequest.node.disks[].mount": "hardware as the system lists it, no message",
	"RegisterRequest.node.gpus[].model":  "hardware as the system lists it, no message",
	"RegisterRequest.public_key":         "a key, decoded or refused",
	"reportIn.public_key":                "a key, decoded or dropped, never stored with the report",
	"reportIn.key_proof":                 "a challenge's answer, never stored",
	"reportIn.containers[].name":         "a Docker object's name",
	"reportIn.containers[].state":        "one of Docker's container states",
	"reportIn.containers[].health":       "one of Docker's health states",
	"reportIn.events[].kind":             "a constant of the agent's",
	"reportIn.volumes[].name":            "a volume's name",
	"reportIn.registry_hosts[]":          "host names of the node's registry logins",
	"reportIn.upgrade.event":             "one of upgradeEvents, else the record is dropped",
	"reportIn.upgrade.node":              "replaced by the node's own id",
	"reportIn.upgrade.from":              "a version",
	"reportIn.upgrade.to":                "a version",
	"reportIn.upgrade.server":            "replaced by nothing",
	"reportIn.upgrade.agent":             "one of upgradeParts, else the record is dropped",
	"reportIn.upgrade.backup":            "a directory on the box",
	"reportIn.edge_gateway":              "an address, parsed",
	"reportIn.disks[].name":              "docker or data",
	"backupResultIn.request_id":          "an id this server gave",
	"backupResultIn.org":                 "matched against the node's jobs",
	"backupResultIn.app":                 "matched against the node's jobs",
	"backupResultIn.resource":            "matched against the node's jobs",
	"backupResultIn.target":              "matched against the node's jobs",
	"backupResultIn.kind":                "one of the kinds of run",
	"importResultIn.request_id":          "an id this server gave",
	"importResultIn.app":                 "matched against the import",
	"importResultIn.resource":            "matched against the import",
	"importResultIn.kind":                "matched against the import",
	"importResultIn.mismatched[]":        "names of the app's own tables",
	"importResultIn.snapshot":            "a restic snapshot's id",
	"runFinishIn.state":                  "one of the end states, else refused",
	"cleanupResultIn.run_id":             "checked against cleanupIDRe",
	"cleanupResultIn.request_id":         "checked against cleanupIDRe",
	"cleanupResultIn.removed[].ref":      "an image's reference",
	"cleanupResultIn.removed[].id":       "an image's id",
	"cleanupResultIn.kept{key}":          "checked against cleanupReasonRe",
}

// freeTexts lists the paths of d's bodies that may hold free text and are
// no outsideText.
func (p *typedAPI) freeTexts(d decoded) map[string]string {
	out := map[string]string{}
	for name, typ := range d.bodies {
		all := map[string]string{}
		p.shape(typ, name, all)
		for path, kind := range all {
			if slices.Contains([]string{"string", "bytes", "any", "custom"}, kind) {
				out[path] = kind
			}
		}
	}
	return out
}

// Every string in what the node handlers decode is an outsideText, or
// listed with the reason it is no free text; a node's request is read in no
// other way than those listed.
func TestNodeBodiesHoldNoFreeText(t *testing.T) {
	p := mustCheckAPI(t, "")
	d := p.decodes(t, nodeHandlers())
	if len(d.bodies) < 6 {
		t.Errorf("the node handlers decode only %v: does the guard still follow them?", slices.Sorted(maps.Keys(d.bodies)))
	}
	for what, where := range d.other {
		t.Errorf("%s: %s: list it with its reason, or take it at the intake (%s)", where, what, intakeFile)
	}
	found := p.freeTexts(d)
	for path, kind := range found {
		if plainNodeStrings[path] == "" {
			t.Errorf("%s is text a node sends (%s): make it an outsideText (%s), or list it here with the reason it is no free text", path, kind, intakeFile)
		}
	}
	for path := range plainNodeStrings {
		if found[path] == "" {
			t.Errorf("%s is listed, and no node handler decodes it", path)
		}
	}

	// What the guard must see, in a handler of its own.
	const planted = `package api
import ("encoding/json"; "io"; "net/http")
type plantedInner struct { Why string ` + "`json:\"why\"`" + `; Told outsideText }
type plantedBody struct {
	ImportResult
	Raw json.RawMessage
	Bytes []byte
	Any any
	Deep map[string][]*plantedInner
	Count int
	hidden string
}
func (s *Server) handlePlanted(w http.ResponseWriter, r *http.Request, p principal) {
	var a ImportResult
	if !readJSON(w, r, &a) { return }
	plantedHelp(r)
	plantedRaw(r.Body)
	_ = r.Header.Get("X-Why")
	_ = r.Header
}
func plantedHelp(r *http.Request) { var b plantedBody; _ = json.NewDecoder(r.Body).Decode(&b) }
func plantedRaw(b io.Reader) { var c []string; _ = json.NewDecoder(b).Decode(&c) }
`
	p = mustCheckAPI(t, planted)
	d = p.decodes(t, []string{"handlePlanted"})
	found = p.freeTexts(d)
	for _, path := range []string{"ImportResult.error", "plantedBody.error", "plantedBody.Raw", "plantedBody.Bytes", "plantedBody.Any",
		"plantedBody.Deep{key}", "plantedBody.Deep{}[].why", "[]string[]"} {
		if found[path] == "" {
			t.Errorf("the guard does not see %s in %v", path, slices.Sorted(maps.Keys(found)))
		}
	}
	for _, path := range []string{"plantedBody.Deep{}[].Told", "plantedBody.Count", "plantedBody.hidden"} {
		if found[path] != "" {
			t.Errorf("the guard takes %s for free text", path)
		}
	}
	for _, what := range []string{"plantedHelp reads the body as it is", "handlePlanted reads the body as it is", "handlePlanted reads a header that is not in nodeHeaders"} {
		if d.other[what] == "" {
			t.Errorf("the guard does not see that %s: %v", what, d.other)
		}
	}
}

// wireDiffs lists how the body type in, which a handler decodes, differs
// on the wire from the type it embeds, which the node sends.
func (p *typedAPI) wireDiffs(in types.Type) []string {
	st, ok := in.Underlying().(*types.Struct)
	if !ok || st.NumFields() == 0 || !st.Field(0).Embedded() {
		return []string{"it embeds no wire type"}
	}
	got, want := map[string]string{}, map[string]string{}
	p.shape(in, "", got)
	p.shape(st.Field(0).Type(), "", want)
	var out []string
	for path, kind := range got {
		if kind == "text" {
			kind = "string"
		}
		if want[path] != kind {
			out = append(out, fmt.Sprintf("%s is %s, on the wire %q", path, kind, want[path]))
		}
	}
	for path, kind := range want {
		if got[path] == "" {
			out = append(out, fmt.Sprintf("%s (%s) is not decoded", path, kind))
		}
	}
	slices.Sort(out)
	return out
}

// The body types of the intake have on the wire exactly what the types the
// docs name have (typeAliases takes one for the other).
func TestNodeBodiesMatchTheWire(t *testing.T) {
	p := mustCheckAPI(t, `package api
type plantedIn struct {
	RunFinish
	Error outsideText `+"`json:\"eror\"`"+`
	ExitCode string `+"`json:\"exit_code\"`"+`
}
`)
	n := 0
	for _, name := range p.pkg.Scope().Names() {
		obj, ok := p.pkg.Scope().Lookup(name).(*types.TypeName)
		if !ok || !strings.HasSuffix(name, "In") || p.file(p.declOf(obj)) != intakeFile {
			continue
		}
		n++
		for _, d := range p.wireDiffs(obj.Type()) {
			t.Errorf("%s: %s", name, d)
		}
	}
	if n < 8 {
		t.Errorf("%d body types found, want the 8 of %s or more", n, intakeFile)
	}
	if d := p.wireDiffs(p.pkg.Scope().Lookup("plantedIn").Type()); len(d) != 2 {
		t.Errorf("the planted type's differences: %v, want 2", d)
	}
}

// declOf is the identifier that declares obj.
func (p *typedAPI) declOf(obj types.Object) ast.Node {
	return &ast.Ident{NamePos: obj.Pos(), Name: obj.Name()}
}
