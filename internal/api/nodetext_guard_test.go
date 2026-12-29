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
	other  map[string]string     // any other read of the request, and what cannot be followed: where
	query  map[string]bool       // the parameters of nodeQueries it reads
}

// nodeHeaders are the headers a node handler may read, with the reason
// each holds no free text.
var nodeHeaders = map[string]string{
	"Authorization": "a token, compared by its hash",
	HeaderCopyKind:  "file or tar, else refused",
}

// nodeQueries are the query parameters a node handler may read, with the
// reason each holds no free text.
var nodeQueries = map[string]string{
	"after":           "a number",
	"max":             "a number",
	"offset":          "a number",
	"version":         "release.ValidVersion, else taken as none (followers.seen)",
	"image":           "matched against what the node runs, neither kept nor logged",
	"org":             "matched against the organisations the node is granted to",
	rotateQuery:       "compared with 1",
	sealCapability:    "compared with 1",
	rollingCapability: "compared with 1",
	renameCapability:  "compared with 1",
	statsCapability:   "compared with 1",
	verifyCapability:  "compared with 1",
	tailnetCapability: "compared with 1",
	aliveMark:         "compared with 1 and applying (followers.seen)",
}

// requestParts are what else of a request a node handler may use: none
// holds anything the node words.
var requestParts = map[string]string{
	"Context":   "the server's",
	"Method":    "the route's",
	"PathValue": "an id, looked up among the node's own records",
	"TLS":       "the server's: whether the connection is TLS (plainFromElsewhere)",
	"RemoteAddr": "the connection's peer, as the server's listener saw it: parsed as an address and compared, " +
		"never kept or logged (plainFromElsewhere)",
}

// nodeRawBodies are the functions that read a node's body as it is, with
// the reason.
var nodeRawBodies = map[string]string{
	"handleRunOutputChunk": "a run's own output, kept and shown as that (logs.read)",
	"handleCopyAnswer":     "a volume's file, streamed to who asked",
	"handleLogsAnswer":     "a container's own log, streamed to who asked",
}

// decodes follows the handlers (methods of Server) through every function
// of this package that they hand the request to, or a part of it. Handing
// it to anything else (a function in a variable, an instantiated generic,
// another package's) or keeping it in a variable is an other read.
func (p *typedAPI) decodes(t *testing.T, handlers []string) decoded {
	t.Helper()
	out := decoded{bodies: map[string]types.Type{}, other: map[string]string{}, query: map[string]bool{}}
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
		if p.file(fd) == intakeFile {
			return // what it reads, it takes
		}
		// partOf reports whether e is the request or reaches into it.
		partOf := func(e ast.Expr) bool {
			for {
				switch x := ast.Unparen(e).(type) {
				case *ast.SelectorExpr:
					if isRequest(p.info.TypeOf(x.X)) && requestParts[x.Sel.Name] != "" {
						return false
					}
					e = x.X
				case *ast.CallExpr:
					e = x.Fun
				case *ast.UnaryExpr:
					e = x.X
				case *ast.StarExpr:
					e = x.X
				case *ast.Ident:
					return isRequest(p.info.TypeOf(x))
				default:
					return false
				}
			}
		}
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
				if sel, isSel := ast.Unparen(n.Fun).(*ast.SelectorExpr); isSel && sel.Sel.Name == "Get" && len(n.Args) == 1 {
					if q, isCall := ast.Unparen(sel.X).(*ast.CallExpr); isCall {
						if qs, isSel := ast.Unparen(q.Fun).(*ast.SelectorExpr); isSel && qs.Sel.Name == "Query" && ofRequest(qs.X, "URL") {
							if v := p.info.Types[n.Args[0]].Value; v != nil && nodeQueries[constant.StringVal(v)] != "" {
								ok[qs.X], out.query[constant.StringVal(v)] = true, true
							}
						}
					}
				}
				for _, a := range n.Args {
					if !partOf(a) {
						continue
					}
					ok[ast.Unparen(a)] = isRequest(p.info.TypeOf(a))
					if fn, isFunc := obj.(*types.Func); !isFunc || (fn.Name() != "readJSON" && p.funcs[fn] == nil) {
						if nodeRawBodies[fd.Name.Name] == "" {
							out.other[fd.Name.Name+" hands the request to what cannot be followed"] = p.at(n)
						}
					} else if fn.Name() != "readJSON" {
						visit(fn)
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
				}
			case *ast.Ident:
				if p.info.Uses[n] != nil && isRequest(p.info.TypeOf(n)) && !ok[n] {
					out.other[fd.Name.Name+" keeps the request where it cannot be followed"] = p.at(n)
				}
			case *ast.SelectorExpr:
				if isRequest(p.info.TypeOf(n.X)) {
					ok[ast.Unparen(n.X)] = true
				}
				if ok[n] {
					return true
				}
				if isRequest(p.info.TypeOf(n.X)) && requestParts[n.Sel.Name] == "" && n.Sel.Name != "Body" && n.Sel.Name != "Header" {
					out.other[fd.Name.Name+" reads "+n.Sel.Name+" of the request (a query parameter is listed in nodeQueries)"] = p.at(n)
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
// with the check that keeps free text out of it: the name of a function or
// a form of this package, and what it does. TestPlainNodeStringsAreChecked
// tries every one with a hostile value.
var plainNodeStrings = map[string]string{
	"RegisterRequest.node.name":            "appNameRe: else refused",
	"RegisterRequest.node.arch":            "archForm: else refused",
	"RegisterRequest.node.location":        "takeNodeInfo: labelForm, else none",
	"RegisterRequest.node.availability":    "takeNodeInfo: one of two, else none",
	"RegisterRequest.node.disks[].mount":   "takeNodeInfo: pathForm, else none",
	"RegisterRequest.node.gpus[].model":    "takeNodeInfo: labelForm, else none",
	"RegisterRequest.public_key":           "handleRegister: a key, decoded or refused",
	"reportIn.public_key":                  "handleReport: a key, decoded or dropped, never stored with the report",
	"reportIn.key_proof":                   "handleReport: a challenge's answer, never stored",
	"reportIn.containers[].name":           "dockerName: else the container is left out",
	"reportIn.containers[].state":          "containerStates: else unknown",
	"reportIn.containers[].health":         "healthStates: else none",
	"reportIn.events[].kind":               "eventKinds: else unknown",
	"reportIn.volumes[].name":              "dockerName: else the volume is left out",
	"reportIn.registry_hosts[]":            "hostForm: else left out",
	"reportIn.upgrade.event":               "upgradeEvents: else the record is dropped",
	"reportIn.upgrade.node":                "handleReport: replaced by the node's own id",
	"reportIn.upgrade.from":                "versionForm: else none",
	"reportIn.upgrade.to":                  "versionForm: else none",
	"reportIn.upgrade.server":              "handleReport: replaced by nothing",
	"reportIn.upgrade.agent":               "upgradeParts: else the record is dropped",
	"reportIn.upgrade.backup":              "pathForm: else none",
	"reportIn.edge_gateway":                "takeReport: an IPv4 address, else none",
	"reportIn.disks[].name":                "takeDisks: docker or data, once each",
	"reportIn.backup_keys_missing[]":       "takeSchemes: a backend that reads keys from the environment, once each",
	"reportIn.images[].container":          "takeImages: dockerName, else the entry is left out",
	"reportIn.images[].digest":             "takeImages: digestForm, else none",
	"reportIn.network_conflicts[].network": "takeConflicts: a network of the node's assignment, else the entry is left out",
	"reportIn.network_conflicts[].range":   "takeConflicts: an address range as netip writes it, else the entry is left out",
	"reportIn.tailnet.ipv4":                "takeTailnet: an address in 100.64.0.0/10, else none",
	"reportIn.tailnet.ipv6":                "takeTailnet: an address in fd7a:115c:a1e0::/48, else none",
	"reportIn.tailnet.state":               "tailnetStates: else unknown",
	"reportIn.tailnet.server":              "takeTailnet: 16 lowercase hex (a control server's hash), else none",
	"backupResultIn.request_id":            "requestForm: else none",
	"backupResultIn.org":                   "resultJob: one of the node's jobs, else refused",
	"backupResultIn.app":                   "resultJob: one of the node's jobs, else refused",
	"backupResultIn.resource":              "resultJob: one of the node's jobs, else refused",
	"backupResultIn.target":                "handleBackupResult: one of the job's targets, else refused",
	"backupResultIn.kind":                  "handleBackupResult: one of the kinds of run, else refused",
	"importResultIn.request_id":            "nodeImportRow: an import of the node's, else refused",
	"importResultIn.app":                   "handleImportResult: the import's, else refused",
	"importResultIn.resource":              "handleImportResult: the import's, else refused",
	"importResultIn.kind":                  "handleImportResult: the import's, else refused",
	"importResultIn.mismatched[]":          "tableForm: else left out",
	"importResultIn.snapshot":              "handleImportResult: backup.ValidSnapshotID, else none",
	"runFinishIn.state":                    "finishRun: one of the end states, else refused",
	"cleanupResultIn.run_id":               "cleanupIDRe: else refused",
	"cleanupResultIn.request_id":           "cleanupIDRe: else refused",
	"cleanupResultIn.removed[].ref":        "imageRef: else refused",
	"cleanupResultIn.removed[].id":         "imageID: else refused",
	"cleanupResultIn.kept{key}":            "cleanupReasonRe: else refused",
	"AuditWitnessRequest.known[].org":      "auditWitness: one of the node's organisations, else left out",
	"AuditWitnessRequest.conflicts[].org":  "auditWitness: one of the node's organisations, else left out",
	"AuditWitnessRequest.conflicts[].hash": "auditWitness: a hash (audit.IsHash), else the claim is dropped",
}

// declares reports whether the package has a function, a method or a
// variable of that name.
func (p *typedAPI) declares(name string) bool {
	if p.pkg.Scope().Lookup(name) != nil {
		return true
	}
	for obj := range p.funcs {
		if obj.Name() == name {
			return true
		}
	}
	return false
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
	if want := slices.Sorted(maps.Keys(nodeQueries)); !slices.Equal(slices.Sorted(maps.Keys(d.query)), want) {
		t.Errorf("the node handlers read the parameters %v, listed are %v", slices.Sorted(maps.Keys(d.query)), want)
	}
	found := p.freeTexts(d)
	for path, kind := range found {
		check, _, _ := strings.Cut(plainNodeStrings[path], ":")
		if !p.declares(check) {
			t.Errorf("%s is text a node sends (%s): make it an outsideText (%s), or list it here with the check that keeps free text out of it", path, kind, intakeFile)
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
	plantedQuery(r)
	plantedForm(r)
	plantedVar(w, r)
	plantedKeep(r)
	plantedGeneric[ImportResult](r)
	plantedAnyOf(r, &a)
	plantedOut(r)
}
func plantedQuery(r *http.Request) { _ = r.URL.Query().Get("why"); _ = r.URL.Query().Get("after"); _ = r.PathValue("id") }
func plantedForm(r *http.Request) { _ = r.FormValue("why") }
func plantedVar(w http.ResponseWriter, r *http.Request) { read := readJSON; var m map[string]string; read(w, r, &m) }
func plantedKeep(r *http.Request) { kept := r; _ = kept.Context() }
func plantedGeneric[T any](r *http.Request) T { var v T; return v }
func plantedAnyOf[T any](r *http.Request, v *T) { _ = readJSON(nil, r, v) }
func plantedOut(r *http.Request) { _ = r.Write(nil); _, _ = http.DefaultClient.Do(r) }
func plantedHelp(r *http.Request) { var b plantedBody; _ = json.NewDecoder(r.Body).Decode(&b) }
func plantedRaw(b io.Reader) { var c []string; _ = json.NewDecoder(b).Decode(&c) }
`
	p = mustCheckAPI(t, planted)
	d = p.decodes(t, []string{"handlePlanted"})
	found = p.freeTexts(d)
	for _, path := range []string{"ImportResult.error", "plantedBody.error", "plantedBody.Raw", "plantedBody.Bytes", "plantedBody.Any",
		"plantedBody.Deep{key}", "plantedBody.Deep{}[].why", "[]string[]", "T"} {
		if found[path] == "" {
			t.Errorf("the guard does not see %s in %v", path, slices.Sorted(maps.Keys(found)))
		}
	}
	for _, path := range []string{"plantedBody.Deep{}[].Told", "plantedBody.Count", "plantedBody.hidden"} {
		if found[path] != "" {
			t.Errorf("the guard takes %s for free text", path)
		}
	}
	const asQuery = " of the request (a query parameter is listed in nodeQueries)"
	for _, what := range []string{"plantedHelp reads the body as it is", "handlePlanted reads the body as it is", "handlePlanted reads a header that is not in nodeHeaders",
		"plantedQuery reads URL" + asQuery, "plantedForm reads FormValue" + asQuery, "plantedOut reads Write" + asQuery,
		"plantedVar hands the request to what cannot be followed", "plantedOut hands the request to what cannot be followed",
		"handlePlanted hands the request to what cannot be followed", "plantedKeep keeps the request where it cannot be followed"} {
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

// No text of a node's report is worded inside the report's transaction, nor
// read there at all: no function handleReport's transaction reaches, through
// any number of calls in this package, words a report or reads an
// outsideText. A call through an interface is not followed.
func TestNoWordingInTheReportTransaction(t *testing.T) {
	const planted = `package api
import (
	"context"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)
func (s *Server) plantedHandle(ctx context.Context, rep reportIn) {
	_ = s.st.Tx(ctx, func(tx *store.Store) error { plantedHelper(ctx, s, tx, rep); return nil })
}
func plantedHelper(ctx context.Context, s *Server, tx *store.Store, rep reportIn) { _ = s.takeReport(ctx, tx, "n", rep) }
func (s *Server) plantedRead(ctx context.Context, t outsideText) {
	f := plantedRaw
	_ = s.st.Tx(ctx, func(*store.Store) error { _ = f(t); return nil })
}
func plantedRaw(t outsideText) string { return t.raw() }
func (s *Server) plantedClean(ctx context.Context, rep reportIn) {
	_ = s.takeReport(ctx, s.st, "n", rep)
	_ = s.st.Tx(ctx, func(*store.Store) error { return nil })
}
`
	p := mustCheckAPI(t, planted)
	for _, name := range []string{"plantedHandle", "plantedRead"} {
		if len(p.wordingInTx(t, name)) == 0 {
			t.Errorf("the planted %s words a report in its transaction and the guard does not see it", name)
		}
	}
	if got := p.wordingInTx(t, "plantedClean"); len(got) != 0 {
		t.Errorf("the planted plantedClean words its report outside the transaction, and the guard finds %q", got)
	}
	for _, f := range p.wordingInTx(t, "handleReport") {
		t.Errorf("the report's transaction %s", f)
	}
}

// wordingInTx lists the ways the transactions (Tx literals) of the function
// called name reach a function that words a node's text or reads an
// outsideText. It fails the test when there is no such function, or it has
// no transaction.
func (p *typedAPI) wordingInTx(t *testing.T, name string) []string {
	t.Helper()
	byName := map[string][]*ast.FuncDecl{}
	for _, fd := range p.funcs {
		byName[fd.Name.Name] = append(byName[fd.Name.Name], fd)
	}
	words := map[*ast.FuncDecl]bool{}
	for _, w := range []string{"takeReport", "takeReportOf", "takeEvent", "readContainerError", "takeContainerError", "classify", "plainReport"} {
		if len(byName[w]) == 0 {
			t.Fatalf("%s is gone: the guard names the wrong functions that word a report", w)
		}
		for _, fd := range byName[w] {
			words[fd] = true
		}
	}
	secret := map[types.Object]bool{}
	for _, field := range []string{"raw", "text"} {
		obj, _, _ := types.LookupFieldOrMethod(p.outside(), true, p.pkg, field)
		secret[obj] = true
	}
	// values is what each variable of the package is given: a
	// function kept in a variable is followed where the variable is used.
	values := map[types.Object][]ast.Expr{}
	for _, f := range p.files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.AssignStmt:
				if len(n.Lhs) == len(n.Rhs) {
					for i, l := range n.Lhs {
						if id, ok := l.(*ast.Ident); ok {
							obj := p.info.Defs[id]
							if obj == nil {
								obj = p.info.Uses[id]
							}
							if obj != nil {
								values[obj] = append(values[obj], n.Rhs[i])
							}
						}
					}
				}
			case *ast.ValueSpec:
				for i, id := range n.Names {
					if i < len(n.Values) {
						values[p.info.Defs[id]] = append(values[p.info.Defs[id]], n.Values[i])
					}
				}
			}
			return true
		})
	}
	// reaches is the first chain of calls from n to a wording function or a
	// read of an outsideText, or "".
	seen := map[*ast.FuncDecl]bool{}
	seenVar := map[types.Object]bool{}
	var reaches func(n ast.Node) string
	// reachesValue follows a function kept in a variable: the function
	// named, or, for a value made by a call (failed := failedAt(rep)), the
	// functions that call returns, not the call itself, which ran before.
	reachesValue := func(e ast.Expr) string {
		call, ok := ast.Unparen(e).(*ast.CallExpr)
		if !ok {
			return reaches(e)
		}
		var callee *ast.Ident
		switch f := ast.Unparen(call.Fun).(type) {
		case *ast.Ident:
			callee = f
		case *ast.SelectorExpr:
			callee = f.Sel
		}
		fd, ok := p.funcs[p.info.Uses[callee]]
		if callee == nil || !ok {
			return reaches(e) // a call this package does not hold: be strict
		}
		chain := ""
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if r, ok := n.(*ast.ReturnStmt); ok && chain == "" {
				for _, res := range r.Results {
					if chain = reaches(res); chain != "" {
						chain = fd.Name.Name + " returns a function that " + chain
						break
					}
				}
			}
			return chain == ""
		})
		return chain
	}
	reaches = func(n ast.Node) string {
		chain := ""
		ast.Inspect(n, func(n ast.Node) bool {
			if chain != "" {
				return false
			}
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			obj := p.info.Uses[id]
			if secret[obj] {
				chain = p.at(id) + " reads an outsideText"
				return false
			}
			if v, ok := obj.(*types.Var); ok && isFunc(v.Type()) && !seenVar[v] {
				seenVar[v] = true
				for _, e := range values[v] {
					if rest := reachesValue(e); rest != "" {
						chain = p.at(id) + " uses " + v.Name() + "; " + rest
						return false
					}
				}
			}
			fd, ok := p.funcs[obj]
			if !ok || seen[fd] {
				return true
			}
			seen[fd] = true
			if words[fd] {
				chain = p.at(id) + " calls " + fd.Name.Name + ", which words the node's text"
				return false
			}
			if rest := reaches(fd.Body); rest != "" {
				chain = p.at(id) + " calls " + fd.Name.Name + "; " + rest
			}
			return chain == ""
		})
		return chain
	}
	fns := byName[name]
	if len(fns) != 1 {
		t.Fatalf("%d functions called %s, want one", len(fns), name)
	}
	var found []string
	txs := 0
	ast.Inspect(fns[0].Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Tx" {
			return true
		}
		for _, arg := range call.Args {
			if lit, ok := arg.(*ast.FuncLit); ok {
				txs++
				clear(seen)
				clear(seenVar)
				if chain := reaches(lit.Body); chain != "" {
					found = append(found, chain)
				}
			}
		}
		return true
	})
	if txs == 0 {
		t.Fatalf("%s has no transaction", name)
	}
	return found
}

// isFunc reports whether t is a function's type.
func isFunc(t types.Type) bool {
	_, ok := t.Underlying().(*types.Signature)
	return ok
}
