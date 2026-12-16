package api

import (
	"bytes"
	"encoding"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

var updateOpenAPI = flag.Bool("update", false, "rewrite docs/openapi.json")

const (
	openAPIPath = "../../docs/openapi.json"
	modulePath  = "github.com/TheSphynxoid/sheerglass"
	apiPkgPath  = modulePath + "/internal/api"
)

// docs/openapi.json is generated from routeTable (each route's doc) and the wire
// types: run go test ./internal/api/ -run TestOpenAPIDoc -update after
// changing any of them, and commit the file.
func TestOpenAPIDoc(t *testing.T) {
	got, err := buildOpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(got, &doc); err != nil {
		t.Fatal(err)
	}
	comps := doc["components"].(map[string]any)["schemas"].(map[string]any)
	walkRefs(doc, func(ref string) {
		if _, ok := comps[strings.TrimPrefix(ref, "#/components/schemas/")]; !ok {
			t.Errorf("$ref %s names no schema", ref)
		}
	})
	if *updateOpenAPI {
		if err := os.WriteFile(openAPIPath, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(openAPIPath)
	if err != nil {
		t.Fatalf("%v (generate it with -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("docs/openapi.json is out of date: run go test ./internal/api/ -run TestOpenAPIDoc -update")
	}
}

// Every route has a doc.
func TestEveryRouteDocumented(t *testing.T) {
	for _, rt := range routeTable {
		d := rt.doc
		if d.Summary == "" {
			t.Errorf("%s: no summary", rt.pattern)
		}
		if d.In != nil && d.RawIn != "" {
			t.Errorf("%s: both a JSON and a raw request body", rt.pattern)
		}
		if len(d.Out) > 0 && d.RawOut != "" {
			t.Errorf("%s: both a JSON and a raw answer", rt.pattern)
		}
		if len(d.Out) > 1 && d.Note == "" {
			t.Errorf("%s: several answers and no note saying which comes when", rt.pattern)
		}
		for _, p := range d.Query {
			if !slices.Contains([]string{"string", "integer", "boolean"}, p.Type) || p.Doc == "" {
				t.Errorf("%s: query %q needs a type (string, integer, boolean) and a doc", rt.pattern, p.Name)
			}
		}
	}
}

// A route's doc says what its handler does: the request type it decodes,
// the query parameters it reads, the answer types and success statuses it
// writes, read from the handler's source (and the writer-taking functions
// it calls). An answer must be a value whose type the scan can tell (a
// declared variable, a literal, or a call's first result).
func TestRouteDocsMatchHandlers(t *testing.T) {
	files, err := astcheck.ParseDir(".")
	if err != nil {
		t.Fatal(err)
	}
	facts := scanHandlers(files)
	aliases := typeAliases(files)
	var norm func(s string) string
	norm = func(s string) string {
		for _, prefix := range []string{"[]", "*"} {
			if rest, ok := strings.CutPrefix(s, prefix); ok {
				if prefix == "*" {
					return norm(rest)
				}
				return prefix + norm(rest)
			}
		}
		if a, ok := aliases[s]; ok {
			return norm(a)
		}
		return s
	}
	twins := map[string]string{} // a wire type to the type its handler decodes it into
	for name := range aliases {
		if strings.HasSuffix(name, "In") {
			twins[norm(name)] = name
		}
	}
	statusName := map[int]string{200: "http.StatusOK", 201: "http.StatusCreated", 202: "http.StatusAccepted", 204: "http.StatusNoContent"}
	unchecked := 0
	for _, rt := range routeTable {
		d := rt.doc
		hf := facts[routeHandlerName(rt.h)]
		if hf == nil {
			t.Errorf("%s: no handler source found", rt.pattern)
			continue
		}
		var wantIn []string
		if d.In != nil {
			wantIn = []string{goTypeName(reflect.TypeOf(d.In))}
		}
		var gotIn []string
		for _, s := range hf.in {
			if in := twins[norm(s)]; rt.class == ClassNode && in != "" && !strings.HasSuffix(s, "In") {
				t.Errorf("%s: the handler decodes %s, which holds text from outside: decode %s (nodetext.go)", rt.pattern, s, in)
			}
			gotIn = append(gotIn, norm(s))
		}
		if !slices.Equal(gotIn, wantIn) {
			t.Errorf("%s: the handler decodes %v, the doc says %v", rt.pattern, gotIn, wantIn)
		}
		var docQuery []string
		for _, p := range d.Query {
			docQuery = append(docQuery, p.Name)
		}
		if !sameSet(hf.query, docQuery) {
			t.Errorf("%s: the handler reads query %v, the doc names %v", rt.pattern, hf.query, docQuery)
		}
		var docOut []string
		for _, o := range d.Out {
			docOut = append(docOut, goTypeName(reflect.TypeOf(o)))
		}
		var gotOut []string
		for _, o := range hf.outs {
			if strings.HasPrefix(o, "?") || o == "ErrorBody" {
				unchecked += btoi(strings.HasPrefix(o, "?"))
				continue
			}
			gotOut = append(gotOut, norm(o))
		}
		for _, o := range gotOut {
			if !slices.Contains(docOut, o) {
				t.Errorf("%s: the handler answers %s, which the doc does not name", rt.pattern, o)
			}
		}
		if len(gotOut) > 0 || len(d.Out) == 0 {
			for _, o := range docOut {
				if !slices.Contains(gotOut, o) {
					t.Errorf("%s: the doc names answer %s, which the handler does not write", rt.pattern, o)
				}
			}
		}
		for _, st := range append([]int{d.status()}, d.Also...) {
			if d.RawOut != "" && st == http.StatusOK {
				continue // a stream writes no status of its own
			}
			if !slices.Contains(hf.statuses, statusName[st]) {
				t.Errorf("%s: the doc says %d, which the handler does not write (%v)", rt.pattern, st, hf.statuses)
			}
		}
	}
	if unchecked > 0 {
		t.Errorf("%d answers whose type the scan cannot tell; name the type (var out T) so the check covers them", unchecked)
	}
}

// The schemas describe what encoding/json writes: a value of every
// component, with every field set, marshals to an object whose keys are
// all properties of its schema (recursively).
func TestOpenAPISchemasMatchJSON(t *testing.T) {
	g := newSchemaGen(nil)
	for _, rt := range routeTable {
		d := rt.doc
		for _, v := range append(slices.Clone(d.Out), d.In) {
			if v != nil {
				g.schema(reflect.TypeOf(v))
			}
		}
	}
	if len(g.errs) > 0 {
		t.Fatal(strings.Join(g.errs, "\n"))
	}
	for typ, name := range g.names {
		if typ == reflect.TypeFor[telemetry.Values]() {
			continue
		}
		v := filled(typ, 0)
		b, err := json.Marshal(v.Interface())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var m any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		checkAgainst(t, g, name, g.comps[name], m)
	}
}

// walkRefs calls f with every $ref in v.
func walkRefs(v any, f func(string)) {
	switch v := v.(type) {
	case map[string]any:
		if r, ok := v["$ref"].(string); ok {
			f(r)
		}
		for _, e := range v {
			walkRefs(e, f)
		}
	case []any:
		for _, e := range v {
			walkRefs(e, f)
		}
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func sameSet(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// status is the route's success status.
func (d routeDoc) status() int {
	switch {
	case d.Status != 0:
		return d.Status
	case len(d.Out) > 0 || d.RawOut != "":
		return http.StatusOK
	default:
		return http.StatusNoContent
	}
}

// goTypeName is t as the package's source writes it: api's own types
// unqualified.
func goTypeName(t reflect.Type) string {
	return strings.ReplaceAll(t.String(), "api.", "")
}

// typeAliases maps the package's aliases (type X = pkg.Y) to what they
// name, as goTypeName writes it.
func typeAliases(files []*ast.File) map[string]string {
	out := map[string]string{}
	for _, f := range files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, s := range gd.Specs {
				ts := s.(*ast.TypeSpec)
				if ts.Assign.IsValid() {
					out[ts.Name.Name] = types.ExprString(ts.Type)
				}
				// A node's body as its handler decodes it (nodetext.go) is
				// the wire type it embeds (TestNodeBodiesMatchTheWire).
				if st, ok := ts.Type.(*ast.StructType); ok && strings.HasSuffix(ts.Name.Name, "In") &&
					len(st.Fields.List) > 0 && len(st.Fields.List[0].Names) == 0 {
					out[ts.Name.Name] = types.ExprString(st.Fields.List[0].Type)
				}
			}
		}
	}
	return out
}

// buildOpenAPI is docs/openapi.json: an OpenAPI 3.1 description of every
// route of routeTable, as its doc says.
func buildOpenAPI() ([]byte, error) {
	docs := newTypeDocs()
	g := newSchemaGen(docs)
	codes := []string{}
	for _, c := range Codes {
		codes = append(codes, c.Code)
	}
	g.comps["ErrorBody"] = map[string]any{
		"type":        "object",
		"description": "Every error answer. See docs/api.md for what each code means.",
		"properties": map[string]any{
			"error":      map[string]any{"type": "string", "description": "A message for a person. It may change between releases: never match it."},
			"code":       map[string]any{"type": "string", "enum": codes, "description": "A stable code: branch on this."},
			"error_id":   map[string]any{"type": "string", "description": "On a 500: the id of the server's log line for this error, to quote when reporting it."},
			"renamed_to": map[string]any{"type": "string", "description": "Only with not_found, when the name asked for is an app's former one: the app's name now. Empty when the name was several apps', or the app was moved to another organisation (error says which)."},
		},
		"required": []string{"error", "code"},
	}
	// The schema above is written by hand for its enum and its words; it
	// names every field of ErrorBody.
	props := g.comps["ErrorBody"].(map[string]any)["properties"].(map[string]any)
	et := reflect.TypeFor[ErrorBody]()
	if len(props) != et.NumField() {
		return nil, fmt.Errorf("the ErrorBody schema has %d properties, the type %d fields", len(props), et.NumField())
	}
	for i := range et.NumField() {
		name, _, _ := strings.Cut(et.Field(i).Tag.Get("json"), ",")
		if _, ok := props[name]; !ok {
			return nil, fmt.Errorf("the ErrorBody schema has no %q", name)
		}
	}
	paths := map[string]map[string]any{}
	opIDs := map[string]string{}
	for _, rt := range routeTable {
		d := rt.doc
		method, path, _ := strings.Cut(rt.pattern, " ")
		op := map[string]any{
			"summary":            d.Summary,
			"operationId":        operationID(rt),
			"tags":               []string{routeTag(path, rt.class)},
			"x-sheerglass-class": rt.class.String(),
			"x-sheerglass-check": accessName(rt.access),
		}
		if prev, dup := opIDs[op["operationId"].(string)]; dup {
			return nil, fmt.Errorf("operationId %s of %s is also %s's", op["operationId"], rt.pattern, prev)
		}
		opIDs[op["operationId"].(string)] = rt.pattern
		if ps := rt.access.permNames(); len(ps) > 0 {
			op["x-sheerglass-permissions"] = ps
		}
		if d.Note != "" {
			op["description"] = d.Note
		}
		if rt.access.kind == byNobody {
			op["security"] = []any{}
		}
		var params []any
		for _, m := range pathParam.FindAllStringSubmatch(path, -1) {
			params = append(params, map[string]any{"name": m[1], "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
		}
		for _, p := range d.Query {
			params = append(params, map[string]any{"name": p.Name, "in": "query", "description": p.Doc, "schema": map[string]any{"type": p.Type}})
		}
		if params != nil {
			op["parameters"] = params
		}
		switch {
		case d.In != nil:
			op["requestBody"] = map[string]any{"required": method != http.MethodDelete,
				"content": map[string]any{"application/json": map[string]any{"schema": g.schema(reflect.TypeOf(d.In))}}}
		case d.RawIn != "":
			op["requestBody"] = map[string]any{"required": false,
				"content": map[string]any{d.RawIn: map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}}
		}
		responses := map[string]any{
			"default": map[string]any{"description": "An error.",
				"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/ErrorBody"}}}},
		}
		ok := map[string]any{"description": "Done."}
		switch {
		case len(d.Out) == 1:
			ok["content"] = map[string]any{"application/json": map[string]any{"schema": g.schema(reflect.TypeOf(d.Out[0]))}}
		case len(d.Out) > 1:
			var alts []any
			for _, o := range d.Out {
				alts = append(alts, g.schema(reflect.TypeOf(o)))
			}
			ok["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": alts}}}
		case d.RawOut != "":
			ok["content"] = map[string]any{d.RawOut: map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}
		}
		responses[fmt.Sprint(d.status())] = ok
		for _, st := range d.Also {
			responses[fmt.Sprint(st)] = map[string]any{"description": http.StatusText(st) + "."}
		}
		op["responses"] = responses
		if paths[path] == nil {
			paths[path] = map[string]any{}
		}
		paths[path][strings.ToLower(method)] = op
	}
	if len(g.errs) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(g.errs, "\n"))
	}
	if docs.err != nil {
		return nil, docs.err
	}
	doc := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":   "SheerGlass API",
			"version": fmt.Sprint(APIVersion),
			"description": "The API of sheerglassd, generated from its route table. docs/api.md has the contract: " +
				"authentication, error codes, approvals, /v1/info and what may change within a version. " +
				"x-sheerglass-class says which listener serves a route (public, private, or node: the agents' protocol); " +
				"x-sheerglass-check and x-sheerglass-permissions say what a token needs.",
		},
		"security": []any{map[string]any{"bearer": []string{}}},
		"paths":    paths,
		"components": map[string]any{
			"securitySchemes": map[string]any{"bearer": map[string]any{"type": "http", "scheme": "bearer",
				"description": "An API token, a sign-in token, an agent's token or a node's token."}},
			"schemas": g.comps,
		},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var pathParam = regexp.MustCompile(`\{(\w+)\}`)

// operationID is the route's service method (route.method), or its
// handler's name for a route that has none (the node protocol, sign-in).
func operationID(rt route) string {
	if rt.method != "" {
		return rt.method
	}
	return strings.TrimPrefix(routeHandlerName(rt.h), "handle")
}

// routeTag groups a route by its first path segment; the node protocol is
// a group of its own.
func routeTag(path string, c Class) string {
	if c == ClassNode {
		return "node protocol"
	}
	seg, _, _ := strings.Cut(strings.TrimPrefix(path, "/v1/"), "/")
	return seg
}

// accessName says who a route admits, in the words of x-sheerglass-check.
func accessName(a access) string {
	switch a.kind {
	case byNode:
		return "node"
	case byNobody:
		return "none"
	case byAccount:
		return "account"
	case byOperator:
		return "operator"
	}
	return a.check.String()
}

// typeDocs reads the doc comments of the wire types and their fields, by
// "pkgpath.Type" and "pkgpath.Type.Field", parsing each package of this
// module once.
type typeDocs struct {
	docs   map[string]string
	parsed map[string]bool
	err    error
}

func newTypeDocs() *typeDocs {
	return &typeDocs{docs: map[string]string{}, parsed: map[string]bool{}}
}

// of is the doc comment of key ("pkgpath.Type" or "pkgpath.Type.Field").
func (td *typeDocs) of(pkgPath, key string) string {
	if td == nil {
		return ""
	}
	if !td.parsed[pkgPath] {
		td.parsed[pkgPath] = true
		if rel, ok := strings.CutPrefix(pkgPath, modulePath+"/"); ok {
			if err := td.parse(pkgPath, filepath.Join("../..", rel)); err != nil && td.err == nil {
				td.err = err
			}
		}
	}
	return td.docs[pkgPath+"."+key]
}

func (td *typeDocs) parse(pkgPath, dir string) error {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, parser.ParseComments)
	if err != nil {
		return err
	}
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, d := range f.Decls {
				gd, ok := d.(*ast.GenDecl)
				if !ok || gd.Tok != token.TYPE {
					continue
				}
				for _, s := range gd.Specs {
					ts := s.(*ast.TypeSpec)
					key := pkgPath + "." + ts.Name.Name
					doc := ts.Doc
					if doc == nil && len(gd.Specs) == 1 {
						doc = gd.Doc
					}
					td.docs[key] = cleanDoc(doc.Text())
					st, ok := ts.Type.(*ast.StructType)
					if !ok {
						continue
					}
					for _, fl := range st.Fields.List {
						text := fl.Doc.Text()
						if text == "" {
							text = fl.Comment.Text()
						}
						for _, n := range fl.Names {
							td.docs[key+"."+n.Name] = cleanDoc(text)
						}
					}
				}
			}
		}
	}
	return nil
}

// cleanDoc joins a comment's lines into one paragraph per blank line.
func cleanDoc(s string) string {
	var paras []string
	for _, p := range strings.Split(strings.TrimSpace(s), "\n\n") {
		paras = append(paras, strings.Join(strings.Fields(p), " "))
	}
	return strings.TrimSpace(strings.Join(paras, "\n\n"))
}

// schemaGen builds JSON Schemas (OpenAPI 3.1) for Go types as
// encoding/json writes them. A named struct becomes a component.
type schemaGen struct {
	docs  *typeDocs
	comps map[string]any
	names map[reflect.Type]string
	errs  []string
}

func newSchemaGen(docs *typeDocs) *schemaGen {
	return &schemaGen{docs: docs, comps: map[string]any{}, names: map[reflect.Type]string{}}
}

// wireAs are types with their own MarshalJSON, described as the type
// they write.
var wireAs = map[reflect.Type]reflect.Type{
	reflect.TypeFor[TokenRequest]():     reflect.TypeFor[tokenRequestWire](),
	reflect.TypeFor[telemetry.Values](): reflect.TypeFor[[]*float64](),
}

var (
	marshalerType     = reflect.TypeFor[json.Marshaler]()
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
)

func implements(t, iface reflect.Type) bool {
	return t.Implements(iface) || reflect.PointerTo(t).Implements(iface)
}

// componentName is a named type's schema name: api's types by their own
// name, another package's as pkg.Name.
func componentName(t reflect.Type) string {
	name := t.Name()
	if i := strings.IndexByte(name, '['); i >= 0 {
		name = name[:i]
	}
	if t.PkgPath() == apiPkgPath {
		return name
	}
	return filepath.Base(t.PkgPath()) + "." + name
}

func (g *schemaGen) schema(t reflect.Type) map[string]any {
	if t.Kind() == reflect.Pointer {
		return g.schema(t.Elem())
	}
	if w, ok := wireAs[t]; ok {
		s := g.schema(w)
		if t.Name() != "" {
			s = withDesc(s, g.docs.of(t.PkgPath(), t.Name()))
		}
		return s
	}
	switch t {
	case reflect.TypeFor[time.Time]():
		return map[string]any{"type": "string", "format": "date-time"}
	case reflect.TypeFor[time.Duration]():
		return map[string]any{"type": "integer", "description": "A duration in nanoseconds."}
	case reflect.TypeFor[json.RawMessage]():
		return map[string]any{}
	}
	if implements(t, marshalerType) {
		g.errs = append(g.errs, fmt.Sprintf("%s has its own MarshalJSON: add it to wireAs with the type it writes", t))
		return map[string]any{}
	}
	if t.Kind() != reflect.Pointer && implements(t, textMarshalerType) {
		return map[string]any{"type": "string"}
	}
	switch t.Kind() {
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Interface:
		return map[string]any{}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return map[string]any{"type": "string", "format": "byte"}
		}
		return map[string]any{"type": "array", "items": g.schema(t.Elem())}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": g.schema(t.Elem())}
	case reflect.Struct:
		if t.Name() == "" {
			return g.object(t)
		}
		name := componentName(t)
		if other, ok := g.names[t]; ok {
			return ref(other)
		}
		for ot, on := range g.names {
			if on == name && ot != t {
				g.errs = append(g.errs, fmt.Sprintf("%s and %s share the schema name %s", t, ot, name))
			}
		}
		g.names[t] = name
		g.comps[name] = map[string]any{} // a placeholder, for recursive types
		obj := g.object(t)
		if d := g.docs.of(t.PkgPath(), t.Name()); d != "" {
			obj["description"] = d
		}
		g.comps[name] = obj
		return ref(name)
	}
	g.errs = append(g.errs, fmt.Sprintf("%s: no schema for kind %s", t, t.Kind()))
	return map[string]any{}
}

func ref(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }

// withDesc is s with a description; a $ref gets it beside it (3.1 allows
// that).
func withDesc(s map[string]any, d string) map[string]any {
	out := maps.Clone(s)
	if _, ok := out["description"]; !ok && d != "" {
		out["description"] = d
	}
	return out
}

// object is a struct's schema: its JSON fields, embedded structs' fields
// inlined as encoding/json does.
func (g *schemaGen) object(t reflect.Type) map[string]any {
	props := map[string]any{}
	g.fields(t, props)
	return map[string]any{"type": "object", "properties": props}
}

func (g *schemaGen) fields(t reflect.Type, props map[string]any) {
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				g.fields(ft, props)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		s := g.schema(f.Type)
		if slices.Contains(strings.Split(opts, ","), "string") {
			s = map[string]any{"type": "string"}
		}
		if t.Name() != "" {
			s = withDesc(s, g.docs.of(t.PkgPath(), t.Name()+"."+f.Name))
		}
		props[name] = s
	}
}

// filled is a value of t with every field, element and key set, so that
// encoding/json writes every property (depth bounds recursive types).
func filled(t reflect.Type, depth int) reflect.Value {
	v := reflect.New(t).Elem()
	if depth > 6 {
		return v
	}
	switch t.Kind() {
	case reflect.Pointer:
		v.Set(filled(t.Elem(), depth+1).Addr())
	case reflect.Struct:
		if t == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(time.Unix(1, 0).UTC()))
			break
		}
		for i := range t.NumField() {
			if f := t.Field(i); f.IsExported() {
				v.Field(i).Set(filled(f.Type, depth+1))
			}
		}
	case reflect.Slice:
		if t.Elem().Kind() != reflect.Uint8 && t != reflect.TypeFor[json.RawMessage]() {
			s := reflect.MakeSlice(t, 1, 1)
			s.Index(0).Set(filled(t.Elem(), depth+1))
			v.Set(s)
		}
	case reflect.Map:
		m := reflect.MakeMap(t)
		k := reflect.New(t.Key()).Elem()
		if k.Kind() == reflect.String {
			k.SetString("k")
		}
		m.SetMapIndex(k, filled(t.Elem(), depth+1))
		v.Set(m)
	case reflect.String:
		v.SetString("s")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1)
	}
	return v
}

// checkAgainst fails when JSON value v has an object key its schema s
// does not list.
func checkAgainst(t *testing.T, g *schemaGen, at string, s any, v any) {
	t.Helper()
	sm, _ := s.(map[string]any)
	if r, ok := sm["$ref"].(string); ok {
		name := strings.TrimPrefix(r, "#/components/schemas/")
		checkAgainst(t, g, name, g.comps[name], v)
		return
	}
	switch v := v.(type) {
	case map[string]any:
		if props, ok := sm["properties"].(map[string]any); ok {
			for k, sub := range v {
				ps, ok := props[k]
				if !ok {
					t.Errorf("%s: JSON key %q is not in its schema", at, k)
					continue
				}
				checkAgainst(t, g, at+"."+k, ps, sub)
			}
		} else if ap, ok := sm["additionalProperties"]; ok {
			for k, sub := range v {
				checkAgainst(t, g, at+"["+k+"]", ap, sub)
			}
		} else if sm["type"] != nil {
			t.Errorf("%s: an object where the schema says %v", at, sm["type"])
		}
	case []any:
		if items, ok := sm["items"]; ok {
			for _, e := range v {
				checkAgainst(t, g, at+"[]", items, e)
			}
		} else if sm["type"] != nil && sm["type"] != "array" {
			t.Errorf("%s: an array where the schema says %v", at, sm["type"])
		}
	}
}
