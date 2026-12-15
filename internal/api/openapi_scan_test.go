package api

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"
)

// handlerFacts is what a handler's source says about its wire shape: the
// type it decodes the request body into, the query parameters it reads,
// the types it answers with (where they can be told from the source), the
// statuses it answers with and the content types it sets.
type handlerFacts struct {
	in       []string
	query    []string
	outs     []string
	statuses []string
	ctypes   []string
	calls    []string // writer-taking functions it calls (funcKey)
}

// scanHandlers reads every *Server method's facts. Types are written as in
// the source, without the package's own name.
func scanHandlers(files []*ast.File) map[string]*handlerFacts {
	consts := map[string]string{}
	results := map[string]string{} // funcKey -> first result type
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				if d.Tok != token.CONST {
					continue
				}
				for _, s := range d.Specs {
					vs := s.(*ast.ValueSpec)
					for i, n := range vs.Names {
						if i < len(vs.Values) {
							if bl, ok := vs.Values[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
								consts[n.Name], _ = strconv.Unquote(bl.Value)
							}
						}
					}
				}
			case *ast.FuncDecl:
				if d.Type.Results != nil && len(d.Type.Results.List) > 0 {
					results[funcKey(d)] = types.ExprString(d.Type.Results.List[0].Type)
				}
			}
		}
	}
	own := map[string]*handlerFacts{}
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || !takesWriter(fd) {
				continue
			}
			own[funcKey(fd)] = scanHandler(fd, consts, results)
		}
	}
	// A handler's facts include those of the writer-taking functions it
	// calls (answerSignIn, readSecretBody, writeOnce...), transitively.
	out := map[string]*handlerFacts{}
	var merged func(key string, seen map[string]bool) *handlerFacts
	merged = func(key string, seen map[string]bool) *handlerFacts {
		hf := own[key]
		if hf == nil || seen[key] {
			return &handlerFacts{}
		}
		seen[key] = true
		all := &handlerFacts{}
		for _, list := range [][2]*[]string{{&all.in, &hf.in}, {&all.query, &hf.query}, {&all.outs, &hf.outs}, {&all.statuses, &hf.statuses}, {&all.ctypes, &hf.ctypes}} {
			*list[0] = append(*list[0], *list[1]...)
		}
		for _, c := range hf.calls {
			if answerHelpers[c] {
				continue
			}
			sub := merged(c, seen)
			for _, list := range [][2]*[]string{{&all.in, &sub.in}, {&all.query, &sub.query}, {&all.outs, &sub.outs}, {&all.statuses, &sub.statuses}, {&all.ctypes, &sub.ctypes}} {
				for _, v := range *list[1] {
					if !slices.Contains(*list[0], v) {
						*list[0] = append(*list[0], v)
					}
				}
			}
		}
		return all
	}
	for key := range own {
		if name, ok := strings.CutPrefix(key, "Server."); ok {
			out[name] = merged(key, map[string]bool{})
		}
	}
	return out
}

// funcKey names a function ("readJSON") or a method ("Server.handleInfo").
func funcKey(fd *ast.FuncDecl) string {
	if r := serverRecv(fd); r != "" {
		return r + "." + fd.Name.Name
	}
	return fd.Name.Name
}

// takesWriter reports whether fd has an http.ResponseWriter parameter:
// whether it may answer a request.
func takesWriter(fd *ast.FuncDecl) bool {
	for _, f := range fd.Type.Params.List {
		if types.ExprString(f.Type) == "http.ResponseWriter" {
			return true
		}
	}
	return false
}

// answerHelpers write any answer they are given (or an error): their own
// facts say nothing of a route's shape, so a handler does not take them.
// answerCI writes a CI deploy's refusals, the held deploy's 403 among them.
var answerHelpers = map[string]bool{
	"writeJSON": true, "writeOnce": true, "writeError": true, "writeErrorCode": true,
	"serviceError": true, "internalError": true, "unknownRoute": true, "readJSON": true,
	"readCIJSON": true, "answerCI": true,
}

// queryHelpers are the functions that read a query parameter named by an
// argument (its index), not by a literal of their own.
var queryHelpers = map[string]int{"boolParam": 2}

func scanHandler(fd *ast.FuncDecl, consts, results map[string]string) *handlerFacts {
	hf := &handlerFacts{}
	vars := map[string]string{}  // local name -> declared or inferred type
	queries := map[string]bool{} // locals holding r.URL.Query()
	isQuery := func(e ast.Expr) bool {
		if id, ok := e.(*ast.Ident); ok {
			return queries[id.Name]
		}
		c, ok := e.(*ast.CallExpr)
		if !ok {
			return false
		}
		sel, ok := c.Fun.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "Query" && types.ExprString(sel.X) == "r.URL"
	}
	typeOf := func(e ast.Expr) string {
		switch e := e.(type) {
		case *ast.Ident:
			return vars[e.Name]
		case *ast.CompositeLit:
			return types.ExprString(e.Type)
		case *ast.UnaryExpr:
			if cl, ok := e.X.(*ast.CompositeLit); ok && e.Op == token.AND {
				return types.ExprString(cl.Type)
			}
		}
		return ""
	}
	add := func(list *[]string, s string) {
		if s != "" && !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			if n.Type != nil {
				for _, id := range n.Names {
					vars[id.Name] = types.ExprString(n.Type)
				}
			}
		case *ast.AssignStmt:
			if len(n.Rhs) == 1 {
				if isQuery(n.Rhs[0]) && len(n.Lhs) == 1 {
					if id, ok := n.Lhs[0].(*ast.Ident); ok {
						queries[id.Name] = true
					}
				}
				if c, ok := n.Rhs[0].(*ast.CallExpr); ok {
					t, ok := "", false
					switch fn := c.Fun.(type) {
					case *ast.SelectorExpr:
						if x := types.ExprString(fn.X); x == "s" || x == "s.Service" {
							if t, ok = results["Server."+fn.Sel.Name]; !ok {
								t, ok = results["Service."+fn.Sel.Name]
							}
						}
					case *ast.Ident:
						t, ok = results[fn.Name]
					}
					if ok && len(n.Lhs) > 0 {
						if id, ok := n.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
							vars[id.Name] = t
						}
					}
				}
				if len(n.Lhs) == 1 {
					if id, ok := n.Lhs[0].(*ast.Ident); ok && n.Tok == token.DEFINE {
						if t := typeOf(n.Rhs[0]); t != "" {
							vars[id.Name] = t
						}
					}
				}
			}
		case *ast.CallExpr:
			name := ""
			switch fn := n.Fun.(type) {
			case *ast.Ident:
				name = fn.Name
				if passesWriter(n) {
					add(&hf.calls, fn.Name)
				}
				if i, ok := queryHelpers[fn.Name]; ok && i < len(n.Args) {
					if a, ok := n.Args[i].(*ast.BasicLit); ok {
						v, _ := strconv.Unquote(a.Value)
						add(&hf.query, v)
					}
				}
			case *ast.SelectorExpr:
				name = fn.Sel.Name
				if types.ExprString(fn.X) == "s" && passesWriter(n) {
					add(&hf.calls, "Server."+fn.Sel.Name)
				}
				if name == "Get" && isQuery(fn.X) && len(n.Args) == 1 {
					switch a := n.Args[0].(type) {
					case *ast.BasicLit:
						v, _ := strconv.Unquote(a.Value)
						add(&hf.query, v)
					case *ast.Ident:
						add(&hf.query, consts[a.Name])
					}
				}
				if name == "Has" && isQuery(fn.X) && len(n.Args) == 1 {
					if a, ok := n.Args[0].(*ast.BasicLit); ok {
						v, _ := strconv.Unquote(a.Value)
						add(&hf.query, v)
					}
				}
				if name == "WriteHeader" && len(n.Args) == 1 {
					add(&hf.statuses, types.ExprString(n.Args[0]))
				}
				if name == "Set" && len(n.Args) == 2 {
					if bl, ok := n.Args[0].(*ast.BasicLit); ok && bl.Value == `"Content-Type"` {
						add(&hf.ctypes, types.ExprString(n.Args[1]))
					}
				}
			}
			switch name {
			case "readJSON", "readCIJSON":
				if len(n.Args) == 3 {
					if u, ok := n.Args[2].(*ast.UnaryExpr); ok {
						add(&hf.in, typeOf(u.X))
					}
				}
			case "writeOnce":
				add(&hf.statuses, "http.StatusOK")
				if len(n.Args) == 2 {
					t := typeOf(n.Args[1])
					if t == "" {
						t = "?" + types.ExprString(n.Args[1])
					}
					add(&hf.outs, t)
				}
			case "writeJSON":
				if len(n.Args) == 3 {
					add(&hf.statuses, types.ExprString(n.Args[1]))
					t := typeOf(n.Args[2])
					if t == "" {
						t = "?" + types.ExprString(n.Args[2])
					}
					add(&hf.outs, t)
				}
			}
		}
		return true
	})
	for i, o := range hf.outs {
		hf.outs[i] = strings.TrimPrefix(o, "*")
	}
	return hf
}

// serverRecv is the name of fd's receiver type, without a pointer.
func serverRecv(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if st, ok := t.(*ast.StarExpr); ok {
		t = st.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// passesWriter reports whether call c passes the handler's writer w on.
func passesWriter(c *ast.CallExpr) bool {
	for _, a := range c.Args {
		if id, ok := a.(*ast.Ident); ok && id.Name == "w" {
			return true
		}
	}
	return false
}
