package api

import (
	"go/ast"
	"go/types"
	"slices"
	"strings"
	"testing"
)

// bodyReaders are the functions of this package that may touch a request's
// body other than through readJSON (an *http.Request's Body) or decodeBody
// and readHeld (a HeldRequest's, as a handler will read it), each with what
// it does with it. Every other handler decodes a body with readJSON, which
// reads it once, with jsonin.Decode: a check and the store then read the
// same value.
var bodyReaders = map[string]string{
	"readJSON":             "the decoder: jsonin.Decode, once",
	"decodeBody":           "an agent's body, as readJSON reads it",
	"readHeld":             "an agent's body, as readJSON reads it",
	"holdGate":             "keeps an agent's body for the rules and readJSON; refuses a key it repeats (jsonin.RepeatedKey)",
	"canonicalRequest":     "shows and hashes a held body, which holdGate checked for repeated keys",
	"fillRule":             "says only whether a body was sent",
	"handleSecretFill":     "says only whether a body was sent",
	"handleCopyAnswer":     "a volume's file, streamed, never decoded",
	"handleLogsAnswer":     "a container's log, streamed, never decoded",
	"handleRunOutputChunk": "a run's output, kept as bytes, never decoded",
	"oauthForm":            "an OAuth form (url-encoded), bounded",
	"register":             "an OAuth client's metadata (RFC 7591: fields this server doesn't know are allowed), a repeated key refused (jsonin.Check)",
	"RoundTrip":            "a request this server sends",
	"guard":                "reads a person's body whole, bounded, and puts it back for readJSON, to judge the request again once it is in",
	"hasBody":              "says only whether a body comes",
	"bufferBody":           "reads a person's body whole, bounded by MaxBody, and puts it back for readJSON",
	"boundBody":            "sets the body's read deadline and wraps it, reading nothing itself",
}

// Every request body this package reads as JSON is decoded by readJSON (or,
// for an agent's held request, decodeBody and readHeld): one decoder, which
// refuses for a person what it refuses for an agent.
func TestBodiesDecodedOnlyByReadJSON(t *testing.T) {
	p := mustCheckAPI(t, "")
	found := bodyReadersIn(p)
	for _, fn := range found {
		if _, ok := bodyReaders[fn]; !ok {
			t.Errorf("%s reads a request's body: decode it with readJSON, or list it in bodyReaders with what it does", fn)
		}
	}
	for fn := range bodyReaders {
		if !slices.Contains(found, fn) {
			t.Errorf("bodyReaders lists %s, which reads no body: take it out", fn)
		}
	}
	// A planted handler that decodes a body itself is found.
	planted := mustCheckAPI(t, `package api

import (
	"encoding/json"
	"net/http"
)

func plantedHandler(w http.ResponseWriter, r *http.Request) {
	var v map[string]any
	_ = json.NewDecoder(r.Body).Decode(&v)
}

func plantedRule(req HeldRequest) {
	var v map[string]any
	_ = json.Unmarshal(req.Body, &v)
}
`)
	got := bodyReadersIn(planted)
	for _, fn := range []string{"plantedHandler", "plantedRule"} {
		if !slices.Contains(got, fn) {
			t.Errorf("the guard misses %s", fn)
		}
	}
}

// bodyReadersIn lists the functions (by name; a method by its own name) of
// p, out of the client's files, that name the Body of an *http.Request or
// of a HeldRequest.
func bodyReadersIn(p *typedAPI) []string {
	held := p.pkg.Scope().Lookup("HeldRequest").Type()
	var found []string
	for _, f := range p.files {
		if strings.HasPrefix(p.file(f), "client") {
			continue // the client reads answers, and sends bodies
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Body" {
					return true
				}
				t := p.info.TypeOf(sel.X)
				if t == nil {
					return true
				}
				if ptr, ok := t.Underlying().(*types.Pointer); ok {
					t = ptr.Elem()
				}
				named, ok := types.Unalias(t).(*types.Named)
				if !ok {
					return true
				}
				obj := named.Obj()
				isRequest := obj.Pkg() != nil && obj.Pkg().Path() == "net/http" && obj.Name() == "Request"
				if (isRequest || types.Identical(named, held)) && !slices.Contains(found, fd.Name.Name) {
					found = append(found, fd.Name.Name)
				}
				return true
			})
		}
	}
	slices.Sort(found)
	return found
}
