package api

import (
	"go/ast"
	"go/constant"
	"go/types"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/identity"
)

// TestFixedActorsReserved: no account can take the name of an actor the
// audit log writes itself (the box, anonymous steps, the system, the
// owner), or its entries could not be told apart. A new fixed actor in this
// package fails here until it is reserved: a constant string given as an
// Actor's Name or as the Actor field of an entry (keyed, positional or
// assigned), or a constant named actor....
func TestFixedActorsReserved(t *testing.T) {
	for _, n := range []string{"box", "anonymous", "system", "owner"} {
		if err := checkAccountName(n); err == nil {
			t.Errorf("the account name %q can be registered", n)
		}
	}
	const planted = `package api
import "github.com/TheSphynxoid/sheerglass/internal/audit"
const plantedConst = "plantedconst"
const actorPlanted = "plantedunused"
func plantedA() Actor { return Actor{Org: "o", Name: "plantedname"} }
func plantedB(a Actor) Actor { a.Name = "plantedset"; return a }
func plantedC() audit.Entry { return audit.Entry{Actor: "plantedentry"} }
func plantedD() Actor { return Actor{Name: plantedConst} }
func plantedOK(n string) Actor { return Actor{Name: n} }
`
	p := mustCheckAPI(t, planted)
	got := fixedActors(t, p)
	for _, want := range []string{"plantedconst", "plantedunused", "plantedname", "plantedset", "plantedentry"} {
		if _, ok := got[want]; !ok {
			t.Errorf("the planted fixed actor %q is not seen", want)
		}
	}
	for name, at := range got {
		if strings.HasPrefix(name, "planted") {
			continue
		}
		// A name no account can take (node:<id>) needs no entry.
		if identity.ValidSlug(name) && !slices.Contains(reservedNames, name) {
			t.Errorf("%s: the fixed actor %q is not in reservedNames", at, name)
		}
	}
	if _, ok := got[ActorSystem]; !ok {
		t.Errorf("the fixed actor %q is not seen: the guard looks in the wrong place", ActorSystem)
	}
}

// fixedActors maps every constant actor name of p to where it is first
// given.
func fixedActors(t *testing.T, p *typedAPI) map[string]string {
	t.Helper()
	actorType := p.pkg.Scope().Lookup("Actor").Type()
	nameField, _, _ := types.LookupFieldOrMethod(actorType, false, p.pkg, "Name")
	if nameField == nil {
		t.Fatal("Actor has no field Name: the guard looks for the wrong one")
	}
	// isActorField reports whether field holds an actor's name: Actor.Name,
	// or a string field called Actor (audit.Entry's, and any like it).
	isActorField := func(field types.Object) bool {
		if field == nil {
			return false
		}
		if field == nameField {
			return true
		}
		b, ok := field.Type().Underlying().(*types.Basic)
		return field.Name() == "Actor" && ok && b.Info()&types.IsString != 0
	}
	found := map[string]string{}
	give := func(e ast.Expr) {
		if v := p.info.Types[e].Value; v != nil && v.Kind() == constant.String {
			if _, ok := found[constant.StringVal(v)]; !ok {
				found[constant.StringVal(v)] = p.at(e)
			}
		}
	}
	for _, f := range p.files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CompositeLit:
				st, ok := types.Unalias(p.info.TypeOf(n)).Underlying().(*types.Struct)
				if !ok {
					return true
				}
				for i, e := range n.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok && isActorField(p.info.Uses[id]) {
							give(kv.Value)
						}
					} else if i < st.NumFields() && isActorField(st.Field(i)) {
						give(e)
					}
				}
			case *ast.AssignStmt:
				for i, l := range n.Lhs {
					if sel, ok := l.(*ast.SelectorExpr); ok && i < len(n.Rhs) && len(n.Lhs) == len(n.Rhs) && isActorField(p.info.Uses[sel.Sel]) {
						give(n.Rhs[i])
					}
				}
			case *ast.ValueSpec:
				for i, id := range n.Names {
					lower := strings.ToLower(id.Name)
					if strings.HasPrefix(lower, "actor") && i < len(n.Values) {
						if _, ok := p.info.Defs[id].(*types.Const); ok {
							give(n.Values[i])
						}
					}
				}
			}
			return true
		})
	}
	return found
}
