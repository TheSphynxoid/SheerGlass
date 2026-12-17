package ui

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// onService reports whether x is the UI's service (u.svc): a selector on
// it is a service call or method value.
func onService(x ast.Expr) bool {
	sel, ok := x.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "svc"
}

// getPageAs is getPage with the session acting as a.
func getPageAs(t *testing.T, f *secretsFixture, a api.Actor, path string) string {
	t.Helper()
	old := f.ui.actorOf
	f.ui.actorOf = func(context.Context, session.Session) (api.Actor, error) { return a, nil }
	defer func() { f.ui.actorOf = old }()
	return getPage(t, f, path)
}

// gates are the gate types (gates.go): each one's constructor, the only
// place that makes one, and what its constructor admits the actor for.
var gates = []struct {
	typ, ctor string
	kind      api.CheckKind
	perms     authz.Set
}{
	{"orgReader", "orgReads", api.CheckOrg, orgReadNeeds},
	{"appReader", "appReads", api.CheckApp, appReadNeeds},
	{"memberReader", "memberReads", api.CheckMember, 0},
	{"boxReader", "boxReads", api.CheckOperator, 0},
	{"appLogReader", "appLogReads", api.CheckApp, appLogNeeds},
}

// funcRecv is fd's receiver type name, "" for a package function.
func funcRecv(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return "?"
}

// Every service method a gate's methods reach is covered by what its
// constructor admits (uiCovers, as a route of the gate's kind and
// permissions); and a route's own reach does not follow a gate's
// methods (they are checked here instead). Only the constructor makes a
// gate: TestGatesOnlyFromTheirConstructors.
func TestGatedReadsStayInTheirGate(t *testing.T) {
	files := parsePackage(t, ".")
	recvs := []string{"UI"}
	for _, g := range gates {
		recvs = append(recvs, g.typ)
	}
	ix := astcheck.NewIndex(files, recvs...)
	ix.HitOn = onService
	names := slices.Sorted(maps.Keys(api.MethodPerms))
	routeIx := uiIndex(t)
	for _, g := range gates {
		methods := 0
		for _, f := range files {
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok {
					continue
				}
				if funcRecv(fd) == g.typ {
					methods++
					key := g.typ + "." + fd.Name.Name
					reached := ix.ReachesAll(key, names)
					for _, m := range slices.Sorted(maps.Keys(reached)) {
						if c := api.MethodPerms[m]; !uiCovers(g.kind, g.perms, false, c) {
							t.Errorf("%s (%v %v) reaches (*api.Service).%s, which needs %v %q, through %s",
								key, g.kind, g.perms.Names(), m, c.Kind, c.Perm, strings.Join(reached[m], " → "))
						}
					}
				}
			}
		}
		if methods == 0 {
			t.Errorf("gate %s has no methods", g.typ)
		}
	}
	// Not blind: the gate's index sees the node read, the route's does not.
	if _, ok := ix.ReachesAll("orgReader.nodeName", names)["Nodes"]; !ok {
		t.Error("orgReader.nodeName does not reach Nodes")
	}
	if _, ok := routeIx.ReachesAll("UI.shell", names)["Nodes"]; ok {
		t.Error("the shell reaches Nodes outside a gate")
	}
}

// The gates' constructors admit what the static check assumes: an
// organisation reader (and an operator's session of no organisation) gets
// an orgReader, a member bound to one app does not; an appReader is had
// for an app the actor reads, and an app it does not reach is refused as
// an unknown one is.
func TestGateConstructorsAdmit(t *testing.T) {
	// What the gates need is what every role holds: the viewer's permissions,
	// and of them on an app only those an app binding gives.
	viewer, _ := authz.BuiltinRole(api.RoleViewer)
	if orgReadNeeds != viewer {
		t.Errorf("orgReadNeeds = %v, want the viewer's %v", orgReadNeeds.Names(), viewer.Names())
	}
	for _, p := range authz.All() {
		if appReadNeeds.Has(p) && (p.OrgOnly() || !viewer.Has(p)) {
			t.Errorf("appReadNeeds has %s, which a viewer on an app does not hold", p)
		}
		if viewer.Has(p) && !p.OrgOnly() && !appReadNeeds.Has(p) {
			t.Errorf("appReadNeeds lacks %s", p)
		}
	}
	f := newSecretsFixture(t)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceUI)
	if _, ok := f.ui.orgReads(owner); !ok {
		t.Error("the owner has no orgReader")
	}
	if _, ok := f.ui.orgReads(api.Actor{Name: "op", Operator: true, Source: api.SourceUI}); !ok {
		t.Error("an operator of no organisation has no orgReader")
	}
	if _, ok := f.ui.boxReads(api.Actor{Name: "op", Operator: true, Source: api.SourceUI}); !ok {
		t.Error("an operator has no boxReader")
	}
	viewing := owner
	viewing.Operator = false
	if _, ok := f.ui.boxReads(viewing); ok {
		t.Error("an owner who is no operator has a boxReader")
	}
	if _, ok := f.ui.orgReads(api.Actor{Name: "nobody", Org: fixtureOrg, Source: api.SourceUI}); ok {
		t.Error("an actor with no binding has an orgReader")
	}
	var galerie string
	apps, err := allApps(f.st, fixtureOrg).Apps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range apps {
		if a.Name == "galerie" {
			galerie = a.ID
		}
	}
	for _, role := range []api.Role{api.RoleViewer, api.RoleDeployer, api.RoleAdmin, api.RoleOwner} {
		acc := f.account(t, "m-"+string(role), api.RoleViewer)
		scoped := api.Actor{Org: fixtureOrg, Name: acc.Name, Account: acc.ID, Source: api.SourceUI, Access: authz.Principal{Org: fixtureOrg, Account: acc.ID,
			Bindings: []authz.Binding{{Role: role, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: galerie}}}}}
		if _, ok := f.ui.orgReads(scoped); ok {
			t.Errorf("an app-scoped %s has an orgReader", role)
		}
		if _, err := f.ui.appReads(ctx, scoped, "galerie"); err != nil {
			t.Errorf("an app-scoped %s is refused an appReader of its app: %v", role, err)
		}
		_, err := f.ui.appReads(ctx, scoped, "nosuchapp")
		if code, msg := api.ErrorStatus(err); code != http.StatusNotFound || !strings.Contains(msg, `app "nosuchapp" not found`) {
			t.Errorf("an app-scoped %s's appReader of an unknown app = %d %q, want 404 not found", role, code, msg)
		}
		org := scoped
		org.Access.Bindings = []authz.Binding{{Role: role, Scope: authz.BindingScope{Kind: authz.ScopeOrg}}}
		if _, ok := f.ui.orgReads(org); !ok {
			t.Errorf("an organisation %s has no orgReader", role)
		}
	}
}

// With onService, a field read named like a service method is no hit; a
// call and a method value on u.svc are, through a helper too.
func TestHitOnTellsFieldsFromCalls(t *testing.T) {
	src := `package p
type UI struct{ svc *S }
func (u *UI) field(v V) string { return v.App + v.Apps[0] }
func (u *UI) call() { u.svc.App(1) }
func (u *UI) value() { f := u.svc.Apps; _ = f }
func (u *UI) helper() { u.call() }
`
	f, err := parser.ParseFile(token.NewFileSet(), "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	ix := astcheck.NewIndex([]*ast.File{f}, "UI")
	ix.HitOn = onService
	for _, c := range []struct {
		fn, want string
	}{{"UI.field", ""}, {"UI.call", "App"}, {"UI.value", "Apps"}, {"UI.helper", "App"}} {
		if hit, _ := ix.Reaches(c.fn, []string{"App", "Apps"}); hit != c.want {
			t.Errorf("%s reaches %q, want %q", c.fn, hit, c.want)
		}
	}
}
