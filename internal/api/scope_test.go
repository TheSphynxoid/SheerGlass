package api

import (
	"context"
	"go/ast"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Every function that reaches systemScope (a call or a method value; a
// closure counts as the function holding it) is a key of
// systemScopeCallers with a reason, and every key reaches it: the list of
// what acts on every app of an organisation stays exact.
func TestSystemScopeCallersListed(t *testing.T) {
	files, err := astcheck.ParseDir(".")
	if err != nil {
		t.Fatal(err)
	}
	callers := map[string]bool{}
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			key := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				tp := fd.Recv.List[0].Type
				if st, ok := tp.(*ast.StarExpr); ok {
					tp = st.X
				}
				if id, ok := tp.(*ast.Ident); ok {
					key = id.Name + "." + key
				}
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "systemScope" {
					callers[key] = true
				}
				return true
			})
		}
	}
	if len(callers) == 0 {
		t.Fatal("found no caller of systemScope; the parse is broken")
	}
	var unlisted []string
	for c := range callers {
		if _, ok := systemScopeCallers[c]; !ok {
			unlisted = append(unlisted, c)
		}
	}
	sort.Strings(unlisted)
	for _, c := range unlisted {
		t.Errorf("%s calls systemScope but is not in systemScopeCallers (give the reason, or take the caller's scope)", c)
	}
	for c, reason := range systemScopeCallers {
		if !callers[c] {
			t.Errorf("systemScopeCallers lists %s, which no longer calls systemScope: remove it", c)
		}
		if strings.TrimSpace(reason) == "" {
			t.Errorf("systemScopeCallers %s has no reason", c)
		}
	}
}

// Review Focus 4: a new app's first write by an organisation-scope
// principal (a deploy, a secret or an override set before any deploy)
// makes its apps row in the same write, so the app is in every scoped list
// from then on.
func TestFirstWriteCreatesAppRow(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	deployer := memberActor(t, f.st, org, "dep", RoleDeployer)
	admin := memberActor(t, f.st, org, "adm", RoleAdmin)
	every := f.st.For(store.NewScope(org, store.AppSet{All: true}))
	listed := func(app string) bool {
		t.Helper()
		as, err := every.Apps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(as, func(a store.App) bool { return a.Name == app })
	}

	// A deployer may not give an app secret references (that needs
	// secrets.read), so newapp's spec names none.
	newSpec := strings.Replace(galerieSpec(t), "name: galerie", "name: newapp", 1)
	newSpec = strings.Replace(newSpec, "    secrets: [SESSION_SECRET]\n", "", 1)
	if _, err := svc.Deploy(ctx, deployer, "newapp", DeployRequest{Spec: newSpec, Images: galerieImages}); err != nil {
		t.Fatal(err)
	}
	if !listed("newapp") {
		t.Error("deploy: newapp has no apps row")
	}

	if _, err := svc.SetSecret(ctx, admin, "secretapp", "SESSION_SECRET", "s3cret-value"); err != nil {
		t.Fatal(err)
	}
	if !listed("secretapp") {
		t.Error("secret set before any deploy: secretapp has no apps row")
	}

	if err := svc.SetEnv(ctx, deployer, "envapp", "api.LOG_LEVEL", "debug"); err != nil {
		t.Fatal(err)
	}
	if !listed("envapp") {
		t.Error("override set before any deploy: envapp has no apps row")
	}
}

// allApps is a test's handle on every app of org.
func allApps(st *store.Store, org string) *store.Scoped {
	return st.For(store.NewScope(org, store.AppSet{All: true}))
}
