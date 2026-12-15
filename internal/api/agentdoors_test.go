package api

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// agentPrincipalMakers are the only functions of internal/api that may
// set an agent's grant on a principal or an Actor.
var agentPrincipalMakers = map[string]bool{
	"Service.accessPrincipal": true,
	"principal.as":            true,
}

// agentFieldWrites lists, in the non-test Go files of dir, every composite
// literal of principal with grantID or of Actor with GrantID, and every
// assignment to a .grantID or .GrantID, outside agentPrincipalMakers.
func agentFieldWrites(t *testing.T, dir string) []string {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, func(fi os.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				key := ""
				if ok {
					key = fd.Name.Name
					if fd.Recv != nil && len(fd.Recv.List) > 0 {
						rt := fd.Recv.List[0].Type
						if st, ok := rt.(*ast.StarExpr); ok {
							rt = st.X
						}
						if id, ok := rt.(*ast.Ident); ok {
							key = id.Name + "." + key
						}
					}
				}
				if agentPrincipalMakers[key] {
					continue
				}
				where := key
				if where == "" {
					where = "package level"
				}
				ast.Inspect(d, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.CompositeLit:
						id, ok := n.Type.(*ast.Ident)
						if !ok || (id.Name != "principal" && id.Name != "Actor") {
							return true
						}
						field := map[string]string{"principal": "grantID", "Actor": "GrantID"}[id.Name]
						for _, el := range n.Elts {
							if kv, ok := el.(*ast.KeyValueExpr); ok {
								if k, ok := kv.Key.(*ast.Ident); ok && k.Name == field {
									out = append(out, fmt.Sprintf("%s: %s builds %s{%s}", fset.Position(n.Pos()), where, id.Name, field))
								}
							}
						}
					case *ast.AssignStmt:
						for _, l := range n.Lhs {
							if sel, ok := l.(*ast.SelectorExpr); ok && (sel.Sel.Name == "grantID" || sel.Sel.Name == "GrantID") {
								out = append(out, fmt.Sprintf("%s: %s assigns .%s", fset.Position(n.Pos()), where, sel.Sel.Name))
							}
						}
					}
					return true
				})
			}
		}
	}
	sort.Strings(out)
	return out
}

// An agent principal is made only from an agent access row: nothing in
// internal/api sets an agent's grant on a principal or an Actor except
// accessPrincipal and principal.as.
func TestAgentPrincipalOnlyFromAccess(t *testing.T) {
	for _, w := range agentFieldWrites(t, ".") {
		t.Error(w)
	}
	// The check catches a planted maker in a copy of the package.
	tmp := t.TempDir()
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmp, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	planted := "package api\n\nfunc forged() Actor { return Actor{GrantID: \"x\"} }\n\nfunc forged2(p *principal) { p.grantID = \"y\" }\n"
	if err := os.WriteFile(filepath.Join(tmp, "zz_planted.go"), []byte(planted), 0o644); err != nil {
		t.Fatal(err)
	}
	got := agentFieldWrites(t, tmp)
	if len(got) != 2 || !strings.Contains(got[0]+got[1], "forged builds Actor{GrantID}") || !strings.Contains(got[0]+got[1], "forged2 assigns .grantID") {
		t.Fatalf("planted makers not caught: %v", got)
	}
}

func TestAgentAuditCarriesLabelAndMode(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	dana := putMember(t, f.st, org, "dana", RoleAdmin, false)
	c := putAgent(t, f.st, org, dana.ID, []string{"deploy"}, time.Time{})
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE agent_access SET label='SheerGlass CLI' WHERE id=?`, c.GrantID); err != nil {
		t.Fatal(err)
	}
	if err := testClient(t, f.http.URL, c.Token).SetEnv(ctx, "plain", "web.WARN_DAYS", "45"); err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, e := range auditEntriesAll(t, f, org) {
		if e.Actor != "dana" || e.Source != audit.SourceOAuth {
			continue
		}
		seen = true
		if e.Data["agent_label"] != "SheerGlass CLI" || e.Data["mode"] != "careful" {
			t.Errorf("entry %s data = %v, want agent_label SheerGlass CLI and mode careful", e.Action, e.Data)
		}
	}
	if !seen {
		t.Fatal("no entry by the agent")
	}
}
