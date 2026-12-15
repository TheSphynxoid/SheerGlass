package secrets

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// auditToCallers are the functions that may send the vault's entries to
// another log than the handle's organisation's (AuditTo), each with its
// reason.
var auditToCallers = map[string]string{
	"internal/api Service.channelTx": "a box channel's URL and secret are the operators', kept in the default " +
		"organisation's vault: their entries go to the platform log, in the write's own transaction; the handle " +
		"comes from boxChannels, which checks the operator flag",
}

// AuditTo takes the vault's entries out of the log of the organisation
// whose vault it is, so every caller is listed with its reason, and every
// listed caller still calls it.
func TestAuditToCallersListed(t *testing.T) {
	const root = "../.."
	callers := map[string]bool{}
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, filepath.Dir(p))
			if err != nil {
				return err
			}
			for _, d := range f.Decls {
				name := "a package variable"
				if fd, ok := d.(*ast.FuncDecl); ok {
					if name = fd.Name.Name; name == "AuditTo" && f.Name.Name == "secrets" {
						continue // its own declaration
					}
					if fd.Recv != nil && len(fd.Recv.List) > 0 {
						tp := fd.Recv.List[0].Type
						if st, ok := tp.(*ast.StarExpr); ok {
							tp = st.X
						}
						if id, ok := tp.(*ast.Ident); ok {
							name = id.Name + "." + name
						}
					}
				}
				ast.Inspect(d, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok && id.Name == "AuditTo" {
						callers[filepath.ToSlash(rel)+" "+name] = true
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for c := range callers {
		if auditToCallers[c] == "" {
			t.Errorf("%s uses secrets.AuditTo but is not in auditToCallers: give the reason, or let the vault audit in its organisation's log", c)
		}
	}
	for c := range auditToCallers {
		if !callers[c] {
			t.Errorf("auditToCallers lists %s, which no longer uses secrets.AuditTo: remove it", c)
		}
	}
}
