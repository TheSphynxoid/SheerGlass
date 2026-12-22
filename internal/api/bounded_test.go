package api

import (
	"context"
	"encoding/json"
	"go/ast"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/textcap"
)

// An error built from what was sent is bounded in the answer and in the audit
// log, whatever the request's size: a spec that repeats a key, one whose
// problems quote a long name, and an entry whose error is longer still.
func TestErrorTextIsBounded(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	long := strings.Repeat("s", 100000)
	var many strings.Builder
	many.WriteString("name: shop\nservices:\n  ? " + long + "\n  :\n    image: nginx:1.27\n    secrets:\n")
	for range 2000 {
		many.WriteString("      - bad-" + strings.Repeat("y", 200) + "\n")
	}
	for what, sp := range map[string]string{
		"a repeated key":            strings.Repeat("name: shop\n", 50000),
		"problems with a long name": many.String(),
	} {
		_, err := f.owner.Deploy(ctx, "shop", sp, nil)
		if err == nil {
			t.Fatalf("%s: deployed", what)
		}
		if n := len(err.Error()); n > textcap.Error+200 {
			t.Errorf("%s: an answer of %d bytes", what, n)
		}
	}
	for _, e := range auditEntries(t, f, org, "deploy.failed") {
		b, _ := json.Marshal(e.Data)
		if len(b) > textcap.Error+500 {
			t.Errorf("a deploy.failed entry of %d bytes", len(b))
		}
	}
	if len(auditEntries(t, f, org, "deploy.failed")) == 0 {
		t.Error("no deploy.failed entry")
	}
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "owner", Action: "test.bounded",
		Data: map[string]any{"error": strings.Repeat("e", 1<<20), "reason": strings.Repeat("r", 1<<20), "other": "x"}}); err != nil {
		t.Fatal(err)
	}
	for _, e := range auditEntries(t, f, org, "test.bounded") {
		for _, k := range []string{"error", "reason"} {
			if s, _ := e.Data[k].(string); len(s) > textcap.Error || !strings.HasSuffix(s, textcap.Marker) {
				t.Errorf("an audit entry's %s of %d bytes", k, len(s))
			}
		}
	}
}

// Every answer's error goes through textcap: an ErrorBody's Error is a
// constant or textcap.Cut of the text.
func TestAnswerErrorsAreCut(t *testing.T) {
	p := mustCheckAPI(t, "")
	for _, file := range p.files {
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok || p.info.TypeOf(lit) == nil || p.info.TypeOf(lit).String() != "github.com/TheSphynxoid/sheerglass/internal/api.ErrorBody" {
				return true
			}
			for _, el := range lit.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					t.Errorf("%s: an ErrorBody without field names", p.at(lit))
					continue
				}
				if id, _ := kv.Key.(*ast.Ident); id == nil || id.Name != "Error" {
					continue
				}
				if tv := p.info.Types[kv.Value]; tv.Value != nil {
					continue // a constant
				}
				call, ok := kv.Value.(*ast.CallExpr)
				sel, _ := func() (*ast.SelectorExpr, bool) {
					if !ok {
						return nil, false
					}
					s, ok := call.Fun.(*ast.SelectorExpr)
					return s, ok
				}()
				if sel == nil || sel.Sel.Name != "Cut" || p.info.Uses[sel.Sel] == nil || p.info.Uses[sel.Sel].Pkg().Path() != "github.com/TheSphynxoid/sheerglass/internal/textcap" {
					t.Errorf("%s: an answer's error not cut: use textcap.Cut", p.at(kv.Value))
				}
			}
			return true
		})
	}
}
