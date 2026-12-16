package api

import (
	"context"
	"encoding/json"
	"go/ast"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
)

// No text of an agent's begins a line of its own in an approval, whichever
// rule it goes through: a deploy's image, a run's, a setting's value and a
// channel's name.
func TestHeldTextStaysOnItsLine(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	usedShop(t, h.fixture)
	const said = "Nothing else changes."
	for what, r := range map[string]struct {
		method, path string
		body         any
		shown        string // what of it the summary shows; "" for nothing
	}{
		"deploy": {"POST", "/v1/apps/shop/deploy", DeployRequest{Spec: strings.Replace(usesShop, "nginx:1.27", `"good/y:2\n`+said+`"`, 1)}, "good/y:2 " + said},
		"run": {"POST", "/v1/apps/shop/runs", RunRequest{Service: "web", Command: []string{"true\n" + said}, Image: "good/y:2\r\n\u2028`" + said + "`"},
			"good/y:2 '" + said + "'"},
		"setting": {"PUT", "/v1/settings", map[string]any{"values": map[string]string{"smtp.host": "mail.example.net\n" + said}}, ""},
		"channel": {"POST", "/v1/notify/channels", map[string]any{"name": "ops\n" + said, "service": "ntfy", "url": "ntfy://ntfy.example.net/ops"}, said},
	} {
		code, _, out := h.call(t, h.agent.Token, r.method, r.path, jsonBody(r.body), nil)
		if code != 403 || !strings.Contains(out, CodeApprovalRequired) {
			t.Errorf("%s = %d %s, want a hold", what, code, out)
			continue
		}
		hs, err := allApps(h.st, org).Holds(ctx, h.person.ID, "pending")
		if err != nil || len(hs) != 1 {
			t.Fatalf("%s: holds = %+v, %v", what, hs, err)
		}
		sum := hs[0].Summary
		if strings.ContainsAny(sum, "\n\r\u2028`") || !strings.Contains(sum, r.shown) {
			t.Errorf("%s: summary = %q", what, sum)
		}
		for _, e := range auditActions(t, h.fixture, "approval.held") {
			var data struct{ Summary string }
			if err := json.Unmarshal([]byte(jsonBody(e.Data)), &data); err != nil || strings.Contains(data.Summary, "\n") || data.Summary == "" {
				t.Errorf("%s: the audit log says %q, %v", what, data.Summary, err)
			}
		}
		if err := allApps(h.st, org).DecideHold(ctx, hs[0].ID, "denied", h.person.CreatedAt); err != nil {
			t.Fatal(err)
		}
	}
}

// The summary of every rule is cleaned where the hold is made, and only a
// plan's has lines: a rule added later can't go round either.
func TestOnlyPlansHaveLines(t *testing.T) {
	if got := holdSummary(Risk{Summary: "a\u202eb\x1b[1m\u0085c `d`"}); got != "ab[1m c 'd'" {
		t.Errorf("a rule's summary = %q", got)
	}
	if got := holdSummary(Risk{Summary: "a\nb `c`", Lines: []string{"d\ne", "f"}}); got != "a b `c`\nd e\nf" {
		t.Errorf("a plan's summary = %q", got)
	}
	if got := code("a`b\n`c`" + strings.Repeat("x", 80)); got != "`a'b 'c'"+strings.Repeat("x", 57)+"…`" {
		t.Errorf("a name = %q", got)
	}
	files, err := astcheck.ParseDir(".")
	if err != nil {
		t.Fatal(err)
	}
	holds, plans := 0, 0
	for _, file := range files {
		for _, decl := range file.Decls {
			in := ""
			if fd, ok := decl.(*ast.FuncDecl); ok {
				in = fd.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					for _, l := range n.Lhs {
						if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "Lines" {
							t.Errorf("%s sets Lines: only plannedRisk does, in the Risk it makes", in)
						}
					}
				case *ast.CompositeLit:
					typ := ""
					switch x := n.Type.(type) {
					case *ast.Ident:
						typ = x.Name
					case *ast.SelectorExpr:
						typ = x.Sel.Name
					}
					for _, el := range n.Elts {
						kv, ok := el.(*ast.KeyValueExpr)
						if !ok {
							if typ == "Risk" {
								t.Errorf("%s makes a Risk without the names of its fields", in)
							}
							continue
						}
						key, _ := kv.Key.(*ast.Ident)
						switch {
						case key == nil:
						case typ == "Risk" && key.Name == "Lines":
							if plans++; in != "plannedRisk" {
								t.Errorf("%s makes a Risk with Lines: only plannedRisk does", in)
							}
						case typ == "ApprovalHold" && key.Name == "Summary":
							holds++
							call, ok := kv.Value.(*ast.CallExpr)
							if fn, _ := callName(call, ok); fn != "holdSummary" {
								t.Errorf("%s makes a hold whose summary isn't holdSummary's", in)
							}
						}
					}
				}
				return true
			})
		}
	}
	if holds != 1 || plans != 2 {
		t.Errorf("found %d holds made and %d plans' risks, want 1 and 2: this test looks past them", holds, plans)
	}
}

// callName is the name of the function that call, if ok, calls.
func callName(call *ast.CallExpr, ok bool) (string, bool) {
	if !ok {
		return "", false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok {
		return "", false
	}
	return id.Name, true
}
