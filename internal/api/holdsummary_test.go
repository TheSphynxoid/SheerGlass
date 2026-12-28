package api

import (
	"context"
	"encoding/json"
	"go/ast"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
)

// Requests that are all alike are said once, with their number and without
// "more", which would read as other things.
func TestRequestsAllAlike(t *testing.T) {
	twelve := slices.Repeat([]string{"the secret `STRIPE_KEY`"}, 12)
	for _, c := range []struct {
		whats []string
		want  string
	}{
		{twelve, "the secret `STRIPE_KEY`"},
		{twelve[:1], "the secret `STRIPE_KEY`"},
		{append(twelve[:2:2], "the secret `A`"), "the secret `STRIPE_KEY`, the secret `A` and 1 more"},
		{[]string{"a", "b"}, "a and b"},
		{[]string{"a", "b", "c", "d"}, "a, b, c and 1 more"},
	} {
		if got := fewOf(c.whats); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}

// No text of an agent's begins a line of its own in an approval, whichever
// rule it goes through: where a deploy wants to run, a run's command, the file
// it copies and a setting. It stands as code, with no backtick of its own.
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
		"deploy":  {"POST", "/v1/apps/shop/deploy", DeployRequest{Spec: strings.Replace(usesShop, "    env:\n", `    placement: {location: "lan\n`+said+"\"}\n    env:\n", 1)}, "`lan " + said + "`"},
		"run":     {"POST", "/v1/apps/shop/runs", RunRequest{Service: "web", Command: []string{"true\n" + said}, Image: "good/y:2"}, "`shop/web`"},
		"file":    {"GET", "/v1/apps/shop/volumes/files/files?path=" + url.QueryEscape("a\r\n\u2028`"+said+"`"), nil, "`a '" + said + "'`"},
		"setting": {"PUT", "/v1/settings", map[string]any{"values": map[string]any{"agents.extra_risky": []string{"RunJob"}}}, "`agents.extra_risky`"},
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
		if strings.ContainsAny(sum, "\r\u2028") || strings.Contains("\n"+sum, "\n"+said) || !strings.Contains(sum, r.shown) {
			t.Errorf("%s: summary = %q", what, sum)
		}
		for _, e := range auditActions(t, h.fixture, "approval.held") {
			var data struct{ Summary string }
			if err := json.Unmarshal([]byte(jsonBody(e.Data)), &data); err != nil || strings.Contains("\n"+data.Summary, "\n"+said) || data.Summary == "" {
				t.Errorf("%s: the audit log says %q, %v", what, data.Summary, err)
			}
		}
		if err := allApps(h.st, org).DecideHold(ctx, hs[0].ID, "denied", h.person.CreatedAt); err != nil {
			t.Fatal(err)
		}
	}
}

// linedRules are the functions that make a Risk with Lines, and how many each
// makes. Their names are code in every line (TestRequestTextIsCode), and what
// is lost comes first.
var linedRules = map[string]int{"plannedRisk": 2, "deployRisk": 1, "saveSettingsRule": 2, "accessRule": 1, "fillRule": 1, "setSecretRule": 1}

// The summary of every rule is cleaned where the hold is made, and only the
// rules listed have lines: a rule added later can't go round either.
func TestOnlyListedRulesHaveLines(t *testing.T) {
	if got := holdSummary(Risk{Summary: "a\u202eb\x1b[1m\u0085c `d`"}); got != "ab[1m c `d`" {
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
	holds, lined := 0, map[string]int{}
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
							t.Errorf("%s sets Lines: a rule of linedRules does, in the Risk it makes", in)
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
							lined[in]++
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
	if holds != 1 || !maps.Equal(lined, linedRules) {
		t.Errorf("found %d holds made and the Risks with Lines %v, want 1 and %v", holds, lined, linedRules)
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
