package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// proofCovers is every function that asks for the proof (calls needProof),
// with the words of install.md's list ("The proof of who you are") that
// name what it covers.
var proofCovers = map[string]string{
	"RevealSecret":         "showing a secret's value",
	"ExportSecrets":        "`.env` file",
	"DBQuery":              "querying a database",
	"CopyOut":              "copying files out of a volume",
	"startRun":             "a run given secrets",
	"canReadRunOutput":     "reading the\n  output of a run",
	"CreateToken":          "an integration token",
	"consentProof":         "an agent's access",
	"CreateInvite":         "an invite",
	"SetMemberAccess":      "a role given to a member",
	"MintJoinToken":        "a join token",
	"CreatePlatformInvite": "an operator invite",
	"SetOperator":          "making an account an operator",
	"GrantNode":            "granting a node",
	"ApproveNodeKey":       "approving a node's new key",
	"createChannel":        "a webhook channel",
	"rotateWebhookSecret":  "a new secret for one",
	"SaveSettings":         "backup target",
	"UnlockAccount":        "unlocking it",
	"ResetTOTP":            "resetting its\n  authenticator",
	"MoveApp":              "moving an app into another organisation",
}

// proofLeaves are the words of each item of install.md's "It doesn't
// cover" list, in order.
var proofLeaves = []string{
	"a token's own use",
	"what an app's own code does with its secrets",
	"an app's logs",
	"approving an agent's request",
}

// install.md's lists of what the proof covers and what it doesn't are the
// code's: every function that asks for it is named in the first, each item
// of either names something here, and nothing here is missing from them.
// internal/ui's TestProofDocMatchesRoutes holds the first route by route.
func TestProofDocMatchesCode(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var asks []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == "needProof" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "needProof" && !slices.Contains(asks, fn.Name.Name) {
					asks = append(asks, fn.Name.Name)
				}
				return true
			})
		}
	}
	for _, name := range asks {
		if _, ok := proofCovers[name]; !ok {
			t.Errorf("%s asks for the proof: add it to proofCovers, and say what it covers in install.md's list", name)
		}
	}
	for name := range proofCovers {
		if !slices.Contains(asks, name) {
			t.Errorf("%s is in proofCovers but asks for no proof", name)
		}
	}

	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "install.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(b), "\r\n", "\n")
	start := strings.Index(doc, "**The proof of who you are.**")
	if start < 0 {
		t.Fatal(`install.md has no "The proof of who you are"`)
	}
	doc = doc[start:]
	covers, rest, ok := strings.Cut(doc, "It doesn't cover:")
	if !ok {
		t.Fatal(`install.md's proof has no "It doesn't cover:"`)
	}
	leaves, _, _ := strings.Cut(strings.TrimLeft(rest, "\n"), "\n\n")
	_, covers, _ = strings.Cut(covers, "\n\n")
	items := func(list string) []string {
		var out []string
		for _, it := range strings.Split("\n"+strings.TrimSpace(list), "\n- ")[1:] {
			out = append(out, it)
		}
		return out
	}
	for _, it := range items(covers) {
		if !slices.ContainsFunc(slices.Collect(mapValues(proofCovers)), func(w string) bool { return strings.Contains(it, w) }) {
			t.Errorf("install.md says the proof covers what no function asks it for: %q", it)
		}
	}
	for name, w := range proofCovers {
		if !strings.Contains(covers, w) {
			t.Errorf("install.md's list of what the proof covers lacks %s (%q)", name, w)
		}
	}
	got := items(leaves)
	if len(got) != len(proofLeaves) {
		t.Fatalf("install.md's list of what the proof doesn't cover has %d items, proofLeaves %d", len(got), len(proofLeaves))
	}
	for i, w := range proofLeaves {
		if !strings.HasPrefix(got[i], w) {
			t.Errorf("item %d of what the proof doesn't cover is %q, want it to begin %q", i, got[i], w)
		}
	}
}

func mapValues(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for _, v := range m {
			if !yield(v) {
				return
			}
		}
	}
}
