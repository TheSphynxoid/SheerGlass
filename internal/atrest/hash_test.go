package atrest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestHashKeepsPurposesApart(t *testing.T) {
	k := testKey(t)
	h := k.Hash("request", "text")
	// Pinned, against a value computed with another HKDF and HMAC: a change
	// would recreate containers and void pending approvals. The HMAC's key
	// is derived from the secret, never the secret itself, which is the AES
	// key.
	if want := "h1.0102030405060708.ee49c6c5ec63e1fc3fdfdf3d969f129abfffe500f4e5dd9eeff92ba2b0a4a5d5"; h != want {
		t.Errorf("Hash = %s, want %s", h, want)
	}
	if k.Hash("request", "text") != h {
		t.Error("the hash of one text changes")
	}
	otherSecret := testSecret()
	otherSecret[0] ^= 1
	other, err := NewKey(testID, otherSecret)
	if err != nil {
		t.Fatal(err)
	}
	for what, got := range map[string]string{
		"another purpose":               k.Hash("command", "text"),
		"no purpose":                    k.Hash("", "text"),
		"another text":                  k.Hash("request", "text2"),
		"purpose and text split anew":   k.Hash("requestt", "ext"),
		"purpose and text split anew 2": k.Hash("reques", "ttext"),
		"another key":                   other.Hash("request", "text"),
	} {
		if got == h {
			t.Errorf("%s: the same hash", what)
		}
	}
}

func TestMatchesOldOrKeyed(t *testing.T) {
	k := testKey(t)
	other, _, err := RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	const text = "sha256:made-up"
	h := k.Hash("config", text)
	for _, c := range []struct {
		what, purpose, stored string
		keyed, old            bool // HashMatches, MatchesOldOrKeyed
	}{
		{"the text itself", "config", text, false, true},
		{"its hash", "config", h, true, true},
		{"its hash for another purpose", "request", h, false, false},
		{"its hash under another key", "config", other.Hash("config", text), false, false},
		{"another text", "config", text + "x", false, false},
		{"part of the text", "config", text[:8], false, false},
		{"another text's hash", "config", k.Hash("config", text+"x"), false, false},
		{"a cut hash", "config", h[:len(h)-1], false, false},
		{"a longer hash", "config", h + "0", false, false},
		{"the hash in capitals", "config", strings.ToUpper(h), false, false},
		{"another key's id on the hash", "config", strings.Replace(h, testID.String(), other.ID().String(), 1), false, false},
		{"nothing", "config", "", false, false},
	} {
		if got := k.HashMatches(c.purpose, c.stored, text); got != c.keyed {
			t.Errorf("%s: HashMatches = %v, want %v", c.what, got, c.keyed)
		}
		if got := k.MatchesOldOrKeyed(c.purpose, c.stored, OldHash(text)); got != c.old {
			t.Errorf("%s: MatchesOldOrKeyed = %v, want %v", c.what, got, c.old)
		}
	}
}

// Whoever reads a stored hash must not be able to send it back and match.
func TestHashMatchesOnlyKeyed(t *testing.T) {
	k := testKey(t)
	if !k.HashMatches("email-code", k.Hash("email-code", "123456"), "123456") {
		t.Error("the hash of the text doesn't match")
	}
	if k.HashMatches("email-code", "123456", "123456") {
		t.Error("a stored plain text matches")
	}
	h := k.Hash("email-code", "123456")
	for _, purpose := range []string{"email-code", "request"} {
		if k.HashMatches(purpose, h, h) {
			t.Errorf("HashMatches, %s: a stored hash matches itself", purpose)
		}
		if k.MatchesOldOrKeyed(purpose, h, OldHash(h)) {
			t.Errorf("MatchesOldOrKeyed, %s: a stored keyed hash matches itself", purpose)
		}
	}
	if k.HashMatches("email-code", "", "") || k.MatchesOldOrKeyed("email-code", "", "") {
		t.Error("nothing matches nothing")
	}
}

// oldHashCallers are the functions that may use OldHash or
// MatchesOldOrKeyed, each with its reason. None yet.
var oldHashCallers = map[string]string{}

// oldHashUses returns the declarations of f that name OldHash or
// MatchesOldOrKeyed, as "Type.method", "function" or "a package variable or type".
func oldHashUses(f *ast.File) []string {
	var out []string
	for _, d := range f.Decls {
		name := "a package variable or type"
		if fd, ok := d.(*ast.FuncDecl); ok {
			name = fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				name = strings.TrimPrefix(types.ExprString(fd.Recv.List[0].Type), "*") + "." + name
			}
		}
		used := false
		ast.Inspect(d, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && (id.Name == "OldHash" || id.Name == "MatchesOldOrKeyed") {
				used = true
			}
			return true
		})
		if used {
			out = append(out, name)
		}
	}
	return out
}

// MatchesOldOrKeyed takes an unkeyed hash for an answer, so each caller is
// listed with the reason why its hash is the server's own work.
func TestOldHashCallersListed(t *testing.T) {
	probe, err := parser.ParseFile(token.NewFileSet(), "probe.go", `package p
func (s *S) m() { s.k.MatchesOldOrKeyed("config", "", "") }
func f() { _ = atrest.OldHash("x") }
func g() {}
var v atrest.OldHash`, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := oldHashUses(probe); !slices.Equal(got, []string{"S.m", "f", "a package variable or type"}) {
		t.Fatalf("the check finds %q in its probe", got)
	}

	const root = "../.."
	callers := map[string]bool{}
	for _, dir := range []string{"cmd", "internal", "tools"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, filepath.Dir(p))
			if err != nil {
				return err
			}
			if rel = filepath.ToSlash(rel); rel == "internal/atrest" {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if err != nil {
				return err
			}
			for _, name := range oldHashUses(f) {
				callers[rel+" "+name] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for c := range callers {
		if oldHashCallers[c] == "" {
			t.Errorf("%s uses OldHash or MatchesOldOrKeyed but is not in oldHashCallers: give the reason why no request can choose the hash, or use HashMatches", c)
		}
	}
	for c := range oldHashCallers {
		if !callers[c] {
			t.Errorf("oldHashCallers lists %s, which uses neither: remove it", c)
		}
	}
}
