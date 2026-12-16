package atrest

import (
	"database/sql"
	"encoding/json"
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
		if got := k.MatchesOldOrKeyed(c.purpose, c.stored, NewOldHash(text)); got != c.old {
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
		if k.MatchesOldOrKeyed(purpose, h, NewOldHash(h)) {
			t.Errorf("MatchesOldOrKeyed, %s: a stored keyed hash matches itself", purpose)
		}
	}
	if k.HashMatches("email-code", "", "") || k.MatchesOldOrKeyed("email-code", "", OldHash{}) ||
		k.MatchesOldOrKeyed("email-code", "", NewOldHash("")) {
		t.Error("nothing matches nothing")
	}
}

// Nothing that decodes outside text can fill an OldHash.
func TestOldHashIsNotDecoded(t *testing.T) {
	var v struct{ H OldHash }
	for _, in := range []string{`{"H":"made-up"}`, `{"H":{"text":"made-up"}}`} {
		_ = json.Unmarshal([]byte(in), &v)
		if v.H != (OldHash{}) {
			t.Errorf("%s filled an OldHash", in)
		}
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow("SELECT 'made-up'").Scan(&v.H); err == nil || v.H != (OldHash{}) {
		t.Errorf("a row was scanned into an OldHash: %v", err)
	}
}

// oldHashCallers are the functions and variables that may use NewOldHash,
// each with its reason.
var oldHashCallers = map[string]string{
	"internal/resolve StampBuild":     "DeployHash has just taken the one hash, and SetConfigHash the other when the app was deployed: no request, node or stored assignment chooses either",
	"internal/api nodeHashes.keyHash": "the same two, as resolve left them in the container that is being composed",
}

// oldHashMakers returns what in f names NewOldHash: "Type.method",
// "function" or "var name".
func oldHashMakers(f *ast.File) []string {
	var out []string
	check := func(name string, n ast.Node) {
		used := false
		ast.Inspect(n, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == "NewOldHash" {
				used = true
			}
			return true
		})
		if used {
			out = append(out, name)
		}
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			name := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 {
				name = strings.TrimPrefix(types.ExprString(d.Recv.List[0].Type), "*") + "." + name
			}
			check(name, d)
		case *ast.GenDecl:
			for _, sp := range d.Specs {
				if v, ok := sp.(*ast.ValueSpec); ok {
					check("var "+v.Names[0].Name, v)
				}
			}
		}
	}
	return out
}

// An OldHash matches a stored unkeyed hash, so everything that makes one is
// listed with the reason why the text is the server's own work.
func TestOldHashCallersListed(t *testing.T) {
	probe, err := parser.ParseFile(token.NewFileSet(), "probe.go", `package p
func (s *S) m() { s.k.MatchesOldOrKeyed("config", "", atrest.NewOldHash("x")) }
func f() { g(atrest.NewOldHash) }
func g(h atrest.OldHash) {}
var a, b = 1, 2
var c = atrest.NewOldHash`, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := oldHashMakers(probe); !slices.Equal(got, []string{"S.m", "f", "var c"}) {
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
			for _, name := range oldHashMakers(f) {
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
			t.Errorf("%s uses NewOldHash but is not in oldHashCallers: give the reason why no request can choose the hash, or use HashMatches", c)
		}
	}
	for c := range oldHashCallers {
		if !callers[c] {
			t.Errorf("oldHashCallers lists %s, which does not use NewOldHash: remove it", c)
		}
	}
}
