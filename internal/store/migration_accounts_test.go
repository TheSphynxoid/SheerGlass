package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// openAt0015 builds a database holding migrations 0001..0015 only, runs fn
// on it, then opens it with Open so 0016 runs over what fn put there.
func openAt0015(t *testing.T, fn func(db *sql.DB)) *Store {
	t.Helper()
	p := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", "file:"+filepath.ToSlash(p))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		num, _, _ := strings.Cut(e.Name(), "_")
		v, _ := strconv.Atoi(num)
		if v > 15 {
			continue
		}
		body, _ := migrationFS.ReadFile("migrations/" + e.Name())
		if _, err := raw.Exec(string(body)); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		if _, err := raw.Exec(`INSERT INTO schema_migrations VALUES(?,?,0)`, v, e.Name()); err != nil {
			t.Fatal(err)
		}
	}
	fn(raw)
	raw.Close()
	s, err := Open(p, testOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestMigration0016CarriesOwnerTokens(t *testing.T) {
	const hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	s := openAt0015(t, func(db *sql.DB) {
		if _, err := db.Exec(`INSERT INTO owner_tokens(org_id,hash,created_at) VALUES('default',?,7)`, hash); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO specs(org_id,app,version,raw,digest,created_at) VALUES('other','web',1,x'00','d',1)`); err != nil {
			t.Fatal(err)
		}
	})
	ctx := context.Background()
	tok, err := s.APIToken(ctx, hash)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Kind != "legacy-owner" || tok.OrgID != "default" || tok.AccountID != "" || tok.ID == "" {
		t.Errorf("token = %+v", tok)
	}
	if got := strings.Join(tok.Scopes, ","); got != "read,deploy,write,secrets,builds,admin" {
		t.Errorf("scopes = %s", got)
	}
	var n int
	err = s.db.QueryRow(`SELECT COUNT(*) FROM owner_tokens`).Scan(&n)
	if err == nil {
		t.Error("owner_tokens still exists")
	}
	seen := map[string]bool{}
	for _, slug := range []string{"default", "other"} {
		o, err := s.OrgBySlug(ctx, slug)
		if err != nil {
			t.Fatalf("%s: %v", slug, err)
		}
		if o.ID != slug || o.Name != slug || len(o.Prefix) != 6 || seen[o.Prefix] {
			t.Errorf("org = %+v", o)
		}
		seen[o.Prefix] = true
	}
}

func TestPrefixAvoidsAppNames(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := scopeAll(s, "default").PutSpec(ctx, "galeri", []byte("a"), "d"); err != nil {
		t.Fatal(err)
	}
	old := newPrefix
	t.Cleanup(func() { newPrefix = old })
	seq := []string{"galeri", "abc123"}
	newPrefix = func() (string, error) {
		p := seq[0]
		seq = seq[1:]
		return p, nil
	}
	o, err := s.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if o.Prefix != "abc123" {
		t.Errorf("prefix = %q, want abc123", o.Prefix)
	}
}

func TestPrefixAvoidsOtherOrgsAndGivesUp(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	old := newPrefix
	t.Cleanup(func() { newPrefix = old })
	newPrefix = func() (string, error) { return "same11", nil }
	if _, err := s.CreateOrg(ctx, "one", "One"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateOrg(ctx, "two", "Two"); err == nil {
		t.Error("a colliding prefix every time should give up")
	}
	if _, err := s.OrgBySlug(ctx, "two"); err == nil {
		t.Error("failed CreateOrg left an org behind")
	}
}
