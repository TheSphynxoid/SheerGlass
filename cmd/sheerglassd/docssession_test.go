package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// Somebody signed in with a browser is no stranger: the Docs link of the web
// UI shows them the release and the list of changes on the public address
// too, as long as the session lasts.
func TestDocsKnowASignedInBrowser(t *testing.T) {
	old := version
	version = "v7.31.4"
	defer func() { version = old }()
	f := newPublicFixture(t, "auto")
	stop := f.serve(t)
	defer stop()
	f.waitUp(t, f.public)
	ctx := context.Background()
	code, err := os.ReadFile(filepath.Join(f.dir, "invite"))
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := f.srv.Service().AcceptInvite(ctx, strings.TrimSpace(string(code)), "opal", "a long enough passphrase 7", "")
	if err != nil {
		t.Fatal(err)
	}
	sessions := session.New(f.s.st, f.s.opts.Audit)
	cookie, err := sessions.Create(ctx, f.s.cfg.OrgDefault, id, "opal")
	if err != nil {
		t.Fatal(err)
	}
	get := func(path, name, value string) (*http.Response, string) {
		t.Helper()
		res := f.get(t, f.public, path, map[string]string{"X-Forwarded-For": "203.0.113.9", "Cookie": name + "=" + value})
		b, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res, string(b)
	}
	check := func(when, name, value string, told bool) {
		t.Helper()
		for _, path := range []string{"/llms.txt", "/docs/changes.md"} {
			res, b := get(path, name, value)
			if strings.HasPrefix(b, "> For SheerGlass v7.31.4.") != told || strings.Contains(b, "v7.31.4") != told {
				t.Errorf("%s: GET %s: %d %.120q", when, path, res.StatusCode, b)
			}
			if !told && path == "/docs/changes.md" && res.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s: GET %s: %d", when, path, res.StatusCode)
			}
			if v := res.Header.Get("Vary"); !strings.Contains(v, "Cookie") || !strings.Contains(res.Header.Get("Cache-Control"), "private") {
				t.Errorf("%s: GET %s: Vary %q, Cache-Control %q", when, path, v, res.Header.Get("Cache-Control"))
			}
		}
	}
	check("signed in", session.PublicCookieName, cookie, true)
	check("a wrong cookie", session.PublicCookieName, "wrong", false)
	check("the private address's cookie", session.CookieName, cookie, false)
	if err := sessions.Delete(ctx, cookie); err != nil {
		t.Fatal(err)
	}
	check("signed out", session.PublicCookieName, cookie, false)
}
