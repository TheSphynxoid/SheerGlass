package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Review focus: agent access is served on the public entry only. On the
// private listener /oauth/* and /.well-known/* answer 404 with a hint, never
// a half-working flow.
func TestOAuthOnlyOnPublicListener(t *testing.T) {
	f := newPublicFixture(t, "auto")
	f.serve(t)
	f.waitUp(t, f.private)
	f.waitUp(t, f.public)
	fwd := map[string]string{"X-Forwarded-For": "203.0.113.9"}

	res := f.get(t, f.public, "/.well-known/oauth-authorization-server", fwd)
	var meta map[string]any
	if err := json.NewDecoder(res.Body).Decode(&meta); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("public metadata: %d %v", res.StatusCode, err)
	}
	if meta["issuer"] != "https://sheerglass.example.net" || meta["token_endpoint"] != "https://sheerglass.example.net/oauth/token" {
		t.Errorf("public metadata = %v", meta)
	}
	if got := f.get(t, f.public, "/.well-known/oauth-protected-resource", fwd).StatusCode; got != http.StatusOK {
		t.Errorf("public protected resource metadata = %d", got)
	}
	// The token endpoint is there (an empty request is malformed, not 404).
	if got := f.do(t, http.MethodPost, f.public, "/oauth/token", fwd).StatusCode; got != http.StatusBadRequest {
		t.Errorf("public POST /oauth/token = %d, want 400", got)
	}

	// The consent pages are the UI's, on the public entry: signed out, they
	// send the browser to sign in and back.
	for _, path := range []string{"/oauth/authorize?client_id=x", "/device"} {
		res := f.get(t, f.public, path, fwd)
		if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/sign-in?next=") {
			t.Errorf("public GET %s = %d %q, want 303 to sign-in", path, res.StatusCode, res.Header.Get("Location"))
		}
	}
	// On the private listener /device is not served at all.
	if got := f.get(t, f.private, "/device", nil).StatusCode; got != http.StatusNotFound {
		t.Errorf("private GET /device = %d, want 404", got)
	}

	for _, rt := range []struct{ method, path string }{
		{"GET", "/.well-known/oauth-authorization-server"}, {"GET", "/.well-known/oauth-protected-resource"},
		{"POST", "/oauth/register"}, {"POST", "/oauth/token"}, {"POST", "/oauth/device_authorization"},
		{"POST", "/oauth/revoke"}, {"GET", "/oauth/authorize"},
	} {
		res := f.do(t, rt.method, f.private, rt.path, nil)
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusNotFound || !strings.Contains(string(b), "public entry") {
			t.Errorf("private %s %s = %d %s, want 404 with the public-entry hint", rt.method, rt.path, res.StatusCode, b)
		}
	}
}
