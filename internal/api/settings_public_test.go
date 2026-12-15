package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// publicCall makes one call to the public API hs with token tok, from a
// public client address: its status and body.
func publicCall(t *testing.T, hs *httptest.Server, tok, method, path string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	r, err := http.NewRequest(method, hs.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("X-Forwarded-For", addrA)
	r.Header.Set("Content-Type", "application/json")
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// publicSignIn signs account in to org on the public API hs: its token.
func publicSignIn(t *testing.T, hs *httptest.Server, clock *testClock, account string, secret []byte, org string) string {
	t.Helper()
	code, body := publicCall(t, hs, "", http.MethodPost, "/v1/signin",
		SignInBody{Account: account, Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Org: org})
	var out SignInResponse
	if err := json.Unmarshal([]byte(body), &out); code != http.StatusOK || err != nil || out.Token == "" {
		t.Fatalf("public sign-in of %s to %q: %d %s", account, org, code, body)
	}
	return out.Token
}

// TestPublicSettingsServeTheOrgsOwn: on the public listener an operator,
// signed in as an owner of the default organisation, lists, reads and
// saves its organisation settings; a server setting answers there exactly
// as an unknown key does (read, save, dry run) and is not listed; a system
// setting of the default organisation is refused (no public session is an
// operator's), and the private listener still serves both.
func TestPublicSettingsServeTheOrgsOwn(t *testing.T) {
	f, clock := signInFixture(t)
	id, secret := newAccount(t, f, clock, "opal", danaPassword, RoleOwner)
	if err := f.st.SetAccountOperator(t.Context(), id, true); err != nil {
		t.Fatal(err)
	}
	hs := publicAPI(t, f)
	tok := publicSignIn(t, hs, clock, "opal", secret, "")

	code, body := publicCall(t, hs, tok, http.MethodGet, "/v1/settings", nil)
	if code != http.StatusOK {
		t.Fatalf("public GET /v1/settings = %d %s", code, body)
	}
	var list SettingsResponse
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, v := range list.Settings {
		got[v.Key] = true
		if v.Scope != string(settings.ScopeOrg) {
			t.Errorf("public list has %s, a %s setting", v.Key, v.Scope)
		}
	}
	for _, e := range settings.All() {
		if want := e.Scope == settings.ScopeOrg; got[e.Key] != want {
			t.Errorf("public list: %s (scope %s) listed %v, want %v", e.Key, e.Scope, got[e.Key], want)
		}
	}
	if len(list.Ignored) != 0 {
		t.Errorf("public list names the box's ignored yaml keys: %v", list.Ignored)
	}

	// A server setting reads, saves and previews as an unknown key, but
	// for its name.
	same := func(what, server, unknown string, call func(key string) (int, string)) {
		t.Helper()
		c1, b1 := call(server)
		c2, b2 := call(unknown)
		if c1 != c2 || strings.ReplaceAll(b1, server, unknown) != b2 || c1 != http.StatusBadRequest && c1 != http.StatusNotFound {
			t.Errorf("%s: %s answered %d %s; unknown %s answered %d %s", what, server, c1, b1, unknown, c2, b2)
		}
	}
	for _, e := range settings.All() {
		if e.Scope != settings.ScopeServer {
			continue
		}
		unknown := "zz" + e.Key
		same("GET", e.Key, unknown, func(k string) (int, string) {
			return publicCall(t, hs, tok, http.MethodGet, "/v1/settings/"+k, nil)
		})
		for _, path := range []string{"/v1/settings", "/v1/settings?dry_run=true"} {
			same("PUT "+path, e.Key, unknown, func(k string) (int, string) {
				return publicCall(t, hs, tok, http.MethodPut, path, map[string]any{"values": map[string]any{k: e.Default}})
			})
		}
	}

	// An organisation setting reads and saves.
	if code, body := publicCall(t, hs, tok, http.MethodPut, "/v1/settings", map[string]any{"values": map[string]any{"domain": "apps.example.net"}}); code != http.StatusOK {
		t.Fatalf("public save of domain = %d %s", code, body)
	}
	code, body = publicCall(t, hs, tok, http.MethodGet, "/v1/settings/domain", nil)
	if code != http.StatusOK || !strings.Contains(body, "apps.example.net") {
		t.Errorf("public GET domain = %d %s", code, body)
	}

	// The default organisation's system settings stay an operator's, and
	// the public listener never acts as one.
	n := 0
	for _, e := range settings.All() {
		if e.ReadOnly || !e.IsSystem(org, org) || e.Scope != settings.ScopeOrg {
			continue // a server setting is unknown there (above)
		}
		n++
		v, ok := systemValues[e.Key]
		if !ok {
			v = "x"
		}
		code, body := publicCall(t, hs, tok, http.MethodPut, "/v1/settings", map[string]any{"values": map[string]any{e.Key: v}})
		if code != http.StatusForbidden || !strings.Contains(body, "operator") {
			t.Errorf("public save of %s by an operator = %d %s, want 403", e.Key, code, body)
		}
		if strings.Contains(body, "cf-t0ken") {
			t.Errorf("public save of %s: the answer carries the value: %s", e.Key, body)
		}
	}

	if n == 0 {
		t.Fatal("no system setting of the default organisation tried")
	}

	// An agent of opal's on the public listener: a server setting is
	// answered as an unknown key there too, never held for approval (the
	// approval could never succeed), while a risky organisation setting
	// still is.
	agent := putAgent(t, f.st, org, id, []string{"read", "write", "secrets", "admin"}, time.Time{})
	for _, e := range settings.All() {
		if e.Scope != settings.ScopeServer {
			continue
		}
		unknown := "zz" + e.Key
		same("agent PUT", e.Key, unknown, func(k string) (int, string) {
			return publicCall(t, hs, agent.Token, http.MethodPut, "/v1/settings", map[string]any{"values": map[string]any{k: e.Default}})
		})
		// Mixed with an organisation setting, the whole save is refused
		// as unknown, not held.
		if code, body := publicCall(t, hs, agent.Token, http.MethodPut, "/v1/settings",
			map[string]any{"values": map[string]any{e.Key: e.Default, "domain": "held.example.net"}}); code != http.StatusBadRequest || !strings.Contains(body, "unknown setting") {
			t.Errorf("agent PUT %s with domain on public = %d %s, want 400 unknown setting", e.Key, code, body)
		}
	}
	if code, body := publicCall(t, hs, agent.Token, http.MethodPut, "/v1/settings",
		map[string]any{"values": map[string]any{"domain": "held.example.net"}}); !strings.Contains(body, CodeApprovalRequired) {
		t.Errorf("agent PUT domain on public = %d %s, want held for approval", code, body)
	}

	// The private listener still serves the server settings.
	priv, err := f.srv.Service().SessionActor(context.Background(), id, org)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().Setting(context.Background(), priv, "ingress.node"); err != nil {
		t.Errorf("private read of ingress.node: %v", err)
	}
	if err := saveAs(t, f, priv, map[string]any{"ingress.local_port": 18081}, true); err != nil {
		t.Errorf("private dry run of ingress.local_port: %v", err)
	}
}

// TestPublicSettingsSecondOrgSetsItsRegistry: the owner of a second
// organisation, signed in on the public listener, sets its registry and
// its pull token there; the token's value never comes back, in an answer
// or the audit log, and the default organisation's settings are not
// touched.
func TestPublicSettingsSecondOrgSetsItsRegistry(t *testing.T) {
	f, clock := signInFixture(t)
	ctx := context.Background()
	id, secret := newAccount(t, f, clock, "kate", danaPassword, RoleViewer)
	kh, err := f.st.CreateOrg(ctx, "kh", "KH")
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, kh.ID).SetMember(ctx, id, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	hs := publicAPI(t, f)
	tok := publicSignIn(t, hs, clock, "kate", secret, "kh")
	const pull = "ghp-kh-pull-t0ken-value"
	for _, values := range []map[string]any{
		{"registry": "ghcr.io/kh", "registry.username": "kh-bot"},
		{"registry.pull_token": pull},
	} {
		for _, path := range []string{"/v1/settings?dry_run=true", "/v1/settings"} {
			code, body := publicCall(t, hs, tok, http.MethodPut, path, map[string]any{"values": values})
			if code != http.StatusOK {
				t.Fatalf("kh's owner: PUT %s %v = %d %s", path, values, code, body)
			}
			if strings.Contains(body, pull) {
				t.Errorf("PUT %s answered with the pull token: %s", path, body)
			}
		}
	}
	for _, path := range []string{"/v1/settings", "/v1/settings/registry.pull_token", "/v1/settings/registry"} {
		code, body := publicCall(t, hs, tok, http.MethodGet, path, nil)
		if code != http.StatusOK {
			t.Errorf("kh's owner: GET %s = %d %s", path, code, body)
		}
		if strings.Contains(body, pull) {
			t.Errorf("GET %s shows the pull token: %s", path, body)
		}
	}
	code, body := publicCall(t, hs, tok, http.MethodGet, "/v1/settings/registry.pull_token", nil)
	var v SettingView
	if err := json.Unmarshal([]byte(body), &v); code != http.StatusOK || err != nil || !v.Set || !v.Secret || string(v.Value) != "null" {
		t.Errorf("kh's pull token: %d %+v %v, want set, secret, null", code, v, err)
	}
	code, body = publicCall(t, hs, tok, http.MethodGet, "/v1/settings/registry", nil)
	if code != http.StatusOK || !strings.Contains(body, "ghcr.io/kh") {
		t.Errorf("kh's registry: %d %s", code, body)
	}
	// A server setting is unknown to kh's owner there too.
	if code, _ := publicCall(t, hs, tok, http.MethodGet, "/v1/settings/public.hostname", nil); code != http.StatusNotFound {
		t.Errorf("kh's owner: GET public.hostname = %d, want 404", code)
	}
	// The default organisation's registry is as it was.
	_, rows, err := f.settings.Load(ctx, allApps(f.st, org))
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := rows["registry"]; ok && strings.Contains(string(r.Value), "ghcr.io/kh") {
		t.Errorf("the default organisation's registry changed: %s", r.Value)
	}
	for _, o := range []string{org, kh.ID} {
		es, err := f.log.List(ctx, allApps(f.st, o), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		if o == kh.ID && len(es) == 0 {
			t.Error("kh's audit log has no entry of the saves")
		}
		for _, e := range es {
			if b, _ := json.Marshal(e); strings.Contains(string(b), pull) {
				t.Errorf("audit entry of %s carries the pull token: %s", o, b)
			}
		}
	}
}
