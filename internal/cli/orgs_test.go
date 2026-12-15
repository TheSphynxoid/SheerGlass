package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// realServer starts a real API server over a temporary store, with account
// olive owning the default org, and returns a CLI configured with olive's
// admin-scoped personal token, the server's URL and its store.
func realServer(t *testing.T) (*harness, *store.Store) {
	t.Helper()
	return realServerWith(t, nil)
}

// realServerWith is realServer with its API options changed by opt.
func realServerWith(t *testing.T, opt func(*api.Options)) (*harness, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := storetest.Open(t, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	master := make([]byte, secrets.KeySize)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}
	opts := api.Options{Store: st, Audit: log, Vault: secrets.New(log, master)}
	if opt != nil {
		opt(&opts)
	}
	hs := httptest.NewServer(api.New(opts).Handler())
	t.Cleanup(hs.Close)
	if _, err := st.EnsureOrg(ctx, api.DefaultOrg); err != nil {
		t.Fatal(err)
	}
	acc, err := st.CreateAccount(ctx, "olive", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(st, api.DefaultOrg).SetMember(ctx, acc.ID, string(api.RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	const tok = "olive-test-token-value"
	sum := sha256.Sum256([]byte(tok))
	if _, err := allApps(st, api.DefaultOrg).PutAPIToken(ctx, store.APIToken{Hash: hex.EncodeToString(sum[:]), OrgID: api.DefaultOrg, AccountID: acc.ID,
		Kind: "personal", Name: "laptop", Scopes: []string{"admin"}}); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "cli.yaml")
	if err := os.WriteFile(cfg, []byte("server: "+hs.URL+"\ntoken_file: "+tokenFile+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &harness{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, runner: &fakeRunner{}, url: hs.URL, tokenFile: tokenFile}
	h.cli = &CLI{Stdin: strings.NewReader(""), Stdout: h.stdout, Stderr: h.stderr, Runner: h.runner, ConfigPath: cfg, PollInterval: time.Millisecond}
	return h, st
}

// Against a real server: the new token is printed once, works, and is in
// no listing or audit entry.
func TestTokensCreatePrintsOnce(t *testing.T) {
	h, st := realServer(t)
	ctx := context.Background()
	if code := h.run("tokens", "create", "--name", "ci", "--scope", "deploy", "--expires", "720h"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	if !strings.Contains(out, "will not be shown again") {
		t.Fatalf("output does not say the token is shown once: %q", out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	tok := strings.TrimSpace(lines[len(lines)-1])
	if len(tok) < 40 || strings.Count(out, tok) != 1 || strings.Contains(h.stderr.String(), tok) {
		t.Fatalf("token %q printed oddly: %q", tok, out)
	}
	ts, err := api.NewClient(h.url, tok).Tokens(ctx)
	if err != nil {
		t.Fatalf("new token refused: %v", err)
	}
	if len(ts) != 2 {
		t.Errorf("tokens = %+v", ts)
	}
	h.stdout.Reset()
	if code := h.run("tokens"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if strings.Contains(h.stdout.String(), tok) || !strings.Contains(h.stdout.String(), "ci") {
		t.Errorf("listing = %q", h.stdout)
	}
	es, err := audit.New(st).List(ctx, allApps(st, api.DefaultOrg), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(es)
	if strings.Contains(string(raw), tok) {
		t.Error("audit carries the token")
	}
}

// The request tokens create sends, and what it refuses before sending.
func TestTokensCreateRequest(t *testing.T) {
	h := newHarness(t)
	var got []api.TokenRequest
	h.mux.HandleFunc("POST /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		var in api.TokenRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		got = append(got, in)
		writeJSON(w, api.TokenResponse{Token: "new-tok-xyz"})
	})
	if code := h.run("tokens", "create", "--name", "ci", "--scope", "deploy", "--scope", "read", "--integration", "--expires", "720h"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	if strings.Count(out, "new-tok-xyz") != 1 {
		t.Errorf("token printed %d times: %q", strings.Count(out, "new-tok-xyz"), out)
	}
	if !strings.Contains(out, "will not be shown again") {
		t.Errorf("output does not say the token is shown once: %q", out)
	}
	if strings.Contains(h.stderr.String(), "new-tok-xyz") {
		t.Errorf("token on stderr")
	}
	if len(got) != 1 || got[0].Name != "ci" || !slices.Equal(got[0].Scopes, []api.Scope{"deploy", "read"}) ||
		!got[0].Integration || got[0].Expires != 720*time.Hour {
		t.Errorf("request = %+v", got)
	}
	// Without a scope or a name, nothing is sent.
	h.stdout.Reset()
	if code := h.run("tokens", "create", "--name", "ci"); code == 0 {
		t.Error("no scope accepted")
	}
	if code := h.run("tokens", "create", "--scope", "read"); code == 0 {
		t.Error("no name accepted")
	}
	if code := h.run("tokens", "create", "--name", "x", "--scope", "root"); code == 0 {
		t.Error("unknown scope accepted")
	}
	if len(got) != 1 {
		t.Errorf("refused commands sent %d requests", len(got)-1)
	}
}

func TestTokensListAndRevoke(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []api.TokenView{{ID: "abc123", Name: "laptop", Kind: "personal", Account: "dee", CreatedBy: "olive-the-owner", Scopes: []string{"deploy"},
			CreatedAt: time.Unix(1, 0)}})
	})
	h.mux.HandleFunc("DELETE /v1/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	if code := h.run("tokens"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "abc123") || !strings.Contains(out, "laptop") || !strings.Contains(out, "deploy") ||
		!strings.Contains(out, "CREATED BY") || !strings.Contains(out, "olive-the-owner") {
		t.Errorf("list = %q", out)
	}
	if code := h.run("tokens", "revoke", "abc123"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !slices.Contains(h.sent(), "DELETE /v1/tokens/abc123") {
		t.Errorf("sent %v", h.sent())
	}
}

func TestMembersCommands(t *testing.T) {
	h := newHarness(t)
	var role api.AccessRequest
	h.mux.HandleFunc("GET /v1/org/members", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []api.BindingView{{Account: "olive", Role: api.RoleOwner}, {Account: "dee", Role: api.RoleDeployer, App: "shop"}})
	})
	h.mux.HandleFunc("PUT /v1/org/members/{account}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&role)
		writeJSON(w, api.MemberChange{TokensRevoked: 3, SessionsRevoked: 1})
	})
	h.mux.HandleFunc("DELETE /v1/org/members/{account}", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.MemberChange{TokensRevoked: 5})
	})
	h.mux.HandleFunc("POST /v1/org/leave", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.MemberChange{TokensRevoked: 2})
	})
	if code := h.run("members"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "ACCOUNT") || !strings.Contains(out, "SCOPE") ||
		!regexp.MustCompile(`olive\s+owner\s+organisation`).MatchString(out) || !regexp.MustCompile(`dee\s+deployer\s+shop`).MatchString(out) {
		t.Errorf("members = %q", out)
	}
	if code := h.run("members", "set", "dee", "viewer"); code != 0 || role.Role != api.RoleViewer || role.Apps != nil {
		t.Fatalf("set: exit %d %s, role %+v", code, h.stderr, role)
	}
	if !strings.Contains(h.stdout.String(), "3 token(s)") {
		t.Errorf("set output = %q", h.stdout)
	}
	if code := h.run("members", "remove", "dee"); code != 0 {
		t.Fatalf("remove: exit %d %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "5 token(s)") {
		t.Errorf("remove output = %q", h.stdout)
	}
	if code := h.run("members", "leave"); code != 0 {
		t.Fatalf("leave: exit %d %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "you left") {
		t.Errorf("leave output = %q", h.stdout)
	}
	want := []string{"PUT /v1/org/members/dee", "DELETE /v1/org/members/dee", "POST /v1/org/leave"}
	for _, w := range want {
		if !slices.Contains(h.sent(), w) {
			t.Errorf("did not send %s: %v", w, h.sent())
		}
	}
}

func TestInviteCommand(t *testing.T) {
	h := newHarness(t)
	var roles []api.Role
	var apps [][]string
	h.mux.HandleFunc("POST /v1/org/invites", func(w http.ResponseWriter, r *http.Request) {
		var in api.InviteRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		roles = append(roles, in.Role)
		apps = append(apps, in.Apps)
		writeJSON(w, api.InviteResponse{Code: "invite-code-1", ExpiresAt: time.Now().Add(72 * time.Hour)})
	})
	h.mux.HandleFunc("POST /v1/platform/invites", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.InviteResponse{Code: "platform-code-2", ExpiresAt: time.Now().Add(72 * time.Hour)})
	})
	if code := h.run("invite"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if code := h.run("invite", "--role", "admin"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if code := h.run("invite", "--role", "viewer", "--app", "shop", "--app", "blog"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !slices.Equal(roles, []api.Role{api.RoleViewer, api.RoleAdmin, api.RoleViewer}) {
		t.Errorf("roles = %v", roles)
	}
	if len(apps) != 3 || apps[0] != nil || apps[1] != nil || !slices.Equal(apps[2], []string{"shop", "blog"}) {
		t.Errorf("apps = %q", apps)
	}
	if !strings.Contains(h.stdout.String(), "a viewer on shop, blog") {
		t.Errorf("output = %q", h.stdout)
	}
	if code := h.run("invite", "--platform", "--reason", "second operator"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	if strings.Count(out, "invite-code-1") != 3 || strings.Count(out, "platform-code-2") != 1 || !strings.Contains(out, "will not be shown again") {
		t.Errorf("output = %q", out)
	}
	if code := h.run("invite", "--platform", "--role", "admin", "--reason", "x"); code == 0 {
		t.Error("--platform with --role accepted")
	}
	if code := h.run("invite", "--platform"); code == 0 {
		t.Error("--platform without --reason accepted")
	}
	if code := h.run("invite", "--platform", "--app", "shop", "--reason", "x"); code == 0 {
		t.Error("--platform with --app accepted")
	}
}

func TestOrgsCommands(t *testing.T) {
	h := newHarness(t)
	var created api.CreateOrgRequest
	var renamed api.RenameOrgRequest
	h.mux.HandleFunc("POST /v1/orgs", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&created)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(api.OrgView{ID: "id1", Slug: created.Slug, Name: created.Name})
	})
	h.mux.HandleFunc("PATCH /v1/org", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&renamed)
		w.WriteHeader(http.StatusNoContent)
	})
	h.mux.HandleFunc("DELETE /v1/org", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	if code := h.run("orgs", "create", "acme", "--name", "Acme Ltd"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if created.Slug != "acme" || created.Name != "Acme Ltd" || !strings.Contains(h.stdout.String(), "acme") {
		t.Errorf("create = %+v, out %q", created, h.stdout)
	}
	if code := h.run("orgs", "rename", "--slug", "acme-co"); code != 0 || renamed.Slug != "acme-co" {
		t.Fatalf("rename: exit %d %s, %+v", code, h.stderr, renamed)
	}
	if code := h.run("orgs", "rename"); code == 0 {
		t.Error("rename with nothing accepted")
	}
	// Delete asks first; without --yes and no terminal nothing is sent.
	if code := h.run("orgs", "delete"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if slices.Contains(h.sent(), "DELETE /v1/org") {
		t.Error("delete without --yes was sent")
	}
	if code := h.run("orgs", "delete", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !slices.Contains(h.sent(), "DELETE /v1/org") {
		t.Error("delete --yes not sent")
	}
}

// allApps is a test's handle on every app of org.
func allApps(st *store.Store, org string) *store.Scoped {
	return st.For(store.NewScope(org, store.AppSet{All: true}))
}

// members set --app sends the role with the apps; unset sends the app.
func TestMembersSetApp(t *testing.T) {
	h := newHarness(t)
	var raw []byte
	h.mux.HandleFunc("PUT /v1/org/members/{account}", func(w http.ResponseWriter, r *http.Request) {
		raw, _ = io.ReadAll(r.Body)
		writeJSON(w, api.MemberChange{TokensRevoked: 1})
	})
	if code := h.run("members", "set", "dee", "deployer", "--app", "shop"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if got := strings.TrimSpace(string(raw)); got != `{"role":"deployer","apps":["shop"]}` {
		t.Errorf("body = %s", got)
	}
	if out := h.stdout.String(); !strings.Contains(out, "dee is now deployer on shop") {
		t.Errorf("output = %q", out)
	}
	if code := h.run("members", "set", "dee", "viewer", "--app", "shop", "--app", "blog"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if got := strings.TrimSpace(string(raw)); got != `{"role":"viewer","apps":["shop","blog"]}` {
		t.Errorf("body = %s", got)
	}
}

func TestMembersUnset(t *testing.T) {
	h := newHarness(t)
	var app string
	h.mux.HandleFunc("DELETE /v1/org/members/{account}/access", func(w http.ResponseWriter, r *http.Request) {
		app = r.URL.Query().Get("app")
		writeJSON(w, api.MemberChange{TokensRevoked: 2, SessionsRevoked: 1})
	})
	if code := h.run("members", "unset", "dee", "--app", "shop"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if app != "shop" || !slices.Contains(h.sent(), "DELETE /v1/org/members/dee/access?app=shop") {
		t.Errorf("app %q, sent %v", app, h.sent())
	}
	if out := h.stdout.String(); !strings.Contains(out, "2 token(s)") {
		t.Errorf("output = %q", out)
	}
	// Without --app there is nothing to unset: members remove ends access.
	if code := h.run("members", "unset", "dee"); code == 0 {
		t.Error("unset without --app succeeded")
	}
}

func TestRolesCommand(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/roles", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []api.RoleView{{ID: api.RoleOwner, Permissions: []string{"app.read", "members.manage"}},
			{ID: api.RoleViewer, Permissions: []string{"app.read"}}})
	})
	if code := h.run("roles"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	if !strings.Contains(out, "PERMISSIONS") || !regexp.MustCompile(`owner\s+app.read members.manage`).MatchString(out) ||
		!regexp.MustCompile(`viewer\s+app.read`).MatchString(out) {
		t.Errorf("roles = %q", out)
	}
}
