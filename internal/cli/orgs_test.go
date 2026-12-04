package cli

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

func TestTokensCreatePrintsOnce(t *testing.T) {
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
		writeJSON(w, []api.TokenView{{ID: "abc123", Name: "laptop", Kind: "personal", Account: "dee", Scopes: []string{"deploy"},
			CreatedAt: time.Unix(1, 0)}})
	})
	h.mux.HandleFunc("DELETE /v1/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	if code := h.run("tokens"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "abc123") || !strings.Contains(out, "laptop") || !strings.Contains(out, "deploy") {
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
	var role api.SetMemberRequest
	h.mux.HandleFunc("GET /v1/org/members", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []api.MemberView{{Account: "olive", Role: api.RoleOwner}, {Account: "dee", Role: api.RoleDeployer}})
	})
	h.mux.HandleFunc("PUT /v1/org/members/{account}", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&role)
		w.WriteHeader(http.StatusNoContent)
	})
	h.mux.HandleFunc("DELETE /v1/org/members/{account}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	if code := h.run("members"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "olive") || !strings.Contains(out, "deployer") {
		t.Errorf("members = %q", out)
	}
	if code := h.run("members", "set", "dee", "viewer"); code != 0 || role.Role != api.RoleViewer {
		t.Fatalf("set: exit %d %s, role %+v", code, h.stderr, role)
	}
	if code := h.run("members", "remove", "dee"); code != 0 {
		t.Fatalf("remove: exit %d %s", code, h.stderr)
	}
	want := []string{"PUT /v1/org/members/dee", "DELETE /v1/org/members/dee"}
	for _, w := range want {
		if !slices.Contains(h.sent(), w) {
			t.Errorf("did not send %s: %v", w, h.sent())
		}
	}
}

func TestInviteCommand(t *testing.T) {
	h := newHarness(t)
	var roles []api.Role
	h.mux.HandleFunc("POST /v1/org/invites", func(w http.ResponseWriter, r *http.Request) {
		var in api.InviteRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		roles = append(roles, in.Role)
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
	if !slices.Equal(roles, []api.Role{api.RoleViewer, api.RoleAdmin}) {
		t.Errorf("roles = %v", roles)
	}
	if code := h.run("invite", "--platform"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	if strings.Count(out, "invite-code-1") != 2 || strings.Count(out, "platform-code-2") != 1 || !strings.Contains(out, "will not be shown again") {
		t.Errorf("output = %q", out)
	}
	if code := h.run("invite", "--platform", "--role", "admin"); code == 0 {
		t.Error("--platform with --role accepted")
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
