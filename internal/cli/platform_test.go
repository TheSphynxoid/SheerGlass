package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// operatorServer is realServer with olive an operator (TOTP confirmed) and
// dana a viewer of the default org with TOTP confirmed.
func operatorServer(t *testing.T) (*harness, *store.Store) {
	t.Helper()
	h, st := realServer(t)
	ctx := context.Background()
	if _, err := store.Unscoped(st, "test").ExecContext(ctx, `UPDATE accounts SET operator=1, totp=2 WHERE name='olive'`); err != nil {
		t.Fatal(err)
	}
	acc, err := st.CreateAccount(ctx, "dana", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAccountTOTP(ctx, acc.ID, 2); err != nil {
		t.Fatal(err)
	}
	if err := allApps(st, api.DefaultOrg).SetMember(ctx, acc.ID, string(api.RoleViewer), ""); err != nil {
		t.Fatal(err)
	}
	return h, st
}

func TestPlatformOrgsAndAccounts(t *testing.T) {
	h, _ := operatorServer(t)
	if code := h.run("platform", "orgs"); code != 0 {
		t.Fatalf("platform orgs: exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, api.DefaultOrg) || !strings.Contains(out, "olive (owner)") {
		t.Errorf("platform orgs = %q", out)
	}
	h.stdout.Reset()
	if code := h.run("platform", "accounts"); code != 0 {
		t.Fatalf("platform accounts: exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "dana") || !strings.Contains(out, "olive") ||
		!strings.Contains(out, "WRONG CODES") || strings.Contains(out, "LOCKED") {
		t.Errorf("platform accounts = %q", out)
	}
	h.stdout.Reset()
	if code := h.run("platform", "audit"); code != 0 {
		t.Fatalf("platform audit: exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "platform.orgs") {
		t.Errorf("platform audit = %q", h.stdout)
	}
}

// The account writes need --reason; it is recorded in the platform log.
func TestPlatformAccountWritesNeedReason(t *testing.T) {
	h, st := operatorServer(t)
	ctx := context.Background()
	for _, args := range [][]string{
		{"platform", "accounts", "unlock", "dana"},
		{"platform", "accounts", "operator", "dana", "on"},
		{"platform", "accounts", "reset-totp", "dana"},
		{"platform", "accounts", "unlock", "dana", "--reason", "  "},
	} {
		if code := h.run(args...); code == 0 || !strings.Contains(h.stderr.String(), "--reason") {
			t.Errorf("%v: exit %d, stderr %q; want a refusal naming --reason", args, code, h.stderr)
		}
		h.stderr.Reset()
	}
	if es, _ := audit.New(st).List(ctx, allApps(st, "_platform"), audit.Filter{Action: "account.unlock"}); len(es) != 0 {
		t.Fatalf("a refused write was sent: %+v", es)
	}
	for _, args := range [][]string{
		{"platform", "accounts", "unlock", "dana", "--reason", "ticket 7"},
		{"platform", "accounts", "operator", "dana", "on", "--reason", "ticket 7"},
		{"platform", "accounts", "operator", "dana", "off", "--reason", "ticket 7"},
		{"platform", "accounts", "reset-totp", "dana", "--reason", "ticket 7"},
	} {
		if code := h.run(args...); code != 0 {
			t.Errorf("%v: exit %d: %s", args, code, h.stderr)
		}
	}
	es, err := audit.New(st).List(ctx, allApps(st, "_platform"), audit.Filter{Target: "dana"})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range es {
		if e.Data["reason"] != "ticket 7" {
			t.Errorf("%s: reason %v", e.Action, e.Data["reason"])
		}
		actions = append(actions, e.Action)
	}
	if strings.Join(actions, ",") != "account.unlock,account.operator,account.operator,account.totp.reset" {
		t.Errorf("platform log = %v", actions)
	}
	acc, _ := st.AccountByName(ctx, "dana")
	if acc.TOTP != 0 || acc.Operator {
		t.Errorf("dana = %+v", acc)
	}
	if code := h.run("platform", "accounts", "operator", "dana", "maybe", "--reason", "x"); code == 0 {
		t.Error("operator with neither on nor off accepted")
	}
}

// platform nodes lists every node with its organisations; grant and revoke
// change one grant through the platform routes.
func TestPlatformNodesCommand(t *testing.T) {
	h, st := operatorServer(t)
	ctx := context.Background()
	if err := st.UpsertNode(ctx, store.Node{ID: "n-box", Name: "box"}); err != nil {
		t.Fatal(err)
	}
	if err := st.GrantNode(ctx, "n-box", api.DefaultOrg, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetNodeRenames(ctx, "n-box", true); err != nil {
		t.Fatal(err)
	}
	acme, err := st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if code := h.run("platform", "nodes"); code != 0 {
		t.Fatalf("platform nodes: exit %d: %s", code, h.stderr)
	}
	lines := strings.Split(strings.TrimSpace(h.stdout.String()), "\n")
	if len(lines) != 2 || strings.Join(strings.Fields(lines[0]), " ") != "NODE STATE DOCKER DISK DATA DISK APPS ORGANISATIONS" ||
		strings.Join(strings.Fields(lines[1]), " ") != "box never seen unknown unknown 0 "+api.DefaultOrg {
		t.Errorf("platform nodes = %q", h.stdout)
	}
	h.stdout.Reset()

	if code := h.run("platform", "nodes", "grant", "box", "acme"); code != 0 {
		t.Fatalf("platform nodes grant: exit %d: %s", code, h.stderr)
	}
	if gs, _ := st.NodeGrants(ctx, "n-box"); !slices.Contains(gs, acme.ID) {
		t.Errorf("box's grants after grant = %v", gs)
	}
	// box was registered by the default organisation: acme's grant waits
	// for its approval, and the command says so.
	if out := h.stdout.String(); strings.Contains(out, "may now place") || !strings.Contains(out, "sheerglass nodes approve-key box ") {
		t.Errorf("platform nodes grant of a held node printed %q", out)
	}
	h.stdout.Reset()
	if code := h.run("platform", "nodes", "--json"); code != 0 {
		t.Fatalf("platform nodes --json: exit %d: %s", code, h.stderr)
	}
	var ns []api.PlatformNode
	if err := json.Unmarshal(h.stdout.Bytes(), &ns); err != nil {
		t.Fatalf("platform nodes --json: %v: %s", err, h.stdout)
	}
	if len(ns) != 1 || ns[0].Name != "box" || !slices.Equal(ns[0].Orgs, []string{"acme", api.DefaultOrg}) {
		t.Errorf("platform nodes --json = %+v", ns)
	}
	h.stdout.Reset()

	if code := h.run("platform", "nodes", "revoke", "box", "acme"); code != 0 {
		t.Fatalf("platform nodes revoke: exit %d: %s", code, h.stderr)
	}
	if gs, _ := st.NodeGrants(ctx, "n-box"); slices.Contains(gs, acme.ID) {
		t.Errorf("box's grants after revoke = %v", gs)
	}
	es, err := audit.New(st).List(ctx, allApps(st, "_platform"), audit.Filter{Target: "box"})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range es {
		actions = append(actions, e.Action)
	}
	if strings.Join(actions, ",") != "node.grant,node.revoke" {
		t.Errorf("platform log for box = %v", actions)
	}

	for _, args := range [][]string{
		{"platform", "nodes", "grant", "box"},
		{"platform", "nodes", "revoke", "box", "acme", "extra"},
		{"platform", "nodes", "move", "box", "acme"},
	} {
		if code := h.run(args...); code == 0 {
			t.Errorf("%v accepted", args)
		}
	}
	if code := h.run("platform", "nodes", "revoke", "box", "acme"); code == 0 || !strings.Contains(h.stderr.String(), "not granted") {
		t.Errorf("revoke of no grant: exit %d, stderr %q", code, h.stderr)
	}
}

// platform hosts sends an assignment's body to the platform route, lists
// the assignments as a table and as JSON, and unassigns by host.
func TestPlatformHostsCommand(t *testing.T) {
	h := newHarness(t)
	at := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	listed := []api.PlatformHost{{Host: "apps.example.net", Subtree: true, Org: "acme", InUse: true, CreatedAt: at, CreatedBy: "opal"}}
	var bodies []string
	h.mux.HandleFunc("PUT /v1/platform/hosts/{host}", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, r.PathValue("host")+" "+string(b))
		var req api.HostAssignRequest
		if err := json.Unmarshal(b, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, api.PlatformHost{Host: r.PathValue("host"), Subtree: req.Subtree, Org: req.Org, CreatedAt: at, CreatedBy: "opal"})
	})
	h.mux.HandleFunc("GET /v1/platform/hosts", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, listed) })
	h.mux.HandleFunc("DELETE /v1/platform/hosts/{host}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	if code := h.run("platform", "hosts", "assign", "apps.example.net", "--subtree", "--to", "acme"); code != 0 {
		t.Fatalf("platform hosts assign: exit %d: %s", code, h.stderr)
	}
	if len(bodies) != 1 || strings.TrimSpace(bodies[0]) != `apps.example.net {"org":"acme","subtree":true}` {
		t.Errorf("assign sent %q", bodies)
	}
	if got := strings.TrimSpace(h.stdout.String()); got != "apps.example.net and every name under it assigned to acme" {
		t.Errorf("assign printed %q", got)
	}
	h.stdout.Reset()

	if code := h.run("platform", "hosts"); code != 0 {
		t.Fatalf("platform hosts: exit %d: %s", code, h.stderr)
	}
	lines := strings.Split(strings.TrimSpace(h.stdout.String()), "\n")
	if len(lines) != 2 || strings.Join(strings.Fields(lines[0]), " ") != "HOST SUBTREE ORGANISATION IN USE ASSIGNED" ||
		!strings.HasPrefix(strings.Join(strings.Fields(lines[1]), " "), "apps.example.net yes acme yes ") {
		t.Errorf("platform hosts = %q", h.stdout)
	}
	h.stdout.Reset()
	if code := h.run("platform", "hosts", "--json"); code != 0 {
		t.Fatalf("platform hosts --json: exit %d: %s", code, h.stderr)
	}
	var hs []api.PlatformHost
	if err := json.Unmarshal(h.stdout.Bytes(), &hs); err != nil || len(hs) != 1 || hs[0].Host != "apps.example.net" || !hs[0].InUse {
		t.Errorf("platform hosts --json = %+v, %v", hs, err)
	}
	h.stdout.Reset()

	if code := h.run("platform", "hosts", "unassign", "apps.example.net"); code != 0 {
		t.Fatalf("platform hosts unassign: exit %d: %s", code, h.stderr)
	}
	if s := h.sent(); s[len(s)-1] != "DELETE /v1/platform/hosts/apps.example.net" {
		t.Errorf("unassign sent %v", s)
	}

	// Without --to, or with a stray argument, nothing is sent.
	n := len(h.sent())
	for _, args := range [][]string{
		{"platform", "hosts", "assign", "apps.example.net"},
		{"platform", "hosts", "unassign", "apps.example.net", "--to", "acme"},
		{"platform", "hosts", "assign", "a.example.net", "b.example.net", "--to", "acme"},
	} {
		if code := h.run(args...); code == 0 {
			t.Errorf("%v accepted", args)
		}
	}
	if len(h.sent()) != n {
		t.Errorf("a refused command sent %v", h.sent()[n:])
	}
}

// platform encryption prints each fact of the view, with the command that
// finishes it; --json is the view. Only an operator reads it.
func TestPlatformEncryptionCommand(t *testing.T) {
	h, st := operatorServer(t)
	ctx := context.Background()
	if _, err := store.Unscoped(st, "test").ExecContext(ctx, `UPDATE at_rest SET scrub='pending'`); err != nil {
		t.Fatal(err)
	}
	if code := h.run("platform", "encryption"); code != 0 {
		t.Fatalf("platform encryption: exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	for _, want := range []string{api.FactDatabase, "sudo -u sheerglass sheerglassd scrub", api.FactMasterKey, api.FactDataKeys} {
		if !strings.Contains(out, want) {
			t.Errorf("platform encryption lacks %q:\n%s", want, out)
		}
	}
	h.stdout.Reset()
	if code := h.run("platform", "encryption", "--json"); code != 0 {
		t.Fatalf("platform encryption --json: exit %d: %s", code, h.stderr)
	}
	var v api.EncryptionView
	if err := json.Unmarshal(h.stdout.Bytes(), &v); err != nil || !v.ScrubPending || v.MasterKey != "file" {
		t.Errorf("--json = %s (%v)", h.stdout, err)
	}
	if code := h.run("platform", "encryption", "extra"); code == 0 {
		t.Error("an argument is accepted")
	}
}
