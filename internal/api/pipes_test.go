package api

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Secret pipes: a secret travels inside SheerGlass while the agent only
// names it ({"from":"<app>/<NAME>"}), and a fill-in request has the person
// type a value into the web UI, never through the agent.

const pipeValue = "pipe-value-7Hq2vN9xLm"

func (h *holdFixture) putSecret(t *testing.T, app, name, value string) {
	t.Helper()
	if err := h.vault.Set(context.Background(), allApps(h.st, org), app, name, value, "owner"); err != nil {
		t.Fatal(err)
	}
}

// heldID makes the agent's call, expects a hold and returns its id.
func (h *holdFixture) heldID(t *testing.T, method, path, body string) string {
	t.Helper()
	code, _, out := h.call(t, h.agent.Token, method, path, body, nil)
	var hb heldBody
	if code != 403 || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("%s %s = %d %s, want a hold", method, path, code, out)
	}
	return hb.ApprovalID
}

func TestPipeCopiesWithoutShowingValue(t *testing.T) {
	h := newHoldFixture(t)
	h.putSecret(t, "api", "KEY", pipeValue)
	const path, body = "/v1/apps/web/secrets/KEY", `{"from":"api/KEY"}`
	id := h.heldID(t, "PUT", path, body)
	hold, err := h.st.Hold(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if hold.Summary != "copy `KEY` from `api` to `web`" {
		t.Errorf("summary = %q", hold.Summary)
	}
	if _, err := h.vault.Resolve(context.Background(), allApps(h.st, org), "web", "KEY"); err == nil {
		t.Fatal("the target was set before approval")
	}
	h.approve(t, id)
	code, hdr, out := h.call(t, h.agent.Token, "PUT", path, body, map[string]string{"Approval": id})
	if code != 204 {
		t.Fatalf("with the ticket = %d %s", code, out)
	}
	got, err := h.vault.Resolve(context.Background(), allApps(h.st, org), "web", "KEY")
	if err != nil || got != pipeValue {
		t.Fatalf("target = %q, %v", got, err)
	}
	// Nothing the agent, the person or the log sees carries the value.
	seen := out + hdr.Get("Sheerglass-Notice") + string(hold.MaskedRequest) + hold.Summary
	for _, e := range h.auditActions(t) {
		raw, _ := json.Marshal(e)
		seen += string(raw)
	}
	if strings.Contains(seen, pipeValue) {
		t.Errorf("the piped value reached output: %s", seen)
	}
	var set, piped bool
	for _, e := range h.auditActions(t) {
		set = set || (e.Action == "secret.set" && e.Target == "web/KEY")
		piped = piped || (e.Action == "secret.pipe" && e.Target == "api/KEY")
	}
	if !set || !piped {
		t.Errorf("audit: secret.set web/KEY %v, secret.pipe api/KEY %v", set, piped)
	}
	// A person's own request is not held and copies at once.
	if code, _, out := h.call(t, h.own, "PUT", "/v1/apps/web/secrets/OTHER", `{"from":"api/KEY"}`, nil); code != 204 {
		t.Errorf("a person's copy = %d %s", code, out)
	}
	// A value and a reference together, a reference to nothing, a malformed one.
	for _, b := range []string{`{"value":"x","from":"api/KEY"}`, `{"from":"api/NOPE"}`, `{"from":"api"}`, `{"from":"api/KEY/more"}`, `{"from":"_platform/TUNNEL_TOKEN"}`, `{"from":"../x/KEY"}`} {
		if code, _, out := h.call(t, h.own, "PUT", "/v1/apps/web/secrets/THIRD", b, nil); code < 400 || code == 500 {
			t.Errorf("body %s = %d %s", b, code, out)
		}
	}
	if _, err := h.vault.Resolve(context.Background(), allApps(h.st, org), "web", "THIRD"); err == nil {
		t.Error("a refused reference stored a value")
	}
}

func TestPipeCopyToBackupSecretIsHeldAndMasked(t *testing.T) {
	h := newHoldFixture(t)
	h.putSecret(t, "api", "KEY", pipeValue)
	id := h.heldID(t, "PUT", "/v1/backups/secrets/TARGET_PASSWORD", `{"from":"api/KEY"}`)
	hold, _ := h.st.Hold(context.Background(), id)
	if !strings.HasPrefix(hold.Summary, "copy `KEY` from `api` to ") {
		t.Errorf("summary = %q", hold.Summary)
	}
	// A backup secret sent as a value is held masked too: no value is stored.
	id = h.heldID(t, "PUT", "/v1/backups/secrets/TARGET_PASSWORD", `{"value":"`+pipeValue+`"}`)
	hold, _ = h.st.Hold(context.Background(), id)
	if strings.Contains(string(hold.MaskedRequest), pipeValue) {
		t.Errorf("masked request carries the value: %s", hold.MaskedRequest)
	}
}

func TestPipeNeedsSecretsRight(t *testing.T) {
	h := newHoldFixture(t, "read", "deploy")
	h.putSecret(t, "api", "KEY", pipeValue)
	code, _, out := h.call(t, h.agent.Token, "PUT", "/v1/apps/web/secrets/KEY", `{"from":"api/KEY"}`, nil)
	if code != 403 || strings.Contains(out, "approval_required") {
		t.Errorf("a deploy-only agent's pipe = %d %s", code, out)
	}
	deployOnly := putToken(t, h.st, org, h.person.ID, kindPersonal, "ci", []string{"read", "deploy"}, time.Time{})
	if code, _, out := h.call(t, deployOnly, "PUT", "/v1/apps/web/secrets/KEY", `{"from":"api/KEY"}`, nil); code != 403 {
		t.Errorf("a deploy-only token's pipe = %d %s", code, out)
	}
	// The service refuses it too, whatever the route says.
	a := Actor{Org: org, Name: "dana", Account: h.person.ID, Source: "cli", Access: testAccess(org, h.person.ID, RoleAdmin, "read", "deploy")}
	ctx := withSecretRef(context.Background(), "api/KEY")
	if _, err := h.srv.Service().SetSecret(ctx, a, "web", "KEY", ""); err == nil {
		t.Error("SetSecret piped without the secrets permission")
	}
	if _, err := h.vault.Resolve(context.Background(), allApps(h.st, org), "web", "KEY"); err == nil {
		t.Error("the target was set")
	}
}

func TestPipeOtherOrgRefused(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	o2, err := h.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(h.st, o2.ID).SetMember(ctx, h.person.ID, string(RoleAdmin), ""); err != nil {
		t.Fatal(err)
	}
	if err := h.vault.Set(ctx, allApps(h.st, o2.ID), "api", "KEY", pipeValue, "owner"); err != nil {
		t.Fatal(err)
	}
	// The reference has no organisation part, and names only this
	// organisation's secrets: the other's are not found.
	for _, b := range []string{`{"from":"api/KEY"}`, `{"from":"` + o2.ID + `/api/KEY"}`, `{"from":"acme/api/KEY"}`} {
		code, _, out := h.call(t, h.own, "PUT", "/v1/apps/web/secrets/KEY", b, nil)
		if code < 400 || code == 500 || strings.Contains(out, pipeValue) {
			t.Errorf("body %s = %d %s", b, code, out)
		}
	}
	if _, err := h.vault.Resolve(ctx, allApps(h.st, org), "web", "KEY"); err == nil {
		t.Error("another organisation's secret was copied")
	}
}

func TestFillInRequest(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	const path = "/v1/apps/web/secrets/CARD_KEY/fill"
	id := h.heldID(t, "POST", path, "")
	hold, err := h.st.Hold(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if hold.Method != "RequestSecretFill" || hold.State != "pending" || !strings.Contains(hold.Summary, "CARD_KEY") ||
		!strings.Contains(hold.Summary, "web") {
		t.Errorf("hold = %+v", hold)
	}
	if strings.Contains(string(hold.MaskedRequest), `"value"`) {
		t.Errorf("a fill hold's request has a value field: %s", hold.MaskedRequest)
	}
	// A body (a value the agent tries to carry) is refused and never held.
	if code, _, out := h.call(t, h.agent.Token, "POST", path, `{"value":"`+pipeValue+`"}`, nil); code != 400 || strings.Contains(out, pipeValue) {
		t.Errorf("a fill request with a value = %d %s", code, out)
	}
	if hs, _ := allApps(h.st, org).Holds(ctx, ""); len(hs) != 1 {
		t.Errorf("%d holds, want 1", len(hs))
	}
	svc := h.srv.Service()
	agent := Actor{Org: org, Name: "dana", Account: h.person.ID, Source: "oauth", GrantID: h.agent.GrantID, ClientID: "client-1", Access: testAccess(org, h.person.ID, RoleAdmin, "read", "secrets")}
	person := Actor{Org: org, Name: "dana", Account: h.person.ID, Source: "ui", SessionHash: "sh", Access: testAccess(org, h.person.ID, RoleAdmin, "read", "secrets")}
	state := func() string {
		v, err := svc.ApprovalState(ctx, agent, id)
		if err != nil {
			t.Fatal(err)
		}
		return v.State
	}
	if s := state(); s != "pending" {
		t.Fatalf("state = %s", s)
	}
	// A person needs a fresh code first.
	if _, err := store.Unscoped(h.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, "sh", 1, 1, h.person.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FillSecret(ctx, person, "sh", id, pipeValue); err == nil || !strings.Contains(err.Error(), "authenticator") {
		t.Errorf("fill without a fresh code = %v", err)
	}
	if err := h.st.SetReauth(ctx, "sh", time.Now()); err != nil {
		t.Fatal(err)
	}
	// An agent never fills, even on the person's session with a fresh code,
	// where the person's own fill goes through: it is refused as an agent.
	asAgent := agent
	asAgent.SessionHash = "sh"
	var se *ServiceError
	if _, err := svc.FillSecret(ctx, asAgent, "sh", id, pipeValue); !errors.As(err, &se) || se.Kind != KindForbidden || !strings.Contains(err.Error(), "agents cannot") {
		t.Errorf("an agent's fill = %v, want the refusal of an agent", err)
	}
	if _, err := h.vault.Resolve(ctx, allApps(h.st, org), "web", "CARD_KEY"); err == nil {
		t.Error("an agent filled a secret")
	}
	// Approving a fill request would run nothing: refused.
	if err := svc.ApproveHold(ctx, person, "sh", id); err == nil {
		t.Error("a fill request was approved")
	}
	if _, err := svc.FillSecret(ctx, person, "sh", id, ""); err == nil {
		t.Error("an empty value filled a secret")
	}
	// web was never deployed: the fill is its first write, and makes its
	// apps row in the same transaction (TestFirstWriteCreatesAppRow).
	webListed := func() bool {
		t.Helper()
		as, err := allApps(h.st, org).Apps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(as, func(a store.App) bool { return a.Name == "web" })
	}
	if webListed() {
		t.Fatal("web has an apps row before the fill: the first-write check below proves nothing")
	}
	if _, err := svc.FillSecret(ctx, person, "sh", id, pipeValue); err != nil {
		t.Fatal(err)
	}
	if !webListed() {
		t.Error("a filled secret on a new app made no apps row")
	} else {
		// The fill's entries name web by its id (TestAppActionsCarryAppID).
		carriesAppID(t, h.fixture, "web", "secret.set", "approval.fill")
	}
	got, err := h.vault.Resolve(ctx, allApps(h.st, org), "web", "CARD_KEY")
	if err != nil || got != pipeValue {
		t.Fatalf("filled = %q, %v", got, err)
	}
	if s := state(); s != "set" {
		t.Errorf("the agent sees %q, want set", s)
	}
	if hold, _ = h.st.Hold(ctx, id); hold.State != "used" {
		t.Errorf("hold state = %s", hold.State)
	}
	// Once only.
	if _, err := svc.FillSecret(ctx, person, "sh", id, "another"); err == nil {
		t.Error("a used fill request filled again")
	}
	if got, _ := h.vault.Resolve(ctx, allApps(h.st, org), "web", "CARD_KEY"); got != pipeValue {
		t.Error("the value changed on a second fill")
	}
	// Another person cannot fill it.
	other := putMember(t, h.st, org, "eve", RoleAdmin, false)
	id2 := h.heldID(t, "POST", path, "")
	eve := Actor{Org: org, Name: "eve", Account: other.ID, Source: "ui", SessionHash: "sh", Access: testAccess(org, other.ID, RoleAdmin, "read", "secrets")}
	if _, err := svc.FillSecret(ctx, eve, "sh", id2, "x"); err == nil {
		t.Error("someone else filled the request")
	}
	for _, e := range h.auditActions(t) {
		if raw, _ := json.Marshal(e); strings.Contains(string(raw), pipeValue) {
			t.Errorf("entry %s carries the value: %s", e.Action, raw)
		}
	}
	if e, ok := findEntry(h.auditActions(t), "approval.fill"); !ok || e.Target != id {
		t.Errorf("approval.fill entry = %+v (%v)", e, ok)
	}
}

// resolveRef reads another secret: it may be called only from the two
// methods that write a secret in SheerGlass (setSecret is SetSecret's and
// MakeApp's), so no URL, registry or webhook
// field ever takes a reference.
func TestPipesOnlyInward(t *testing.T) {
	files, err := astcheck.ParseDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var callers []string
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "resolveRef" {
					callers = append(callers, fd.Name.Name)
				}
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "resolveRef" {
					callers = append(callers, fd.Name.Name)
				}
				return true
			})
		}
	}
	slices.Sort(callers)
	if want := []string{"SetBackupSecret", "setSecret"}; !slices.Equal(callers, want) {
		t.Errorf("resolveRef is called from %v, want only %v", callers, want)
	}
}

func TestClientWaitsForApproval(t *testing.T) {
	var polls, puts atomic.Int32
	var sentApproval atomic.Value
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/apps/web/secrets/KEY", func(w http.ResponseWriter, r *http.Request) {
		puts.Add(1)
		if id := r.Header.Get("Approval"); id != "" {
			sentApproval.Store(id)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"approval_required","approval_id":"h1","approval_url":"https://sg.example.com/approvals/h1"}`))
	})
	mux.HandleFunc("GET /v1/approvals/h1", func(w http.ResponseWriter, r *http.Request) {
		state := "pending"
		if polls.Add(1) >= 3 {
			state = "approved"
		}
		w.Write([]byte(`{"id":"h1","state":"` + state + `"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := NewClient(srv.URL, "tok")

	// Without a writer the 403 is today's error.
	err := c.SetSecret(context.Background(), "web", "KEY", "v")
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != 403 || puts.Load() != 1 || polls.Load() != 0 {
		t.Fatalf("no wait: %v (puts %d, polls %d)", err, puts.Load(), polls.Load())
	}

	var out strings.Builder
	c.ApprovalWait, c.ApprovalPoll = &out, 5*time.Millisecond
	puts.Store(0)
	if err := c.SetSecret(context.Background(), "web", "KEY", "v"); err != nil {
		t.Fatal(err)
	}
	if out.String() != "approval needed: https://sg.example.com/approvals/h1\n" {
		t.Errorf("printed %q", out.String())
	}
	if sentApproval.Load() != "h1" || puts.Load() != 2 || polls.Load() < 3 {
		t.Errorf("approval %v, puts %d, polls %d", sentApproval.Load(), puts.Load(), polls.Load())
	}
}

func TestClientApprovalEnds(t *testing.T) {
	var state atomic.Value
	state.Store("denied")
	var puts atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /v1/apps/web/secrets/KEY", func(w http.ResponseWriter, r *http.Request) {
		puts.Add(1)
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"approval_required","approval_id":"h1","approval_url":"u"}`))
	})
	mux.HandleFunc("GET /v1/approvals/h1", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"id":"h1","state":"` + state.Load().(string) + `"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := NewClient(srv.URL, "tok")
	c.ApprovalWait, c.ApprovalPoll = &strings.Builder{}, 5*time.Millisecond
	if err := c.SetSecret(context.Background(), "web", "KEY", "v"); err == nil || err.Error() != "the person refused" {
		t.Errorf("denied: %v", err)
	}
	state.Store("expired")
	if err := c.SetSecret(context.Background(), "web", "KEY", "v"); err == nil || !strings.Contains(err.Error(), "ran out") {
		t.Errorf("expired: %v", err)
	}
	// Cancelling ends the wait without a second send.
	state.Store("pending")
	puts.Store(0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { // cancel once the first send was refused: the wait is on
		for puts.Load() == 0 && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	if err := c.SetSecret(ctx, "web", "KEY", "v"); err == nil || puts.Load() != 1 {
		t.Errorf("cancelled: %v (puts %d)", err, puts.Load())
	}
}

// A pipe reads its source with the caller's own rights: secrets.read on
// the source app, besides secrets.write on the target. Two organisations
// each hold apps x and y with a secret KEY in y. ada is admin on x alone
// (and an organisation admin in the other one), bea admin on x and
// deployer on y (she sees y but may not read its secrets), cal admin on x
// and on y, and dee an organisation admin whose token is limited to x.
// Whatever the path (a person's token, the service, an agent's hold and
// its ticket, the backup secret route), a source the caller cannot reach
// answers exactly as an unknown app does, a source it sees without
// secrets.read is 403 naming secrets.read, and in neither case is the
// vault read. Only cal's pipe copies. No response or audit entry, in either
// organisation, carries a value.
func TestSecretPipeNeedsSourceApp(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) {
		c.Settings["public.hostname"] = "sg.example.com"
	})
	ctx := context.Background()
	svc := f.srv.Service()
	const otherValue = "acme-pipe-value-Qw8rTz3K"
	o2, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	for o, v := range map[string]string{org: pipeValue, o2.ID: otherValue} {
		all := allApps(f.st, o)
		for _, app := range []string{"x", "y"} {
			if _, err := all.EnsureApp(ctx, app); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.vault.Set(ctx, all, "y", "KEY", v, "owner"); err != nil {
			t.Fatal(err)
		}
	}
	appBinding := func(o, role, app string) store.RoleBinding {
		return store.RoleBinding{RoleID: role, ScopeKind: store.ScopeKindApp, ScopeID: appIDOf(t, f.st, o, app)}
	}
	// member makes name in org with bindings, and a personal token of
	// theirs carrying every scope (limited to apps when given): a refusal
	// is the bindings' or the limit's, never the token's scopes.
	member := func(name string, bindings []store.RoleBinding, apps []string) string {
		acc := putMember(t, f.st, org, name, RoleAdmin, false)
		if bindings != nil {
			if err := allApps(f.st, org).SetBindings(ctx, acc.ID, bindings); err != nil {
				t.Fatal(err)
			}
		}
		tok, err := newToken()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := allApps(f.st, org).PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: org, AccountID: acc.ID, Kind: kindPersonal,
			Name: "laptop", Scopes: []string{"read", "deploy", "write", "secrets", "admin"}, Apps: apps}); err != nil {
			t.Fatal(err)
		}
		return tok
	}
	ada := member("ada", []store.RoleBinding{appBinding(org, string(RoleAdmin), "x")}, nil)
	bea := member("bea", []store.RoleBinding{appBinding(org, string(RoleAdmin), "x"), appBinding(org, string(RoleDeployer), "y")}, nil)
	cal := member("cal", []store.RoleBinding{appBinding(org, string(RoleAdmin), "x"), appBinding(org, string(RoleAdmin), "y")}, nil)
	dee := member("dee", nil, []string{appIDOf(t, f.st, org, "x")})
	adaAccount, err := svc.Authenticate(ctx, ada)
	if err != nil {
		t.Fatal(err)
	}
	// ada reads y's secrets in the other organisation: the pipe still
	// names this organisation's y alone.
	if err := allApps(f.st, o2.ID).SetMember(ctx, adaAccount.Account, string(RoleAdmin), ""); err != nil {
		t.Fatal(err)
	}

	var reads atomic.Int32
	hook := func(string) { reads.Add(1) }
	svc.beforePipeRead.Store(&hook)
	var seen strings.Builder
	call := func(tok, method, path, body string, hdr map[string]string) (int, string) {
		t.Helper()
		code, h, out := f.call(t, tok, method, path, body, hdr)
		seen.WriteString(out + h.Get("Sheerglass-Notice"))
		return code, out
	}
	const unknown = "nosuchapp"
	const setPath, backupPath = "/v1/apps/x/secrets/COPY", "/v1/backups/secrets/TARGET_PASSWORD"
	from := func(app string) string { return `{"from":"` + app + `/KEY"}` }
	// sameAsUnknown checks that a request from y answers exactly as one
	// from an unknown app, with want status, and reads no secret.
	sameAsUnknown := func(who, tok, path string, want int) {
		t.Helper()
		before := reads.Load()
		uc, ub := call(tok, "PUT", path, from(unknown), nil)
		yc, yb := call(tok, "PUT", path, from("y"), nil)
		if uc != want || yc != uc || yb != strings.ReplaceAll(ub, unknown, "y") {
			t.Errorf("%s PUT %s from y = %d %s; from an unknown app = %d %s; want %d and the same answer", who, path, yc, yb, uc, ub, want)
		}
		if want == 404 && !strings.Contains(yb, `app \"y\" not found`) {
			t.Errorf("%s PUT %s from y = %s, want app \"y\" not found", who, path, yb)
		}
		if n := reads.Load() - before; n != 0 {
			t.Errorf("%s PUT %s: the vault was read %d times", who, path, n)
		}
	}

	// A person's token, app-scoped (ada) or limited to x (dee).
	sameAsUnknown("ada", ada, setPath, 404)
	sameAsUnknown("dee", dee, setPath, 404)
	// The backup secret route is an organisation's: refused before any
	// source is looked at, the same for y as for an unknown app.
	sameAsUnknown("ada", ada, backupPath, 403)

	// bea sees y but may not read its secrets: 403 naming secrets.read.
	before := reads.Load()
	if code, out := call(bea, "PUT", setPath, from("y"), nil); code != 403 || !strings.Contains(out, "secrets.read") {
		t.Errorf("bea's pipe from y = %d %s, want 403 naming secrets.read", code, out)
	}
	if reads.Load() != before {
		t.Error("bea's refused pipe read the vault")
	}
	// A pseudo-app is never a source, for ada as for cal: parseRef refuses
	// it before any right is looked at, with the same answer for everyone.
	for _, tok := range []string{ada, cal} {
		for src, want := range map[string]int{"_platform": 403, "_accounts": 400} {
			if code, out := call(tok, "PUT", setPath, from(src), nil); code != want {
				t.Errorf("a pipe from %s = %d %s, want %d", src, code, out, want)
			}
		}
	}
	if reads.Load() != before {
		t.Error("a pipe from a pseudo-app read the vault")
	}

	// The service, called directly, answers the same.
	for _, who := range []struct {
		name, tok string
	}{{"ada", ada}, {"dee", dee}} {
		a, err := svc.Authenticate(ctx, who.tok)
		if err != nil {
			t.Fatal(err)
		}
		_, u := svc.SetSecret(withSecretRef(ctx, unknown+"/KEY"), a, "x", "COPY", "")
		_, y := svc.SetSecret(withSecretRef(ctx, "y/KEY"), a, "x", "COPY", "")
		if kindOf(u) != KindNotFound || u.Error() != `app "`+unknown+`" not found` || y == nil || kindOf(y) != KindNotFound || y.Error() != `app "y" not found` {
			t.Errorf("%s's SetSecret from y = %v; from an unknown app = %v; want both not found", who.name, y, u)
		}
	}
	if reads.Load() != before {
		t.Error("a refused SetSecret read the vault")
	}

	// ada's agent: a pipe is held whatever its source (the hold reads
	// nothing and names only what the agent sent), and its ticket answers
	// y exactly as an unknown app.
	agent := putAgent(t, f.st, org, adaAccount.Account, []string{"read", "deploy", "secrets", "write"}, time.Time{})
	used := map[string][2]any{}
	for _, app := range []string{unknown, "y"} {
		code, out := call(agent.Token, "PUT", setPath, from(app), nil)
		var hb heldBody
		if code != 403 || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
			t.Fatalf("ada's agent's pipe from %s = %d %s, want a hold", app, code, out)
		}
		if err := allApps(f.st, org).DecideHold(ctx, hb.ApprovalID, "approved", time.Now().Add(5*time.Minute)); err != nil {
			t.Fatal(err)
		}
		code, out = call(agent.Token, "PUT", setPath, from(app), map[string]string{"Approval": hb.ApprovalID})
		used[app] = [2]any{code, out}
	}
	if u, y := used[unknown], used["y"]; u[0] != 404 || y[0] != u[0] || y[1] != strings.ReplaceAll(u[1].(string), unknown, "y") {
		t.Errorf("ada's agent's ticket from y = %v; from an unknown app = %v; want 404 and the same answer", y, u)
	}
	if reads.Load() != before {
		t.Error("an agent's refused pipe read the vault")
	}
	for _, o := range []string{org, o2.ID} {
		if _, err := f.vault.Resolve(ctx, allApps(f.st, o), "x", "COPY"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("x/COPY in %s after the refused pipes: %v, want not found", o, err)
		}
	}

	// cal reads y: the pipe copies (the vault is read once).
	if code, out := call(cal, "PUT", setPath, from("y"), nil); code != 204 {
		t.Errorf("cal's pipe from y = %d %s, want 204", code, out)
	}
	if n := reads.Load() - before; n != 1 {
		t.Errorf("cal's pipe read the vault %d times, want 1", n)
	}
	if got, err := f.vault.Resolve(ctx, allApps(f.st, org), "x", "COPY"); err != nil || got != pipeValue {
		t.Errorf("x/COPY = %v, want this organisation's y/KEY", err)
	}
	if _, err := f.vault.Resolve(ctx, allApps(f.st, o2.ID), "x", "COPY"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the other organisation's x/COPY: %v, want not found", err)
	}

	// No response or audit entry, in either organisation, carries a value.
	for _, o := range []string{org, o2.ID} {
		es, err := f.log.List(ctx, allApps(f.st, o), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			raw, _ := json.Marshal(e)
			seen.Write(raw)
		}
	}
	for _, v := range []string{pipeValue, otherValue} {
		if strings.Contains(seen.String(), v) {
			t.Error("a secret value reached a response or an audit entry")
		}
	}
}
