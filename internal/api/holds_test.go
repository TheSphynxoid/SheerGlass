package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// holdFixture is a box with a public hostname, an app with a secret, and
// a member whose agent and personal tokens the tests use.
type holdFixture struct {
	*fixture
	person store.Account
	agent  agentCred
	own    string
}

func newHoldFixture(t *testing.T, scopes ...string) *holdFixture {
	t.Helper()
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) {
		c.Settings["public.hostname"] = "sg.example.com"
	})
	if len(scopes) == 0 {
		scopes = []string{"read", "deploy", "secrets", "write"}
	}
	p := putMember(t, f.st, org, "dana", RoleAdmin, false)
	return &holdFixture{fixture: f, person: p, agent: putAgent(t, f.st, org, p.ID, scopes, time.Time{}),
		own: putToken(t, f.st, org, p.ID, kindPersonal, "laptop", []string{"read", "deploy", "secrets", "write"}, time.Time{})}
}

// call sends a raw request and returns the status, header and body.
func (f *fixture) call(t *testing.T, token, method, path string, body string, hdr map[string]string) (int, http.Header, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequest(method, f.http.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := f.http.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

const revealPath = "/v1/apps/galerie/secrets/SESSION_SECRET/reveal"

// The held request the hold tests use: a new value for a secret galerie
// uses, held in every mode (an agent's reveal is refused outright).
const (
	heldPath  = "/v1/apps/galerie/secrets/SESSION_SECRET"
	heldValue = "h3ld-n3w-s3cr3t"
	heldJSON  = `{"value":"` + heldValue + `"}`
)

// heldCall sends the held request with token and hdr.
func (h *holdFixture) heldCall(t *testing.T, token string, hdr map[string]string) (int, http.Header, string) {
	t.Helper()
	return h.call(t, token, "PUT", heldPath, heldJSON, hdr)
}

type heldBody struct {
	Error       string `json:"error"`
	ApprovalID  string `json:"approval_id"`
	ApprovalURL string `json:"approval_url"`
}

// hold makes the agent's reveal and returns the hold's id.
func (h *holdFixture) hold(t *testing.T) string {
	t.Helper()
	code, _, body := h.heldCall(t, h.agent.Token, nil)
	if code != 403 {
		t.Fatalf("reveal = %d %s, want 403", code, body)
	}
	var hb heldBody
	if err := json.Unmarshal([]byte(body), &hb); err != nil || hb.ApprovalID == "" {
		t.Fatalf("body = %s", body)
	}
	return hb.ApprovalID
}

func (h *holdFixture) approve(t *testing.T, id string) {
	t.Helper()
	if err := allApps(h.st, org).DecideHold(context.Background(), id, "approved", time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestRiskyAgentRequestHeld(t *testing.T) {
	h := newHoldFixture(t)
	code, hdr, body := h.heldCall(t, h.agent.Token, nil)
	if code != 403 {
		t.Fatalf("status = %d %s", code, body)
	}
	if hdr.Get("WWW-Authenticate") != "" {
		t.Errorf("WWW-Authenticate = %q", hdr.Get("WWW-Authenticate"))
	}
	var hb heldBody
	if err := json.Unmarshal([]byte(body), &hb); err != nil {
		t.Fatal(err)
	}
	if hb.Error != "approval_required" || hb.ApprovalID == "" || hb.ApprovalURL != "https://sg.example.com/approvals/"+hb.ApprovalID {
		t.Errorf("body = %s", body)
	}
	if strings.Contains(body, heldValue) {
		t.Error("the answer carries the held value")
	}
	hold, err := h.st.Hold(context.Background(), hb.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	if hold.State != "pending" || hold.GrantID != h.agent.GrantID || hold.AccountID != h.person.ID || hold.OrgID != org ||
		hold.Summary == "" || hold.Method != "SetSecret" {
		t.Errorf("hold = %+v", hold)
	}
	if d := time.Until(hold.ExpiresAt); d < 14*time.Minute || d > 15*time.Minute+time.Second {
		t.Errorf("expires in %v, want 15 minutes", d)
	}
	e, ok := findEntry(h.auditActions(t), "approval.held")
	if !ok || e.Target != hb.ApprovalID || e.Data["grant"] != h.agent.GrantID {
		t.Errorf("approval.held entry = %+v (%v)", e, ok)
	}
}

func TestPersonNotHeld(t *testing.T) {
	h := newHoldFixture(t)
	code, _, body := h.call(t, h.own, "POST", revealPath, "", nil)
	if code != 200 || !strings.Contains(body, sessionSecret) {
		t.Fatalf("a person's reveal = %d %s", code, body)
	}
	if hs, _ := allApps(h.st, org).Holds(context.Background(), ""); len(hs) != 0 {
		t.Errorf("holds = %v", hs)
	}
}

func TestTicketRunsOnce(t *testing.T) {
	h := newHoldFixture(t)
	id := h.hold(t)
	// Not yet approved.
	if code, _, _ := h.heldCall(t, h.agent.Token, map[string]string{"Approval": id}); code != 403 {
		t.Errorf("unapproved ticket = %d", code)
	}
	h.approve(t, id)
	code, _, body := h.heldCall(t, h.agent.Token, map[string]string{"Approval": id})
	if code != 204 {
		t.Fatalf("with the ticket = %d %s", code, body)
	}
	if v, err := h.vault.Resolve(context.Background(), allApps(h.st, org), "galerie", "SESSION_SECRET"); err != nil || v != heldValue {
		t.Errorf("SESSION_SECRET after the ticket = %v, want the new value", err)
	}
	if code, _, body := h.heldCall(t, h.agent.Token, map[string]string{"Approval": id}); code != 403 || strings.Contains(body, sessionSecret) {
		t.Errorf("second use = %d %s", code, body)
	}
	if hold, _ := h.st.Hold(context.Background(), id); hold.State != "used" {
		t.Errorf("state = %s", hold.State)
	}
	e, ok := findEntry(h.auditActions(t), "approval.used")
	if !ok || e.Target != id {
		t.Errorf("approval.used entry = %+v (%v)", e, ok)
	}
	for _, e := range h.auditActions(t) {
		if raw, _ := json.Marshal(e); strings.Contains(string(raw), sessionSecret) || strings.Contains(string(raw), h.agent.Token) {
			t.Errorf("entry %s carries a secret: %s", e.Action, raw)
		}
	}
}

func TestTicketRefusesChangedRequest(t *testing.T) {
	h := newHoldFixture(t)
	// A held secret: a platform secret value (PlatformApp) is risky and its value is secret.
	hold := func(value string) (int, string) {
		code, _, body := h.call(t, h.agent.Token, "PUT", "/v1/apps/"+backup.PlatformApp+"/secrets/TUNNEL_TOKEN", `{"value":"`+value+`"}`, nil)
		return code, body
	}
	code, body := hold("first-value")
	var hb heldBody
	if code != 403 || json.Unmarshal([]byte(body), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("hold = %d %s", code, body)
	}
	stored, _ := h.st.Hold(context.Background(), hb.ApprovalID)
	if strings.Contains(string(stored.MaskedRequest), "first-value") || !strings.Contains(string(stored.MaskedRequest), "••••") {
		t.Errorf("masked = %s", stored.MaskedRequest)
	}
	h.approve(t, hb.ApprovalID)
	// Any byte of the secret value changed: refused, the hold untouched.
	code, _, _ = h.call(t, h.agent.Token, "PUT", "/v1/apps/"+backup.PlatformApp+"/secrets/TUNNEL_TOKEN", `{"value":"first-valuf"}`, map[string]string{"Approval": hb.ApprovalID})
	if code != 403 {
		t.Errorf("changed value = %d", code)
	}
	// Another name, another query.
	code, _, _ = h.call(t, h.agent.Token, "PUT", "/v1/apps/"+backup.PlatformApp+"/secrets/OTHER", `{"value":"first-value"}`, map[string]string{"Approval": hb.ApprovalID})
	if code != 403 {
		t.Errorf("changed path = %d", code)
	}
	if got, _ := h.st.Hold(context.Background(), hb.ApprovalID); got.State != "approved" {
		t.Errorf("hold state = %s after refused uses, want approved", got.State)
	}
	// The same request with the ticket goes through (the handler's own verdict, not 403 approval).
	code, _, body = h.call(t, h.agent.Token, "PUT", "/v1/apps/"+backup.PlatformApp+"/secrets/TUNNEL_TOKEN", `{ "value": "first-value" }`, map[string]string{"Approval": hb.ApprovalID})
	if strings.Contains(body, "approval") || strings.Contains(body, "first-value") {
		t.Errorf("exact request = %d %s", code, body)
	}
	if got, _ := h.st.Hold(context.Background(), hb.ApprovalID); got.State != "used" {
		t.Errorf("hold state = %s, want used", got.State)
	}
	ticketRefusesAnotherApp(t)
}

func TestTicketRechecksRoleAndGrant(t *testing.T) {
	// Role lowered after approval: the secrets perm is gone.
	h := newHoldFixture(t)
	id := h.hold(t)
	h.approve(t, id)
	if err := allApps(h.st, org).SetMember(context.Background(), h.person.ID, string(RoleViewer), ""); err != nil {
		t.Fatal(err)
	}
	code, _, body := h.heldCall(t, h.agent.Token, map[string]string{"Approval": id})
	if code != 403 || strings.Contains(body, sessionSecret) {
		t.Errorf("after the role was lowered = %d %s", code, body)
	}
	if got, _ := h.st.Hold(context.Background(), id); got.State == "used" {
		t.Error("the ticket was spent after the role was lowered")
	}

	// Grant revoked after approval.
	h = newHoldFixture(t)
	id = h.hold(t)
	h.approve(t, id)
	if err := allApps(h.st, org).DeleteGrant(context.Background(), h.agent.GrantID); err != nil {
		t.Fatal(err)
	}
	code, _, body = h.heldCall(t, h.agent.Token, map[string]string{"Approval": id})
	if code != 401 && code != 403 || strings.Contains(body, sessionSecret) {
		t.Errorf("after the grant was revoked = %d %s", code, body)
	}

	// Another grant of the same person cannot use the hold.
	h = newHoldFixture(t)
	id = h.hold(t)
	h.approve(t, id)
	other := putAgent(t, h.st, org, h.person.ID, []string{"read", "secrets"}, time.Time{})
	code, _, body = h.heldCall(t, other.Token, map[string]string{"Approval": id})
	if code != 403 || strings.Contains(body, sessionSecret) {
		t.Errorf("another grant = %d %s", code, body)
	}
	if got, _ := h.st.Hold(context.Background(), id); got.State != "approved" {
		t.Errorf("state = %s, want approved", got.State)
	}
	ticketRechecksAppBinding(t)
}

func TestTicketTargetGeneration(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	if _, err := h.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	newSpec := strings.Replace(blogSpec, "nginx:1.27", "nginx:1.28", 1)
	body, _ := json.Marshal(DeployRequest{Spec: newSpec})
	code, _, resp := h.call(t, h.agent.Token, "POST", "/v1/apps/blog/deploy", string(body), nil)
	var hb heldBody
	if code != 403 || json.Unmarshal([]byte(resp), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("deploy = %d %s", code, resp)
	}
	h.approve(t, hb.ApprovalID)
	// Another deploy lands.
	if _, err := h.owner.Deploy(ctx, "blog", strings.Replace(blogSpec, "nginx:1.27", "nginx:1.29", 1), nil); err != nil {
		t.Fatal(err)
	}
	code, _, resp = h.call(t, h.agent.Token, "POST", "/v1/apps/blog/deploy", string(body), map[string]string{"Approval": hb.ApprovalID})
	if code != 403 {
		t.Errorf("after another deploy = %d %s", code, resp)
	}
	if got, _ := h.st.Hold(ctx, hb.ApprovalID); got.State == "used" {
		t.Error("the ticket ran against a moved target")
	}
}

func TestHoldLimits(t *testing.T) {
	h := newHoldFixture(t)
	for i := 0; i < 20; i++ {
		h.hold(t)
	}
	code, _, body := h.heldCall(t, h.agent.Token, nil)
	if code != 429 {
		t.Fatalf("21st pending hold = %d %s, want 429", code, body)
	}
	if n, _ := allApps(h.st, org).CountPendingHolds(context.Background(), h.agent.GrantID); n != 20 {
		t.Errorf("pending = %d", n)
	}
	// Another grant has its own limit.
	other := putAgent(t, h.st, org, h.person.ID, []string{"read", "secrets"}, time.Time{})
	if code, _, _ := h.heldCall(t, other.Token, nil); code != 403 {
		t.Errorf("another grant = %d", code)
	}

	// Concurrent holds never pass the cap.
	g := putAgent(t, h.st, org, h.person.ID, []string{"read", "secrets"}, time.Time{})
	done := make(chan bool)
	for i := 0; i < 30; i++ {
		go func() {
			ok, err := allApps(h.st, org).PutHoldCapped(context.Background(), store.ApprovalHold{ID: fmt.Sprintf("c%d", i), OrgID: org,
				GrantID: g.GrantID, AccountID: h.person.ID, Method: "RevealSecret", RequestHash: "h", State: "pending",
				CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute)}, 20)
			done <- ok && err == nil
		}()
	}
	n := 0
	for i := 0; i < 30; i++ {
		if <-done {
			n++
		}
	}
	if got, _ := allApps(h.st, org).CountPendingHolds(context.Background(), g.GrantID); got != 20 || n != 20 {
		t.Errorf("concurrent: stored %d, accepted %d, want 20", got, n)
	}

	// After its time a hold is expired, whether or not the sweeper ran.
	id := h.hold2(t, other)
	if err := allApps(h.st, org).PutHold(context.Background(), store.ApprovalHold{ID: "old", OrgID: org, GrantID: other.GrantID, AccountID: h.person.ID,
		Method: "RevealSecret", Summary: "s", RequestHash: "h", State: "pending", CreatedAt: time.Now().Add(-20 * time.Minute),
		ExpiresAt: time.Now().Add(-5 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	svc := h.srv.Service()
	a := Actor{Org: org, Name: "dana", Account: h.person.ID, Access: testAccess(org, h.person.ID, RoleAdmin, "read"), GrantID: other.GrantID, Source: "oauth", ClientID: "client-1", ClientName: "Claude Code"}
	v, err := svc.ApprovalState(context.Background(), a, "old")
	if err != nil || v.State != "expired" {
		t.Errorf("old hold = %+v, %v", v, err)
	}
	if v, err := svc.ApprovalState(context.Background(), a, id); err != nil || v.State != "pending" {
		t.Errorf("fresh hold = %+v, %v", v, err)
	}
}

func (h *holdFixture) hold2(t *testing.T, c agentCred) string {
	t.Helper()
	code, _, body := h.heldCall(t, c.Token, nil)
	var hb heldBody
	if code != 403 || json.Unmarshal([]byte(body), &hb) != nil {
		t.Fatalf("hold = %d %s", code, body)
	}
	return hb.ApprovalID
}

func TestApprovalStateOwnGrantOnly(t *testing.T) {
	h := newHoldFixture(t)
	id := h.hold(t)
	get := func(token string) (int, string) {
		code, _, body := h.call(t, token, "GET", "/v1/approvals/"+id, "", nil)
		return code, body
	}
	code, body := get(h.agent.Token)
	var v ApprovalStateView
	if code != 200 || json.Unmarshal([]byte(body), &v) != nil || v.State != "pending" || v.Summary == "" || v.ExpiresAt.IsZero() {
		t.Fatalf("own grant = %d %s", code, body)
	}
	if code, _ := get(h.own); code != 200 {
		t.Errorf("the person's own token = %d", code)
	}
	other := putAgent(t, h.st, org, h.person.ID, []string{"read"}, time.Time{})
	if code, _ := get(other.Token); code != 404 {
		t.Errorf("another grant = %d, want 404", code)
	}
	eve := putMember(t, h.st, org, "eve", RoleAdmin, false)
	eveAgent := putAgent(t, h.st, org, eve.ID, []string{"read"}, time.Time{})
	if code, _ := get(eveAgent.Token); code != 404 {
		t.Errorf("another person's agent = %d, want 404", code)
	}
	eveOwn := putToken(t, h.st, org, eve.ID, kindPersonal, "eve", []string{"read"}, time.Time{})
	if code, _ := get(eveOwn); code != 404 {
		t.Errorf("another person = %d, want 404", code)
	}
	if code, _ := get(h.agent.Token + "x"); code != 401 {
		t.Errorf("bad token = %d", code)
	}
	if code, _, _ := h.call(t, h.agent.Token, "GET", "/v1/approvals/nope", "", nil); code != 404 {
		t.Errorf("unknown = %d", code)
	}
}

func TestStoredHoldCarriesNoSecretWhateverTheCase(t *testing.T) {
	h := newHoldFixture(t)
	for _, body := range []string{`{"Value":"c4se-s3cret"}`, `{"VALUE":"c4se-s3cret"}`, `{"value":"c4se-s3cret","Value":"c4se-s3cret"}`} {
		code, _, _ := h.call(t, h.agent.Token, "PUT", "/v1/apps/"+backup.PlatformApp+"/secrets/TUNNEL_TOKEN", body, nil)
		if code != 403 {
			t.Fatalf("%s = %d", body, code)
		}
	}
	hs, err := allApps(h.st, org).Holds(context.Background(), "")
	if err != nil || len(hs) != 3 {
		t.Fatalf("holds = %d, %v", len(hs), err)
	}
	for _, hd := range hs {
		raw, _ := json.Marshal(hd)
		if strings.Contains(string(raw), "c4se-s3cret") {
			t.Errorf("a stored hold carries the secret: %s", raw)
		}
	}
}

// scopedHolds is the scope fixture with a person whose agent's held
// requests the app tests approve: pat, deployer on x alone, through a web
// session that has just proved its authenticator.
type scopedHolds struct {
	*scopedReads
	pat    store.Account
	agent  agentCred
	person Actor
	xID    string
}

func newScopedHolds(t *testing.T, role Role, scopes ...string) *scopedHolds {
	t.Helper()
	r := newScopedReads(t)
	ctx := context.Background()
	h := &scopedHolds{scopedReads: r, xID: appIDOf(t, r.f.st, org, "x")}
	h.pat = putMember(t, r.f.st, org, "pat", role, false)
	h.bind(t, "x")
	h.agent = putAgent(t, r.f.st, org, h.pat.ID, scopes, time.Time{})
	if _, err := store.Unscoped(r.f.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, "sh-pat", 1, 1, h.pat.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.f.st.SetReauth(ctx, "sh-pat", time.Now()); err != nil {
		t.Fatal(err)
	}
	h.person = Actor{Org: org, Name: "pat", Account: h.pat.ID, SessionHash: "sh-pat", Source: "ui",
		Access: testAccess(org, h.pat.ID, role)}
	return h
}

// bind makes pat's only binding deployer on app ("" for pat's role on the
// organisation, as putMember set it).
func (h *scopedHolds) bind(t *testing.T, app string) {
	t.Helper()
	if err := allApps(h.f.st, org).SetBindings(context.Background(), h.pat.ID, []store.RoleBinding{{RoleID: string(RoleDeployer),
		ScopeKind: store.ScopeKindApp, ScopeID: appIDOf(t, h.f.st, org, app)}}); err != nil {
		t.Fatal(err)
	}
}

// holdDeploy makes the agent's deploy of x with a new image, which is
// held, and returns the hold and the request's body.
func (h *scopedHolds) holdDeploy(t *testing.T) (store.ApprovalHold, string) {
	t.Helper()
	body := jsonBody(DeployRequest{Spec: strings.Replace(scopedSpec("x", "x.example.net"), "nginx:1.27", "nginx:1.28", 1)})
	code, _, out := h.f.call(t, h.agent.Token, "POST", "/v1/apps/x/deploy", body, nil)
	var hb heldBody
	if code != 403 || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("deploy of x = %d %s, want a hold", code, out)
	}
	hold, err := h.f.st.Hold(context.Background(), hb.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	if hold.AppID != h.xID {
		t.Errorf("the hold names app %q, want x (%s)", hold.AppID, h.xID)
	}
	return hold, body
}

// ticketRechecksAppBinding is TestTicketRechecksRoleAndGrant for an
// app-scoped person: their ticket is checked against their binding on the
// hold's app at approval and at use: removed before approval, the approval
// is refused; removed after it, the ticket is refused (holdRefused) and
// not spent, even when the binding goes between the request's own check
// and the ticket.
func ticketRechecksAppBinding(t *testing.T) {
	ctx := context.Background()

	// Removed before approval: refused, the hold still pending.
	h := newScopedHolds(t, RoleViewer, "read", "deploy")
	hold, _ := h.holdDeploy(t)
	h.bind(t, "y")
	if err := h.svc.ApproveHold(ctx, h.person, "sh-pat", hold.ID); err != errHoldNotAllowed {
		t.Errorf("approving after the x binding went = %v, want errHoldNotAllowed", err)
	}
	if got, _ := h.f.st.Hold(ctx, hold.ID); got.State != "pending" {
		t.Errorf("hold state = %s, want pending", got.State)
	}

	// Removed after approval, before the agent sends the request again:
	// refused (the route answers x as unknown now), not spent.
	h = newScopedHolds(t, RoleViewer, "read", "deploy")
	hold, body := h.holdDeploy(t)
	if err := h.svc.ApproveHold(ctx, h.person, "sh-pat", hold.ID); err != nil {
		t.Fatal(err)
	}
	h.bind(t, "y")
	if code, _, out := h.f.call(t, h.agent.Token, "POST", "/v1/apps/x/deploy", body, map[string]string{"Approval": hold.ID}); code != 404 {
		t.Errorf("deploy with the ticket after the binding went = %d %s, want the route's 404 for x", code, out)
	}
	if got, _ := h.f.st.Hold(ctx, hold.ID); got.State != "approved" {
		t.Errorf("hold state = %s, want approved (not spent)", got.State)
	}

	// Removed between the request's own check and the ticket: the ticket
	// is refused with holdRefused, not spent, and nothing is deployed.
	h = newScopedHolds(t, RoleViewer, "read", "deploy")
	hold, body = h.holdDeploy(t)
	if err := h.svc.ApproveHold(ctx, h.person, "sh-pat", hold.ID); err != nil {
		t.Fatal(err)
	}
	before, err := allApps(h.f.st, org).Deployments(ctx, "x")
	if err != nil {
		t.Fatal(err)
	}
	unbind := func() { h.bind(t, "y") }
	h.svc.beforeTicketTx.Store(&unbind)
	t.Cleanup(func() { h.svc.beforeTicketTx.Store(nil) })
	code, _, out := h.f.call(t, h.agent.Token, "POST", "/v1/apps/x/deploy", body, map[string]string{"Approval": hold.ID})
	h.svc.beforeTicketTx.Store(nil)
	if code != 403 || !strings.Contains(out, "this approval does not cover this request") {
		t.Errorf("deploy with the ticket, the binding gone meanwhile = %d %s, want 403 holdRefused", code, out)
	}
	if got, _ := h.f.st.Hold(ctx, hold.ID); got.State != "approved" {
		t.Errorf("hold state = %s, want approved (not spent)", got.State)
	}
	if after, _ := allApps(h.f.st, org).Deployments(ctx, "x"); len(after) != len(before) {
		t.Errorf("x has %d deployments, had %d: the refused ticket deployed", len(after), len(before))
	}

	// The binding kept: the ticket runs, once.
	h = newScopedHolds(t, RoleViewer, "read", "deploy")
	hold, body = h.holdDeploy(t)
	if err := h.svc.ApproveHold(ctx, h.person, "sh-pat", hold.ID); err != nil {
		t.Fatal(err)
	}
	if code, _, out := h.f.call(t, h.agent.Token, "POST", "/v1/apps/x/deploy", body, map[string]string{"Approval": hold.ID}); code < 200 || code > 299 {
		t.Errorf("deploy with the ticket = %d %s, want it to run", code, out)
	}
	if got, _ := h.f.st.Hold(ctx, hold.ID); got.State != "used" {
		t.Errorf("hold state = %s, want used", got.State)
	}
}

// ticketRefusesAnotherApp is TestTicketRefusesChangedRequest across apps:
// a ticket for a new value of x's secret, sent for y's, is refused and
// stays unspent; on x it runs.
func ticketRefusesAnotherApp(t *testing.T) {
	r := newScopedReads(t)
	f := r.f
	ctx := context.Background()
	ada := putMember(t, f.st, org, "ada", RoleAdmin, false)
	agent := putAgent(t, f.st, org, ada.ID, []string{"read", "secrets"}, time.Time{})
	code, _, out := f.call(t, agent.Token, "PUT", "/v1/apps/x/secrets/KEY", `{"value":"ticket-new-value"}`, nil)
	var hb heldBody
	if code != 403 || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("set x KEY = %d %s, want a hold", code, out)
	}
	if hold, _ := f.st.Hold(ctx, hb.ApprovalID); hold.AppID != appIDOf(t, f.st, org, "x") {
		t.Errorf("hold app = %q, want x's id", hold.AppID)
	}
	if err := allApps(f.st, org).DecideHold(ctx, hb.ApprovalID, "approved", time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	code, _, out = f.call(t, agent.Token, "PUT", "/v1/apps/y/secrets/KEY", `{"value":"ticket-new-value"}`, map[string]string{"Approval": hb.ApprovalID})
	if code != 403 || !strings.Contains(out, "this approval does not cover this request") || strings.Contains(out, "value-of-y") {
		t.Errorf("x's ticket on y = %d %s, want 403 holdRefused", code, out)
	}
	if got, _ := f.st.Hold(ctx, hb.ApprovalID); got.State != "approved" {
		t.Errorf("hold state = %s after y, want approved", got.State)
	}
	// x made again (another id, the same name): the same request is
	// refused, the ticket unspent.
	db := store.Unscoped(f.st, "test")
	xID := appIDOf(t, f.st, org, "x")
	if _, err := db.ExecContext(ctx, `UPDATE apps SET id='x-again' WHERE id=?`, xID); err != nil {
		t.Fatal(err)
	}
	code, _, out = f.call(t, agent.Token, "PUT", "/v1/apps/x/secrets/KEY", `{"value":"ticket-new-value"}`, map[string]string{"Approval": hb.ApprovalID})
	if code != 403 || !strings.Contains(out, "this approval does not cover this request") || strings.Contains(out, "value-of-x") {
		t.Errorf("x's ticket on x made again = %d %s, want 403 holdRefused", code, out)
	}
	if _, err := db.ExecContext(ctx, `UPDATE apps SET id=? WHERE id='x-again'`, xID); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.st.Hold(ctx, hb.ApprovalID); got.State != "approved" {
		t.Errorf("hold state = %s after x made again, want approved", got.State)
	}
	code, _, out = f.call(t, agent.Token, "PUT", "/v1/apps/x/secrets/KEY", `{"value":"ticket-new-value"}`, map[string]string{"Approval": hb.ApprovalID})
	if code != 204 {
		t.Errorf("x's ticket on x = %d %s", code, out)
	}
	if v, err := f.vault.Resolve(ctx, allApps(f.st, org), "y", "KEY"); err != nil || v != "value-of-y" {
		t.Errorf("y's KEY changed: %v", err)
	}
}

// A hold names the app its request acts on: the route's {app}, the app of
// the record an id route names (as the agent's handle sees it), the app an
// on-demand backup's body names; none for an app that does not exist or
// that the agent cannot see.
func TestHoldAppID(t *testing.T) {
	r := newScopedReads(t)
	ctx := context.Background()
	xID, yID := appIDOf(t, r.f.st, org, "x"), appIDOf(t, r.f.st, org, "y")
	srv := r.f.srv
	for _, c := range []struct {
		who  Actor
		req  HeldRequest
		want string
	}{
		{r.owner, HeldRequest{Pattern: "POST /v1/apps/{app}/deploy", Path: map[string]string{"app": "x"}}, xID},
		{r.owner, HeldRequest{Pattern: "POST /v1/apps/{app}/deploy", Path: map[string]string{"app": "nosuch"}}, ""},
		{r.owner, HeldRequest{Pattern: "POST /v1/runs/{id}/stop", Path: map[string]string{"id": r.yRun}}, yID},
		{r.owner, HeldRequest{Pattern: "GET /v1/runs/{id}/output", Path: map[string]string{"id": r.yRun}}, yID},
		{r.owner, HeldRequest{Pattern: "GET /v1/deployments/{id}", Path: map[string]string{"id": r.yDep}}, yID},
		{r.owner, HeldRequest{Pattern: "GET /v1/imports/{id}", Path: map[string]string{"id": r.yImport}}, yID},
		{r.owner, HeldRequest{Pattern: "GET /v1/runs/{id}", Path: map[string]string{"id": "rn-shop-x"}}, ""},
		{r.dee, HeldRequest{Pattern: "POST /v1/runs/{id}/stop", Path: map[string]string{"id": r.yRun}}, ""},
		{r.owner, HeldRequest{Pattern: "POST /v1/backups/run", Body: []byte(`{"app":"x","resource":"db"}`)}, xID},
		{r.owner, HeldRequest{Pattern: "PUT /v1/settings", Body: []byte(`{"app":"x"}`)}, ""},
	} {
		got, err := srv.holdAppID(ctx, c.who, c.req)
		if err != nil || got != c.want {
			t.Errorf("%s %v by %s = %q %v, want %q", c.req.Pattern, c.req.Path, c.who.Name, got, err, c.want)
		}
	}
}
