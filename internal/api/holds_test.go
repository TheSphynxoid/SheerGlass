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

type heldBody struct {
	Error       string `json:"error"`
	ApprovalID  string `json:"approval_id"`
	ApprovalURL string `json:"approval_url"`
}

// hold makes the agent's reveal and returns the hold's id.
func (h *holdFixture) hold(t *testing.T) string {
	t.Helper()
	code, _, body := h.call(t, h.agent.Token, "POST", revealPath, "", nil)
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
	code, hdr, body := h.call(t, h.agent.Token, "POST", revealPath, "", nil)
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
	if strings.Contains(body, sessionSecret) {
		t.Error("the secret was revealed")
	}
	hold, err := h.st.Hold(context.Background(), hb.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	if hold.State != "pending" || hold.GrantID != h.agent.GrantID || hold.AccountID != h.person.ID || hold.OrgID != org ||
		hold.Summary == "" || hold.Method != "RevealSecret" {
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
	if code, _, _ := h.call(t, h.agent.Token, "POST", revealPath, "", map[string]string{"Approval": id}); code != 403 {
		t.Errorf("unapproved ticket = %d", code)
	}
	h.approve(t, id)
	code, _, body := h.call(t, h.agent.Token, "POST", revealPath, "", map[string]string{"Approval": id})
	if code != 200 || !strings.Contains(body, sessionSecret) {
		t.Fatalf("with the ticket = %d %s", code, body)
	}
	if code, _, body := h.call(t, h.agent.Token, "POST", revealPath, "", map[string]string{"Approval": id}); code != 403 || strings.Contains(body, sessionSecret) {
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
}

func TestTicketRechecksRoleAndGrant(t *testing.T) {
	// Role lowered after approval: the secrets perm is gone.
	h := newHoldFixture(t)
	id := h.hold(t)
	h.approve(t, id)
	if err := allApps(h.st, org).SetMember(context.Background(), h.person.ID, string(RoleViewer), ""); err != nil {
		t.Fatal(err)
	}
	code, _, body := h.call(t, h.agent.Token, "POST", revealPath, "", map[string]string{"Approval": id})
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
	code, _, body = h.call(t, h.agent.Token, "POST", revealPath, "", map[string]string{"Approval": id})
	if code != 401 && code != 403 || strings.Contains(body, sessionSecret) {
		t.Errorf("after the grant was revoked = %d %s", code, body)
	}

	// Another grant of the same person cannot use the hold.
	h = newHoldFixture(t)
	id = h.hold(t)
	h.approve(t, id)
	other := putAgent(t, h.st, org, h.person.ID, []string{"read", "secrets"}, time.Time{})
	code, _, body = h.call(t, other.Token, "POST", revealPath, "", map[string]string{"Approval": id})
	if code != 403 || strings.Contains(body, sessionSecret) {
		t.Errorf("another grant = %d %s", code, body)
	}
	if got, _ := h.st.Hold(context.Background(), id); got.State != "approved" {
		t.Errorf("state = %s, want approved", got.State)
	}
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
	code, _, body := h.call(t, h.agent.Token, "POST", revealPath, "", nil)
	if code != 429 {
		t.Fatalf("21st pending hold = %d %s, want 429", code, body)
	}
	if n, _ := allApps(h.st, org).CountPendingHolds(context.Background(), h.agent.GrantID); n != 20 {
		t.Errorf("pending = %d", n)
	}
	// Another grant has its own limit.
	other := putAgent(t, h.st, org, h.person.ID, []string{"read", "secrets"}, time.Time{})
	if code, _, _ := h.call(t, other.Token, "POST", revealPath, "", nil); code != 403 {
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
	code, _, body := h.call(t, c.Token, "POST", revealPath, "", nil)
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
