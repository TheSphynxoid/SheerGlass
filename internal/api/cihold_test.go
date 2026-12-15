package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// CI holds (Ruling 14): a risky spec-mode CI deploy waits for a person of
// the organisation who holds deploy on the app and ci.manage, in a web
// session; the workflow re-sends it with a fresh token and the header
// Approval: <id>, and the ticket is spent once, for that rule version,
// commit and request alone.

// ciShopDomainSpec is shop with a public domain on web: a risky change of
// the app as deployed (it has none).
const ciShopDomainSpec = ciShopSpec + `    expose:
      port: 8080
      domain: shop.example.net
`

// ciHeldWire is the 403 answer of a held CI deploy.
type ciHeldWire struct {
	Error       string `json:"error"`
	Code        string `json:"code"`
	ID          string `json:"id"`
	State       string `json:"state"`
	Follow      string `json:"follow"`
	ApprovalID  string `json:"approval_id"`
	ApprovalURL string `json:"approval_url"`
}

// specReq is a spec-mode deploy of shop with the spec sp and web's image
// of seed.
func specReq(sp, seed string) CIDeployRequest {
	req := shopReq(seed)
	req.Spec = sp
	return req
}

// ciHeldAnswer checks a is a held CI deploy's answer and returns it.
func ciHeldAnswer(t *testing.T, a ciAnswer) ciHeldWire {
	t.Helper()
	var b ciHeldWire
	if a.status != http.StatusForbidden || json.Unmarshal(a.body, &b) != nil || b.Code != CodeApprovalRequired ||
		b.ApprovalID == "" || !strings.HasPrefix(b.Follow, "sgf_") || b.State != store.CIHeld || b.ID == "" {
		t.Fatalf("answer %d %s, want 403 approval_required with an approval id and a follow handle", a.status, a.body)
	}
	if b.Error != ciHeldMessage(b.ApprovalURL) || !strings.Contains(b.Error, b.ApprovalURL) {
		t.Errorf("a held answer's error is %q, want a message naming %s", b.Error, b.ApprovalURL)
	}
	if cc := a.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("a held answer, which carries the follow handle, has Cache-Control %q", cc)
	}
	return b
}

// holdShop sends a risky spec-mode deploy of shop and returns its answer.
func (c *ciFixture) holdShop(t *testing.T) ciHeldWire {
	t.Helper()
	return c.holdReq(t, specReq(ciShopDomainSpec, "v2"))
}

// holdReq sends req, a risky spec-mode deploy, and returns its answer.
func (c *ciFixture) holdReq(t *testing.T, req CIDeployRequest) ciHeldWire {
	t.Helper()
	return ciHeldAnswer(t, c.post(t, c.mintCI(t, nil), req))
}

// person is a member name of the fixture's organisation with role, at
// organisation scope or, with app, on that app alone, signed in to a web
// session (sh-<name>) that has just proved its authenticator.
func (c *ciFixture) person(t *testing.T, name string, role Role, app string) Actor {
	t.Helper()
	ctx := context.Background()
	acc := putMember(t, c.f.st, org, name, role, false)
	if app != "" {
		if err := c.sc.SetBindings(ctx, acc.ID, []store.RoleBinding{{RoleID: string(role), ScopeKind: store.ScopeKindApp,
			ScopeID: appIDOf(t, c.f.st, org, app)}}); err != nil {
			t.Fatal(err)
		}
	}
	sh := "sh-" + name
	if _, err := store.Unscoped(c.f.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, sh, 1, 1, acc.ID); err != nil {
		t.Fatal(err)
	}
	if err := c.f.st.SetReauth(ctx, sh, c.clock.Now()); err != nil {
		t.Fatal(err)
	}
	return c.actorOf(t, name, acc.ID)
}

// actorOf is the web session actor of the member account, with its
// access as stored now.
func (c *ciFixture) actorOf(t *testing.T, name, account string) Actor {
	t.Helper()
	p, err := c.svc.loadAccess(context.Background(), org, account)
	if err != nil {
		t.Fatal(err)
	}
	return Actor{Org: org, Name: name, Account: account, SessionHash: "sh-" + name, Source: "ui", Access: p}
}

// approval finds hold id among what a's Approvals page lists.
func (c *ciFixture) approval(t *testing.T, a Actor, id string) (HoldView, bool) {
	t.Helper()
	vs, err := c.svc.Approvals(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		if v.ID == id {
			return v, true
		}
	}
	return HoldView{}, false
}

// resend is the workflow's re-send of req with a fresh token (claims laid
// over the recorded ones) and the header Approval: id.
func (c *ciFixture) resend(t *testing.T, id string, claims map[string]any, req CIDeployRequest) ciAnswer {
	t.Helper()
	return c.postWith(t, c.mintCI(t, claims), req, map[string]string{"Approval": id})
}

// wantApprovalRefused checks a is 403 approval_refused with holdRefused.
func wantApprovalRefused(t *testing.T, what string, a ciAnswer) {
	t.Helper()
	e := a.errorBody(t)
	if a.status != http.StatusForbidden || e.Code != CodeApprovalRefused || e.Error != holdRefused {
		t.Errorf("%s: answered %d %s, want 403 approval_refused (%s)", what, a.status, a.body, holdRefused)
	}
}

// TestCIImagesNeverHeld: new digests are never held, by a rule in mode
// images or by one in mode spec that sends no spec.
func TestCIImagesNeverHeld(t *testing.T) {
	c := newCIFixture(t, nil)
	c.rule(t, "deploy-shop", nil)
	if got := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t); got.State != store.CIQueued {
		t.Errorf("mode images answered state %q, want queued", got.State)
	}
	c.specRule(t, nil)
	if got := c.post(t, c.mintCI(t, nil), shopReq("v3")).accepted(t); got.State != store.CIQueued {
		t.Errorf("mode spec with no spec answered state %q, want queued", got.State)
	}
	// The spec as stored, with new digests: no new domain, secret, job...
	if got := c.post(t, c.mintCI(t, nil), specReq(ciShopSpec, "v4")).accepted(t); got.State != store.CIQueued {
		t.Errorf("mode spec with the stored spec answered state %q, want queued", got.State)
	}
	if hs, err := c.sc.Holds(context.Background(), ""); err != nil || len(hs) != 0 {
		t.Errorf("holds = %+v, %v; want none", hs, err)
	}
}

// TestCISpecRiskyHeld: mode spec adding a domain is held: the answer
// carries the approval and the follow handle, following shows it held with
// the approval pending, the token is spent, and nothing is deployed.
func TestCISpecRiskyHeld(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.specRule(t, nil)
	before := len(c.deployments(t))
	b := c.holdShop(t)
	if b.ApprovalURL != "https://"+ciBoxHost+"/approvals/"+b.ApprovalID {
		t.Errorf("approval_url = %q", b.ApprovalURL)
	}
	h, err := c.f.st.Hold(ctx, b.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := c.sc.CIRule(ctx, "cr-deploy-shop")
	if err != nil {
		t.Fatal(err)
	}
	if h.OrgID != org || h.GrantID != "" || h.AccountID != "" || h.State != "pending" || h.AppID != c.shopID ||
		h.CIRule != "cr-deploy-shop:"+strconv.FormatInt(rule.Version, 10) || h.CISHA != ciSHA || h.RequestHash == "" ||
		!strings.Contains(h.Summary, "domain") || !h.ExpiresAt.Equal(c.clock.Now().Add(holdTTL)) {
		t.Errorf("hold = %+v", h)
	}
	row := c.wantState(t, b.ID, store.CIHeld)
	if row.HoldID != b.ApprovalID {
		t.Errorf("the row's hold is %q, want %q", row.HoldID, b.ApprovalID)
	}
	v := c.follow(t, b.Follow)
	if v.State != store.CIHeld || v.Approval == nil || v.Approval.State != "pending" || v.Approval.ID != b.ApprovalID {
		t.Errorf("follow = %+v (approval %+v), want held with the approval pending", v, v.Approval)
	}
	c.tick(t)
	c.wantState(t, b.ID, store.CIHeld)
	if n := len(c.deployments(t)); n != before {
		t.Errorf("%d deployments after a held deploy, want %d", n, before)
	}
	if e, ok := findEntry(c.entries(t, org, "approval.held"), "approval.held"); !ok || e.Target != b.ApprovalID ||
		e.Actor != "ci:deploy-shop" {
		t.Errorf("approval.held = %+v (%v)", e, ok)
	}
}

// TestCIHoldDeciders: of the people with a web session, an admin (deploy
// on shop and ci.manage) sees the hold and may approve it, recorded as
// its decider; a deployer (no ci.manage) and an owner bound on another app
// alone neither see it nor reach it (404).
func TestCIHoldDeciders(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.specRule(t, nil)
	ada := c.person(t, "ada", RoleAdmin, "")
	dev := c.person(t, "dev", RoleDeployer, "")
	olly := c.person(t, "olly", RoleOwner, "blog")
	b := c.holdShop(t)

	v, ok := c.approval(t, ada, b.ApprovalID)
	if !ok || !v.CanDecide || v.App != "shop" || v.CI == nil || v.CI.Repository != "acme/shop" || v.CI.SHA != ciSHA ||
		v.CI.Rule != "deploy-shop" {
		t.Errorf("the admin's Approvals show %+v (CI %+v, listed %v), want the hold, decidable, with its run", v, v.CI, ok)
	}
	for _, who := range []Actor{dev, olly} {
		if _, ok := c.approval(t, who, b.ApprovalID); ok {
			t.Errorf("%s sees the CI hold", who.Name)
		}
		err := c.svc.ApproveHold(ctx, who, who.SessionHash, b.ApprovalID)
		var se *ServiceError
		if !errors.As(err, &se) || se.Kind != KindNotFound {
			t.Errorf("%s approving = %v, want not found", who.Name, err)
		}
		err = c.svc.DenyHold(ctx, who, who.SessionHash, b.ApprovalID)
		if !errors.As(err, &se) || se.Kind != KindNotFound {
			t.Errorf("%s denying = %v, want not found", who.Name, err)
		}
		if _, err := c.svc.ApprovalState(ctx, who, b.ApprovalID); !errors.As(err, &se) || se.Kind != KindNotFound {
			t.Errorf("%s reading the approval = %v, want not found", who.Name, err)
		}
	}
	if err := c.svc.ApproveHold(ctx, ada, ada.SessionHash, b.ApprovalID); err != nil {
		t.Fatalf("the admin approving: %v", err)
	}
	h, err := c.f.st.Hold(ctx, b.ApprovalID)
	if err != nil || h.State != "approved" || h.DecidedBy != ada.Account {
		t.Errorf("hold = %+v, %v; want approved by the admin", h, err)
	}
	if st, err := c.svc.ApprovalState(ctx, ada, b.ApprovalID); err != nil || st.State != "approved" {
		t.Errorf("the admin reads the approval as %+v, %v; want approved", st, err)
	}
	if v := c.follow(t, b.Follow); v.State != store.CIHeld || v.Approval == nil || v.Approval.State != "approved" {
		t.Errorf("follow = %+v (approval %+v), want held, approved", v, v.Approval)
	}
}

// TestCIHoldSingleUse: an approved CI hold's ticket queues the deploy for
// the re-send with a fresh token and the same request, once; a re-send of
// another commit, another spec, under the rule changed since, or after the
// approver lost ci.manage is refused (holdRefused) and spends nothing.
func TestCIHoldSingleUse(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.specRule(t, nil)
	ada := c.person(t, "ada", RoleAdmin, "")
	approve := func(id string) {
		t.Helper()
		if err := c.svc.ApproveHold(ctx, ada, ada.SessionHash, id); err != nil {
			t.Fatal(err)
		}
	}
	req := specReq(ciShopDomainSpec, "v2")
	b := c.holdShop(t)
	approve(b.ApprovalID)

	wantApprovalRefused(t, "another commit", c.resend(t, b.ApprovalID, map[string]any{"sha": strings.Repeat("a", 40)}, req))
	wantApprovalRefused(t, "another spec", c.resend(t, b.ApprovalID, nil,
		specReq(strings.Replace(ciShopDomainSpec, "MODE: live", "MODE: test", 1), "v2")))
	wantApprovalRefused(t, "other images", c.resend(t, b.ApprovalID, nil, specReq(ciShopDomainSpec, "v3")))
	wantApprovalRefused(t, "an unknown approval", c.resend(t, "no-such-hold", nil, req))
	if check, _ := c.lastRefusal(t, org); check != "approval" {
		t.Errorf("a refused approval is audited with check %q, want approval", check)
	}

	got := c.resend(t, b.ApprovalID, nil, req).accepted(t)
	if got.ID != b.ID || got.State != store.CIQueued || !strings.HasPrefix(got.Follow, "sgf_") {
		t.Errorf("the re-send answered %+v, want the held deploy %s queued with a follow handle", got, b.ID)
	}
	if v := c.follow(t, got.Follow); v.State != store.CIQueued || v.Approval == nil || v.Approval.State != "used" {
		t.Errorf("follow = %+v (approval %+v), want queued, the approval used", v, v.Approval)
	}
	if e, ok := findEntry(c.entries(t, org, "approval.used"), "approval.used"); !ok || e.Target != b.ApprovalID {
		t.Errorf("approval.used = %+v (%v)", e, ok)
	}
	wantApprovalRefused(t, "a third send", c.resend(t, b.ApprovalID, nil, req))
	markDone(t, c.f, "shop")
	c.tick(t)
	c.wantState(t, b.ID, store.CIStarted)

	// shop now serves shop.example.net: another domain is the risky
	// change of the holds that follow.
	req = specReq(strings.Replace(ciShopDomainSpec, "shop.example.net", "shop2.example.net", 1), "v2")

	// The rule changed (its version moved) since the hold.
	b = c.holdReq(t, req)
	approve(b.ApprovalID)
	c.specRule(t, nil)
	wantApprovalRefused(t, "after the rule changed", c.resend(t, b.ApprovalID, nil, req))
	c.wantState(t, b.ID, store.CIHeld)

	// The approver lost ci.manage (now a deployer) since approving.
	b = c.holdReq(t, req)
	approve(b.ApprovalID)
	if err := c.sc.SetBindings(ctx, ada.Account, []store.RoleBinding{{RoleID: string(RoleDeployer), ScopeKind: store.ScopeKindOrg}}); err != nil {
		t.Fatal(err)
	}
	wantApprovalRefused(t, "after the approver lost ci.manage", c.resend(t, b.ApprovalID, nil, req))
	if h, err := c.f.st.Hold(ctx, b.ApprovalID); err != nil || h.State != "approved" {
		t.Errorf("hold = %+v, %v; want still approved (a refused ticket is not spent)", h, err)
	}
	c.wantState(t, b.ID, store.CIHeld)
}

// TestCIHoldNeverAddsSecret: a spec adding a secret reference is refused at
// acceptance (the CI actor holds no secrets.read), never held.
func TestCIHoldNeverAddsSecret(t *testing.T) {
	c := newCIFixture(t, nil)
	c.specRule(t, nil)
	sp := strings.Replace(ciShopDomainSpec, "      MODE: live\n", "      MODE: live\n    secrets: [DB_PASSWORD]\n", 1)
	a := c.post(t, c.mintCI(t, nil), specReq(sp, "v2"))
	if e := a.errorBody(t); a.status != http.StatusForbidden || e.Code == CodeApprovalRequired ||
		!strings.Contains(e.Error, "secrets.read") || !strings.Contains(e.Error, "DB_PASSWORD") {
		t.Errorf("a spec adding a secret answered %d %s, want 403 naming DB_PASSWORD and secrets.read", a.status, a.body)
	}
	if hs, err := c.sc.Holds(context.Background(), ""); err != nil || len(hs) != 0 {
		t.Errorf("holds = %+v, %v; want none", hs, err)
	}
}

// TestCIHoldsCappedPerRule: one rule's pending CI holds stop at
// maxPendingHolds (429), and do not count against another rule's.
func TestCIHoldsCappedPerRule(t *testing.T) {
	c := newCIFixture(t, nil)
	c.specRule(t, func(r *store.CIRule) { r.MaxPerHour = 1000 })
	for range maxPendingHolds {
		c.holdShop(t)
	}
	a := c.post(t, c.mintCI(t, nil), specReq(ciShopDomainSpec, "v2"))
	if a.status != http.StatusTooManyRequests || a.header.Get("Retry-After") == "" {
		t.Errorf("hold %d answered %d %s, want 429 with Retry-After", maxPendingHolds+1, a.status, a.body)
	}
	// Another rule (staging's): deploy-shop does not match its tokens.
	c.rule(t, "deploy-shop-2", func(r *store.CIRule) { r.Mode, r.Environment = store.CIModeSpec, "staging" })
	ciHeldAnswer(t, c.post(t, c.mintCI(t, map[string]any{"environment": "staging"}), specReq(ciShopDomainSpec, "v2")))
}

// TestCIHoldNeverLogsSecrets: neither token (the held one, the re-send's)
// nor either follow handle reaches the log, the audit entries, the hold
// or the stored row; the held answer carries its own handle and nothing
// of the token.
func TestCIHoldNeverLogsSecrets(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.specRule(t, nil)
	ada := c.person(t, "ada", RoleAdmin, "")
	req := specReq(ciShopDomainSpec, "v2")
	tok1 := c.mintCI(t, nil)
	first := c.post(t, tok1, req)
	b := ciHeldAnswer(t, first)
	if err := c.svc.ApproveHold(ctx, ada, ada.SessionHash, b.ApprovalID); err != nil {
		t.Fatal(err)
	}
	tok2, tok3 := c.mintCI(t, nil), c.mintCI(t, map[string]any{"sha": strings.Repeat("b", 40)})
	refused := c.postWith(t, tok3, req, map[string]string{"Approval": b.ApprovalID})
	got := c.postWith(t, tok2, req, map[string]string{"Approval": b.ApprovalID}).accepted(t)

	var entries []string
	for _, e := range auditEntriesAll(t, c.f, org) {
		j, _ := json.Marshal(e)
		entries = append(entries, string(j))
	}
	h, err := c.f.st.Hold(ctx, b.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	hj, _ := json.Marshal(h)
	rj, _ := json.Marshal(c.row(t, b.ID))
	var secrets []string
	for _, tok := range []string{tok1, tok2, tok3} {
		secrets = append(secrets, tok)
		secrets = append(secrets, strings.Split(tok, ".")...)
	}
	for _, hd := range []string{b.Follow, got.Follow} {
		secrets = append(secrets, hd, strings.TrimPrefix(hd, "sgf_"))
	}
	places := map[string]string{"log": logs.String(), "audit": strings.Join(entries, "\n"), "hold": string(hj), "row": string(rj),
		"refusal": string(refused.body)}
	for where, text := range places {
		for _, sec := range secrets {
			if len(sec) >= 8 && strings.Contains(text, sec) {
				t.Errorf("%s carries a part of a token or a follow handle", where)
			}
		}
	}
	for _, part := range append(strings.Split(tok1, "."), tok1) {
		if strings.Contains(string(first.body), part) {
			t.Error("the held answer carries a part of the token")
		}
	}
}

// TestCIHoldPinnedByItsToken: an unpinned spec-mode rule whose first
// token is risky is pinned and held by it; the hold records the rule as
// pinned (its version after the pin), so once approved the re-send with
// a fresh token and the approval queues the deploy.
func TestCIHoldPinnedByItsToken(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.specRule(t, func(r *store.CIRule) { r.RepositoryID, r.OwnerID = "", "" })
	ada := c.person(t, "ada", RoleAdmin, "")
	req := specReq(ciShopDomainSpec, "v2")
	b := c.holdReq(t, req)
	rule, err := c.sc.CIRule(ctx, "cr-deploy-shop")
	if err != nil {
		t.Fatal(err)
	}
	if rule.RepositoryID != ciRepoID || rule.OwnerID != ciOwnerID {
		t.Fatalf("the first token left the rule %+v, want it pinned", rule)
	}
	h, err := c.f.st.Hold(ctx, b.ApprovalID)
	if err != nil {
		t.Fatal(err)
	}
	if want := "cr-deploy-shop:" + strconv.FormatInt(rule.Version, 10); h.CIRule != want {
		t.Errorf("the hold records the rule as %q, want %q (its version after the pin)", h.CIRule, want)
	}
	if err := c.svc.ApproveHold(ctx, ada, ada.SessionHash, b.ApprovalID); err != nil {
		t.Fatal(err)
	}
	got := c.resend(t, b.ApprovalID, nil, req).accepted(t)
	if got.ID != b.ID || got.State != store.CIQueued {
		t.Errorf("the re-send answered %+v, want the held deploy %s queued", got, b.ID)
	}
	c.wantState(t, b.ID, store.CIQueued)
}

// TestCIApprovalStateDeciderNarrowed: whoever decided a CI hold reads its
// state while they still hold deploy on its app, even without ci.manage;
// once narrowed to another app they are told it does not exist.
func TestCIApprovalStateDeciderNarrowed(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.specRule(t, nil)
	ada := c.person(t, "ada", RoleAdmin, "")
	b := c.holdShop(t)
	if err := c.svc.ApproveHold(ctx, ada, ada.SessionHash, b.ApprovalID); err != nil {
		t.Fatal(err)
	}
	if err := c.sc.SetBindings(ctx, ada.Account, []store.RoleBinding{{RoleID: string(RoleDeployer), ScopeKind: store.ScopeKindOrg}}); err != nil {
		t.Fatal(err)
	}
	if st, err := c.svc.ApprovalState(ctx, c.actorOf(t, "ada", ada.Account), b.ApprovalID); err != nil || st.State != "approved" {
		t.Errorf("the decider, a deployer now, reads the approval as %+v, %v; want approved", st, err)
	}
	if err := c.sc.SetBindings(ctx, ada.Account, []store.RoleBinding{{RoleID: string(RoleOwner), ScopeKind: store.ScopeKindApp,
		ScopeID: c.blogID}}); err != nil {
		t.Fatal(err)
	}
	_, err := c.svc.ApprovalState(ctx, c.actorOf(t, "ada", ada.Account), b.ApprovalID)
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindNotFound {
		t.Errorf("the decider narrowed to blog reads the approval: %v, want not found", err)
	}
}

// TestCIHoldDeniedResendRefused: the re-send of a denied hold is refused
// (holdRefused), and its row stays held.
func TestCIHoldDeniedResendRefused(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.specRule(t, nil)
	ada := c.person(t, "ada", RoleAdmin, "")
	req := specReq(ciShopDomainSpec, "v2")
	b := c.holdReq(t, req)
	if err := c.svc.DenyHold(ctx, ada, ada.SessionHash, b.ApprovalID); err != nil {
		t.Fatal(err)
	}
	wantApprovalRefused(t, "a denied hold's re-send", c.resend(t, b.ApprovalID, nil, req))
	c.wantState(t, b.ID, store.CIHeld)
	if h, err := c.f.st.Hold(ctx, b.ApprovalID); err != nil || h.State != "denied" {
		t.Errorf("hold = %+v, %v; want still denied", h, err)
	}
}

// TestCIHoldExpiredTicketRefused: an approved hold's ticket past ticketFor
// is refused (holdRefused), and its row stays held.
func TestCIHoldExpiredTicketRefused(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.specRule(t, nil)
	ada := c.person(t, "ada", RoleAdmin, "")
	req := specReq(ciShopDomainSpec, "v2")
	b := c.holdReq(t, req)
	if err := c.svc.ApproveHold(ctx, ada, ada.SessionHash, b.ApprovalID); err != nil {
		t.Fatal(err)
	}
	c.clock.Add(ticketFor + time.Second)
	wantApprovalRefused(t, "an expired ticket", c.resend(t, b.ApprovalID, nil, req))
	c.wantState(t, b.ID, store.CIHeld)
}
