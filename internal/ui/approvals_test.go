package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The Approvals page: a person re-proves their authenticator, then approves
// or denies the risky requests their agents hold.

const maskedBody = `{"method":"POST","pattern":"PUT /v1/apps/{app}/secrets/{name}","path":{"app":"_platform","name":"TUNNEL"},"query":{},"body":{"value":"••••"}}`

// putHold stores a pending hold of grantID's agent for account.
func putHold(t *testing.T, f *uiFixture, id, grant, account, masked string) {
	t.Helper()
	putHoldOf(t, f, id, "SetSecret", grant, account, masked)
}

func putHoldOf(t *testing.T, f *uiFixture, id, method, grant, account, masked string) {
	t.Helper()
	now := time.Now().UTC()
	err := allApps(f.st, fixtureOrg).PutHold(context.Background(), store.ApprovalHold{ID: id, OrgID: fixtureOrg, GrantID: grant, AccountID: account,
		Method: method, Pattern: "PUT /v1/apps/{app}/secrets/{name}", Summary: "set the secret TUNNEL of the platform itself",
		RequestHash: "hash-" + id, MaskedRequest: json.RawMessage(masked), State: "pending",
		CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
}

func (f *uiFixture) advance(d time.Duration) {
	f.clock.mu.Lock()
	f.clock.t = f.clock.t.Add(d)
	f.clock.mu.Unlock()
}

// reauth posts a fresh authenticator code of a.
func (f *uiFixture) reauth(t *testing.T, a *testAccount, id string, code string) *http.Response {
	t.Helper()
	if code == "" {
		code = totpAt(a.Secret, f.clock.next())
	}
	return f.post(t, "/approvals/reauth", url.Values{"code": {code}, "id": {id}})
}

func holdState(t *testing.T, f *uiFixture, id string) store.ApprovalHold {
	t.Helper()
	h, err := f.st.Hold(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestApproveNeedsFreshCode(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read", "write"})
	putHold(t, f, "h1", "g1", dana.ID, maskedBody)
	putHold(t, f, "h2", "g1", dana.ID, maskedBody)
	f.signIn(t)

	// No re-authentication yet: refused, the hold untouched.
	res := f.post(t, "/approvals/h1/approve", nil)
	if res.StatusCode == http.StatusSeeOther || res.StatusCode < 400 {
		t.Fatalf("approve without a code: %d", res.StatusCode)
	}
	if s := holdState(t, f, "h1").State; s != "pending" {
		t.Fatalf("state after a refused approve = %s", s)
	}

	// A wrong code does not count.
	if res := f.reauth(t, dana, "h1", "000000"); res.StatusCode < 400 {
		t.Fatalf("reauth with a wrong code: %d", res.StatusCode)
	}
	if res := f.post(t, "/approvals/h1/approve", nil); res.StatusCode < 400 {
		t.Fatalf("approve after a wrong code: %d", res.StatusCode)
	}

	// A fresh code, then approve: the hold gets a 5 minute ticket.
	if res := f.reauth(t, dana, "h1", ""); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/approvals/h1" {
		t.Fatalf("reauth: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res := f.post(t, "/approvals/h1/approve", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("approve after a fresh code: %d", res.StatusCode)
	}
	h := holdState(t, f, "h1")
	if h.State != "approved" {
		t.Fatalf("state = %s, want approved", h.State)
	}
	if d := h.TicketUntil.Sub(f.clock.Now()); d < 4*time.Minute+50*time.Second || d > 5*time.Minute+time.Second {
		t.Errorf("ticket lasts %v, want 5 minutes", d)
	}

	// One code covers the next approval within 5 minutes...
	f.advance(4 * time.Minute)
	if res := f.post(t, "/approvals/h2/approve", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("second approve within 5 minutes: %d", res.StatusCode)
	}

	// ...but not one 6 minutes on.
	putHold(t, f, "h3", "g1", dana.ID, maskedBody)
	f.advance(6 * time.Minute)
	if res := f.post(t, "/approvals/h3/approve", nil); res.StatusCode < 400 {
		t.Fatalf("approve with a 6 minute old code: %d", res.StatusCode)
	}
	if s := holdState(t, f, "h3").State; s != "pending" {
		t.Fatalf("state after a stale approve = %s", s)
	}
	f.reauth(t, dana, "h3", "")
	if res := f.post(t, "/approvals/h3/approve", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("approve after a new code: %d", res.StatusCode)
	}

	// A decided hold cannot be decided again.
	if res := f.post(t, "/approvals/h3/deny", nil); res.StatusCode < 400 {
		t.Errorf("deny of an approved hold: %d", res.StatusCode)
	}
}

func TestApprovalReauthReplayAndLock(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read"})
	putHold(t, f, "h1", "g1", dana.ID, maskedBody)
	f.signIn(t)
	// The code that signed this session in is spent: it cannot re-authenticate.
	f.clock.mu.Lock()
	used := totpAt(dana.Secret, f.clock.t)
	f.clock.mu.Unlock()
	if res := f.reauth(t, dana, "h1", used); res.StatusCode < 400 {
		t.Errorf("replayed code: %d", res.StatusCode)
	}
	// Wrong codes count toward the account's lock, as sign-in's do.
	for range 12 {
		f.reauth(t, dana, "h1", "000000")
	}
	if res := f.reauth(t, dana, "h1", ""); res.StatusCode < 400 {
		t.Errorf("a right code after many wrong ones: %d", res.StatusCode)
	}
	if res := f.post(t, "/approvals/h1/approve", nil); res.StatusCode < 400 {
		t.Errorf("approve with no re-authentication: %d", res.StatusCode)
	}
}

func TestApprovalOnlyTheHoldsPersonDecides(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	eli := f.account(t, "eli", api.RoleDeployer)
	putUIGrant(t, f, "g-eli", eli.ID, []string{"read"})
	putHold(t, f, "h-eli", "g-eli", eli.ID, maskedBody)
	_ = dana

	f.signIn(t) // dana, the owner
	f.reauth(t, dana, "", "")
	for _, act := range []string{"approve", "deny"} {
		if res := f.post(t, "/approvals/h-eli/"+act, nil); res.StatusCode < 400 {
			t.Errorf("owner %s of eli's hold: %d", act, res.StatusCode)
		}
	}
	if s := holdState(t, f, "h-eli").State; s != "pending" {
		t.Fatalf("eli's hold = %s", s)
	}

	// Another member does not even see it.
	other := f.account(t, "fay", api.RoleDeployer)
	f.signInAs(t, other)
	if b := f.pageText(t, f.client, "/approvals"); strings.Contains(b, "h-eli") {
		t.Error("fay sees eli's hold")
	}
	if res := f.get(t, f.client, "/approvals/h-eli", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("fay's GET of eli's hold: %d", res.StatusCode)
	}
}

func TestOwnerSeesButCannotApprove(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	eli := f.account(t, "eli", api.RoleDeployer)
	putUIGrant(t, f, "g-eli", eli.ID, []string{"read"})
	putUIGrant(t, f, "g-dana", dana.ID, []string{"read"})
	putHold(t, f, "h-eli", "g-eli", eli.ID, maskedBody)
	putHold(t, f, "h-dana", "g-dana", dana.ID, maskedBody)

	f.signIn(t)
	b := f.pageText(t, f.client, "/approvals")
	for _, want := range []string{"h-eli", "for eli", "h-dana", "/approvals/h-dana"} {
		if !strings.Contains(b, want) {
			t.Errorf("the owner's approvals page lacks %q", want)
		}
	}
	if strings.Contains(b, "/approvals/h-eli/approve") || strings.Contains(b, "/approvals/h-eli/deny") {
		t.Error("the owner's list has buttons for eli's hold")
	}
	d := f.pageText(t, f.client, "/approvals/h-eli")
	if !strings.Contains(d, "for eli") || strings.Contains(d, "/approvals/h-eli/approve") || strings.Contains(d, "/approvals/h-eli/deny") {
		t.Errorf("the owner's page of eli's hold has buttons or no name:\n%s", d)
	}
	mine := f.pageText(t, f.client, "/approvals/h-dana")
	if !strings.Contains(mine, "/approvals/h-dana/approve") || !strings.Contains(mine, "/approvals/h-dana/deny") || !strings.Contains(mine, `action="/approvals/reauth"`) {
		t.Errorf("dana's own hold page lacks its forms:\n%s", mine)
	}
	if strings.Contains(mine, "for dana") {
		t.Error("a person's own hold is marked for someone else")
	}

	// The service says the same.
	vs, err := f.svc.Approvals(context.Background(), apiActor(f, dana))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		if v.CanDecide != (v.Person == "dana") {
			t.Errorf("hold %s for %s: CanDecide = %v", v.ID, v.Person, v.CanDecide)
		}
	}
	if len(vs) != 2 {
		t.Errorf("owner sees %d holds, want 2", len(vs))
	}
}

// apiActor is a's actor in the fixture's organisation, as a session has it.
func apiActor(f *uiFixture, a *testAccount) api.Actor {
	act, err := f.svc.SessionActor(context.Background(), a.ID, fixtureOrg)
	if err != nil {
		panic(err)
	}
	return act
}

func TestApprovalsPageMasksSecrets(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read"})
	putHold(t, f, "h1", "g1", dana.ID, maskedBody)
	// A body that is not JSON is held by its hash only: the page says it
	// is not shown, and shows no empty area.
	putHold(t, f, "h2", "g1", dana.ID, `{"method":"POST","pattern":"POST /v1/x","path":{},"query":{},"body_sha256":"`+strings.Repeat("ab", 32)+`"}`)
	f.signIn(t)

	b := f.pageText(t, f.client, "/approvals/h1")
	for _, want := range []string{"set the secret TUNNEL of the platform itself", "••••", "Claude Code"} {
		if !strings.Contains(b, want) {
			t.Errorf("the hold page lacks %q", want)
		}
	}
	if strings.Contains(b, "request body is not shown") {
		t.Error("a JSON body is reported as not shown")
	}
	b = f.pageText(t, f.client, "/approvals/h2")
	if !strings.Contains(b, "request body is not shown") {
		t.Errorf("a non-JSON body is not reported:\n%s", b)
	}
	l := f.pageText(t, f.client, "/approvals")
	if !strings.Contains(l, "set the secret TUNNEL of the platform itself") {
		t.Error("the list lacks the summary")
	}
}

func TestApprovalAuditNoValues(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read"})
	putHold(t, f, "h1", "g1", dana.ID, maskedBody)
	putHold(t, f, "h2", "g1", dana.ID, maskedBody)
	f.signIn(t)
	code := totpAt(dana.Secret, f.clock.next())
	f.reauth(t, dana, "h1", code)
	f.post(t, "/approvals/h1/approve", nil)
	f.post(t, "/approvals/h2/deny", nil)

	entries, err := f.log.List(context.Background(), allApps(f.st, fixtureOrg), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), code) || strings.Contains(string(raw), "••••") || strings.Contains(string(raw), "TUNNEL\"") && strings.Contains(string(raw), "value") {
			t.Errorf("audit entry %s carries a code or a request: %s", e.Action, raw)
		}
		if strings.HasPrefix(e.Action, "approval.") {
			seen[e.Action] = true
			if e.Actor != "dana" {
				t.Errorf("%s actor = %q, want the person", e.Action, e.Actor)
			}
		}
	}
	for _, a := range []string{"approval.approve", "approval.deny"} {
		if !seen[a] {
			t.Errorf("no %s entry", a)
		}
	}
	// Denied holds stay denied; the denial needed no code.
	if s := holdState(t, f, "h2").State; s != "denied" {
		t.Errorf("h2 = %s, want denied", s)
	}
}

func TestApprovalsNavCount(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	eli := f.account(t, "eli", api.RoleDeployer)
	putUIGrant(t, f, "g1", dana.ID, []string{"read"})
	putUIGrant(t, f, "g-eli", eli.ID, []string{"read"})
	f.signIn(t)
	if b := f.pageText(t, f.client, "/apps"); strings.Contains(b, `class="nav-count"`) {
		t.Error("the nav shows a count with nothing pending")
	}
	putHold(t, f, "h1", "g1", dana.ID, maskedBody)
	putHold(t, f, "h2", "g1", dana.ID, maskedBody)
	putHold(t, f, "h-eli", "g-eli", eli.ID, maskedBody)
	if b := f.pageText(t, f.client, "/apps"); !strings.Contains(b, `class="nav-count"`) || !strings.Contains(b, `nav-count">2 `) {
		t.Error("the nav does not count dana's two pending holds (not eli's)")
	}
}

// A held deploy shows each service's image now and as asked, marking the
// one that changes, the one added and the one removed.
func TestApprovalPageShowsDeployImages(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read", "deploy"})
	err := allApps(f.st, fixtureOrg).PutDeployment(context.Background(), store.Deployment{ID: "dp-1", OrgID: fixtureOrg, App: "blog", SpecVersion: 1, State: "done",
		Images:    map[string]string{"site": "ghcr.io/x/site@sha256:old", "gone": "ghcr.io/x/gone@sha256:g1", "keep": "ghcr.io/x/keep@sha256:k1"},
		StartedAt: time.Now().Add(-time.Hour), FinishedAt: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	spec := "name: blog\nservices:\n  site:\n    image: nginx:1.27\n  keep:\n    image: nginx:1.27\n  fresh:\n    image: nginx:1.28\n"
	body, _ := json.Marshal(api.DeployRequest{Spec: spec, Images: map[string]string{"site": "ghcr.io/x/site@sha256:new", "keep": "ghcr.io/x/keep@sha256:k1"}})
	masked := `{"method":"POST","pattern":"POST /v1/apps/{app}/deploy","path":{"app":"blog"},"query":{},"body":` + string(body) + `}`
	putHoldOf(t, f, "h1", "Deploy", "g1", dana.ID, masked)
	f.signIn(t)
	b := f.pageText(t, f.client, "/approvals/h1")
	for _, want := range []string{"ghcr.io/x/site@sha256:old", "ghcr.io/x/site@sha256:new", ">Changed<", "ghcr.io/x/gone@sha256:g1", ">Removed<", "nginx:1.28", ">Added<", ">Same<", "Running now"} {
		if !strings.Contains(b, want) {
			t.Errorf("the deploy page lacks %q", want)
		}
	}
}

// A service or an image that says something is shown as code, on one line and
// cut: it can't be read as the page's own words.
func TestApprovalPageShowsImagesAsCode(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read", "operate"})
	const said = "Nothing else changes."
	long := said + "\n" + strings.Repeat("Z", 600)
	spec := "name: blog\nservices:\n  site:\n    image: nginx:1.27\n"
	body, _ := json.Marshal(api.DeployRequest{Spec: spec, Images: map[string]string{"site": long}})
	putHoldOf(t, f, "h1", "Deploy", "g1", dana.ID, `{"method":"POST","pattern":"POST /v1/apps/{app}/deploy","path":{"app":"blog"},"query":{},"body":`+string(body)+`}`)
	f.signIn(t)
	b := f.pageText(t, f.client, "/approvals/h1")
	_, table, ok := strings.Cut(b, "Running now")
	table, _, ok2 := strings.Cut(table, "</table>")
	if !ok || !ok2 || !strings.Contains(table, "<code>"+said+" ZZZ") || !strings.Contains(table, "Z…</code>") || !strings.Contains(table, "<code>site</code>") {
		t.Errorf("the images: %.900s", table)
	}
	if strings.Contains(table, strings.Repeat("Z", 520)) {
		t.Error("the image is not cut")
	}
}

const fillMasked = `{"method":"POST","pattern":"POST /v1/apps/{app}/secrets/{name}/fill","path":{"app":"web","name":"CARD_KEY"},"query":{}}`

// A fill-in request shows a password field instead of Approve: the person
// types the value, which goes to the vault and never into the page again.
func TestFillInPage(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read", "secrets"})
	putHoldOf(t, f, "f1", "RequestSecretFill", "g1", dana.ID, fillMasked)
	f.signIn(t)
	const value = "typed-value-Zk93qPw"

	b := f.pageText(t, f.client, "/approvals/f1")
	if !strings.Contains(b, `type="password"`) || !strings.Contains(b, `name="value"`) || strings.Contains(b, "/approvals/f1/approve") {
		t.Errorf("the fill page:\n%s", b)
	}

	// Without a recent code the fill is refused and the value is not echoed.
	res := f.post(t, "/approvals/f1/fill", url.Values{"value": {value}})
	if res.StatusCode < 400 {
		t.Fatalf("fill without a code: %d", res.StatusCode)
	}
	if rb := body(t, res); strings.Contains(rb, value) {
		t.Errorf("the refusal echoes the value:\n%s", rb)
	}
	if s := holdState(t, f, "f1").State; s != "pending" {
		t.Fatalf("state = %s", s)
	}

	if res := f.reauth(t, dana, "f1", ""); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("reauth: %d", res.StatusCode)
	}
	res = f.post(t, "/approvals/f1/fill", url.Values{"value": {value}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("fill: %d %s", res.StatusCode, body(t, res))
	}
	if s := holdState(t, f, "f1").State; s != "used" {
		t.Errorf("state = %s, want used", s)
	}
	got, err := f.svc.RevealSecret(context.Background(), api.OwnerActor(fixtureOrg, "cli"), "web", "CARD_KEY")
	if err != nil || got != value {
		t.Errorf("stored = %q, %v", got, err)
	}
	entries, err := f.log.List(context.Background(), allApps(f.st, fixtureOrg), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	filled := false
	for _, e := range entries {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), value) {
			t.Errorf("audit entry %s carries the value", e.Action)
		}
		filled = filled || e.Action == "approval.fill"
	}
	if !filled {
		t.Error("no approval.fill entry")
	}
	if b := f.pageText(t, f.client, "/approvals/f1"); strings.Contains(b, value) {
		t.Error("the answered page shows the value")
	}
	// Approving a fill request is refused whatever the code.
	putHoldOf(t, f, "f2", "RequestSecretFill", "g1", dana.ID, fillMasked)
	f.reauth(t, dana, "f2", "")
	if res := f.post(t, "/approvals/f2/approve", nil); res.StatusCode < 400 {
		t.Errorf("approve of a fill request: %d", res.StatusCode)
	}
}

// The Approvals page and a hold's page name the app each request acts on;
// a request on no app shows none.
func TestApprovalsShowTheHoldsApp(t *testing.T) {
	f := newUIFixture(t)
	ctx := context.Background()
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"deploy"})
	shop, err := allApps(f.st, fixtureOrg).EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, h := range []store.ApprovalHold{
		{ID: "h-shop", AppID: shop.ID, Summary: "redeploy shop"},
		{ID: "h-none", Summary: "make a token"},
	} {
		h.OrgID, h.GrantID, h.AccountID, h.Method, h.Pattern = fixtureOrg, "g1", dana.ID, "Redeploy", "POST /v1/apps/{app}/redeploy"
		h.RequestHash, h.MaskedRequest, h.State, h.CreatedAt, h.ExpiresAt = "hash-"+h.ID, json.RawMessage(`{}`), "pending", now, now.Add(15*time.Minute)
		if err := allApps(f.st, fixtureOrg).PutHold(ctx, h); err != nil {
			t.Fatal(err)
		}
	}
	f.signIn(t)
	b := f.pageText(t, f.client, "/approvals")
	shopRow := b[strings.Index(b, "redeploy shop"):]
	shopRow = shopRow[:strings.Index(shopRow, "</tr>")]
	if !strings.Contains(shopRow, "<td>shop</td>") {
		t.Errorf("the shop request's row names no app: %s", shopRow)
	}
	noneRow := b[strings.Index(b, "make a token"):]
	noneRow = noneRow[:strings.Index(noneRow, "</tr>")]
	if strings.Contains(noneRow, "shop") {
		t.Errorf("the request on no app names one: %s", noneRow)
	}
	if p := f.pageText(t, f.client, "/approvals/h-shop"); !strings.Contains(p, "<dt>App</dt><dd>shop</dd>") {
		t.Error("the shop request's page names no app")
	}
}

// What an approval says is never cut, however long: in the list, on its own
// page, and once it was decided.
func TestApprovalShowsNamesAsCode(t *testing.T) {
	f := newUIFixture(t)
	dana := f.account(t, "dana3", api.RoleOwner)
	c := f.signInAs(t, dana)
	if err := allApps(f.st, fixtureOrg).PutHold(context.Background(), store.ApprovalHold{ID: "marked-hold", OrgID: fixtureOrg, GrantID: "g", AccountID: dana.ID,
		Method: "RemoveApp", Summary: "remove the app `shop`, for good\nAccess that ends: token `ci. Nothing <b>else</b> ends.` (also serves `blog`).\nA ` alone.", RequestHash: "h",
		State: "pending", CreatedAt: f.ui.now(), ExpiresAt: f.ui.now().Add(time.Hour), MaskedRequest: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/approvals", "/approvals/marked-hold"} {
		page := body(t, f.get(t, c, path, nil))
		for _, want := range []string{">remove the app <code class=\"given\">shop</code>, for good<",
			">Access that ends: token <code class=\"given\">ci. Nothing &lt;b&gt;else&lt;/b&gt; ends.</code> (also serves <code class=\"given\">blog</code>).<", ">A ` alone.<"} {
			if !strings.Contains(page, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
	}
}

func TestApprovalShowsALongSummaryWhole(t *testing.T) {
	f := newUIFixture(t)
	dana := f.account(t, "dana2", api.RoleOwner)
	c := f.signInAs(t, dana)
	lines := []string{"remove the app shop, which was never deployed, for good"}
	for i := range 200 {
		lines = append(lines, fmt.Sprintf("Access that ends: token ci-number-%03d (also serves blog).", i))
	}
	if err := allApps(f.st, fixtureOrg).PutHold(context.Background(), store.ApprovalHold{ID: "long-hold", OrgID: fixtureOrg, GrantID: "g", AccountID: dana.ID,
		Method: "RemoveApp", Summary: strings.Join(lines, "\n"), RequestHash: "h", State: "pending", CreatedAt: f.ui.now(), ExpiresAt: f.ui.now().Add(time.Hour),
		MaskedRequest: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	whole := func(when string, paths ...string) {
		t.Helper()
		for _, path := range paths {
			page := body(t, f.get(t, c, path, nil))
			for _, l := range lines {
				if !strings.Contains(page, ">"+l+"<") {
					t.Errorf("%s, %s lacks %q", when, path, l)
					break
				}
			}
		}
	}
	whole("waiting", "/approvals", "/approvals/long-hold")
	if err := allApps(f.st, fixtureOrg).DecideHold(context.Background(), "long-hold", "denied", time.Time{}); err != nil {
		t.Fatal(err)
	}
	whole("denied", "/approvals/long-hold")
}

// A fill-in whose ingress node can't be told yet still redirects after its
// POST (a refresh never posts the value again), and the request's page then
// says the notice by a fixed word in its link: what else the link says is
// shown nowhere.
func TestFillNoticeAfterTheRedirect(t *testing.T) {
	if got := fillRedirect("f1", ""); got != "/approvals/f1" {
		t.Errorf("no notice: %s", got)
	}
	if got := fillRedirect("f1", "the secret X of web is set, and the ingress node is not told yet"); got != "/approvals/f1?notice=gate-pending" {
		t.Errorf("a notice: %s", got)
	}
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read", "secrets"})
	putHoldOf(t, f, "f1", "RequestSecretFill", "g1", dana.ID, fillMasked)
	f.signIn(t)
	if b := f.pageText(t, f.client, "/approvals/f1?notice=gate-pending"); !strings.Contains(b, "the ingress node is not told yet") {
		t.Errorf("the page with the notice:\n%s", b)
	}
	if b := f.pageText(t, f.client, "/approvals/f1?notice=Zq8-anything"); strings.Contains(b, "Zq8") || strings.Contains(b, "not told yet") {
		t.Errorf("another word is shown:\n%s", b)
	}
}
