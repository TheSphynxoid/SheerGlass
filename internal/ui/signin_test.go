package ui

import (
	"bytes"
	"context"
	"errors"
	"html"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// uriRE finds the authenticator URI in the page that shows it (a copy box's
// value).
var uriRE = regexp.MustCompile(`data-copy="(otpauth://[^"]+)"`)

// authURI is the authenticator URI a page shows, or "".
func authURI(page string) string {
	m := uriRE.FindStringSubmatch(page)
	if m == nil {
		return ""
	}
	return html.UnescapeString(m[1])
}

// uriSecretText is the secret=... parameter of an otpauth URI, as text.
func uriSecretText(uri string) string {
	u, _ := url.Parse(uri)
	return u.Query().Get("secret")
}

// pageText is the body of GET path with c.
func (f *uiFixture) pageText(t *testing.T, c *http.Client, path string) string {
	t.Helper()
	res := f.get(t, c, path, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d", path, res.StatusCode)
	}
	return body(t, res)
}

// The sign-in page asks for an account, a password and a code; it no longer
// asks for the owner token or names its file. On a box with no account it
// points at claim-owner (the command install.md gives); once one exists it
// does not.
func TestSignInPageAsksForAccount(t *testing.T) {
	f := newUIFixture(t)
	b := f.pageText(t, newClient(t), "/sign-in")
	for _, want := range []string{`name="account"`, `type="password" name="password"`, `name="code"`, `autocomplete="one-time-code"`,
		"sheerglassd claim-owner --name &lt;account&gt;", `href="/invite"`, `href="/enrol"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the sign-in page of an empty box lacks %q", want)
		}
	}
	for _, gone := range []string{"Owner token", "owner.token", `name="token"`, "Paste the owner token"} {
		if strings.Contains(b, gone) {
			t.Errorf("the sign-in page still has %q", gone)
		}
	}
	f.defaultAccount(t)
	if b := f.pageText(t, newClient(t), "/sign-in"); strings.Contains(b, "claim-owner") {
		t.Error("the sign-in page points at claim-owner on a box that has an account")
	}
}

// A refused sign-in puts the account name back but never the password.
func TestSignInRefusalKeepsTheName(t *testing.T) {
	f := newUIFixture(t)
	f.defaultAccount(t)
	res := f.postForm(t, newClient(t), "/sign-in", f.origin(),
		url.Values{"account": {"dana"}, "password": {"wrong-password-123"}, "code": {"000000"}}, nil)
	b := body(t, res)
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(b, `value="dana"`) || strings.Contains(b, "wrong-password-123") {
		t.Errorf("status %d, name kept %v, password echoed %v", res.StatusCode, strings.Contains(b, `value="dana"`), strings.Contains(b, "wrong-password-123"))
	}
}

// A session carries its account and its organisation, and the codes of an
// authenticator work once: the same code twice is refused.
func TestSessionCarriesAccountAndOrg(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	sess, err := f.sessions.Lookup(context.Background(), f.cookie)
	if err != nil || sess.AccountID != f.dana.ID || sess.Org != fixtureOrg {
		t.Fatalf("session = %+v, %v", sess, err)
	}
	form := f.formFor(f.dana)
	if res := f.postForm(t, newClient(t), "/sign-in", f.origin(), form, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("first use of the code: %d", res.StatusCode)
	}
	if res := f.postForm(t, newClient(t), "/sign-in", f.origin(), form, nil); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("the same code again: %d, want 401", res.StatusCode)
	}
}

// Sign out everywhere ends the account's sessions, in every browser, and no
// one else's.
func TestSignOutEverywhereIsPerAccount(t *testing.T) {
	f := newUIFixture(t)
	vera := f.account(t, "vera", api.RoleViewer)
	c1 := f.signIn(t)
	c2 := f.signInAs(t, f.dana) // a second browser, same account
	second := f.cookie
	cv := f.signInAs(t, vera)
	f.client, f.cookie = c2, second
	if res := f.post(t, "/sign-out-everywhere", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-out-everywhere: %d", res.StatusCode)
	}
	if f.signedIn(t, c1) || f.signedIn(t, c2) {
		t.Error("a session of the account survived")
	}
	if !f.signedIn(t, cv) {
		t.Error("another account's session ended")
	}
	es := f.auditOf(t, "ui.sign_out_all")
	if len(es) != 1 || es[0].Actor != "dana" || es[0].Source != audit.SourceUI {
		t.Errorf("ui.sign_out_all = %+v", es)
	}
}

// otherOrg makes organisation slug with name, owned by account a (who
// need not be a member of anything else).
func (f *uiFixture) otherOrg(t *testing.T, creator *testAccount, slug, name string) api.OrgView {
	t.Helper()
	ctx := context.Background()
	act, err := f.svc.SessionActor(ctx, creator.ID, fixtureOrg)
	if err != nil {
		t.Fatal(err)
	}
	o, err := f.svc.CreateOrg(ctx, act, slug, name)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// The switcher moves the session to another organisation the account is a
// member of: the page then shows that organisation, the session says so,
// and the switch is audited there.
func TestSwitchOrg(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	if b := f.pageText(t, f.client, "/"); strings.Contains(b, `action="/org/switch"`) {
		t.Error("the switcher shows for a single organisation")
	}
	acme := f.otherOrg(t, f.dana, "acme", "Acme Studio")
	b := f.pageText(t, f.client, "/")
	if !strings.Contains(b, `action="/org/switch"`) || !strings.Contains(b, `<option value="acme">Acme Studio</option>`) {
		t.Fatal("the switcher lacks the account's organisations")
	}
	res := f.post(t, "/org/switch", url.Values{"org": {"acme"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("switch: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	sess, err := f.sessions.Lookup(context.Background(), f.cookie)
	if err != nil || sess.Org != acme.ID || sess.AccountID != f.dana.ID {
		t.Fatalf("session after the switch = %+v, %v", sess, err)
	}
	b = f.pageText(t, f.client, "/")
	if !strings.Contains(b, `<span class="crumb">Acme Studio`) || !strings.Contains(b, `<option value="acme" selected>`) {
		t.Error("the page does not show the new organisation")
	}
	es, err := f.log.List(context.Background(), allApps(f.st, sess.Org), audit.Filter{Action: "ui.switch_org"})
	if err != nil || len(es) != 1 || es[0].Actor != "dana" {
		t.Errorf("ui.switch_org = %+v, %v", es, err)
	}
}

// Anything but an organisation the account is a member of is a 403 and the
// session stays where it is: an organisation of someone else's, one that
// does not exist, none named, and (an operator) one it only operates.
func TestSwitchToNonMemberOrgRefused(t *testing.T) {
	f := newUIFixture(t)
	vera := f.account(t, "vera", api.RoleOwner)
	f.otherOrg(t, vera, "secret-club", "Secret Club") // dana is not a member
	f.signIn(t)                                       // dana: operator, owner of the default org only
	for name, slug := range map[string]string{"another's org": "secret-club", "unknown": "no-such-org", "none": ""} {
		res := f.post(t, "/org/switch", url.Values{"org": {slug}})
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", name, res.StatusCode)
		}
		sess, err := f.sessions.Lookup(context.Background(), f.cookie)
		if err != nil || sess.Org != fixtureOrg {
			t.Errorf("%s: the session moved: %+v, %v", name, sess, err)
		}
	}
	if b := f.pageText(t, f.client, "/"); strings.Contains(b, "Secret Club") {
		t.Error("another's organisation is named in the switcher")
	}
	if es := f.auditOf(t, "ui.switch_org"); len(es) != 0 {
		t.Errorf("refused switches were audited as switches: %+v", es)
	}
}

// A switch needs the CSRF token and a matching Origin like every action.
func TestSwitchOrgIsCSRFChecked(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	f.otherOrg(t, f.dana, "acme", "Acme")
	form := url.Values{"org": {"acme"}}
	if res := f.postForm(t, f.client, "/org/switch", f.origin(), form, nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("no CSRF token: %d", res.StatusCode)
	}
	form.Set("csrf", f.csrf())
	if res := f.postForm(t, f.client, "/org/switch", "http://evil.example", form, nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("foreign Origin: %d", res.StatusCode)
	}
	if sess, _ := f.sessions.Lookup(context.Background(), f.cookie); sess.Org != fixtureOrg {
		t.Error("a refused switch moved the session")
	}
}

// A page carries the organisation it was shown for: after the session moves
// to another organisation, in another tab, its forms write to neither, and a
// page shown since writes to the new one.
func TestPageWritesOnlyToItsOrganisation(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	acme := f.otherOrg(t, f.dana, "acme", "Acme")
	shown := f.csrf() // a page of the default organisation, left open
	if res := f.post(t, "/org/switch", url.Values{"org": {"acme"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("switch: %d", res.StatusCode)
	}
	invites := func(org string) int {
		t.Helper()
		var n int
		if err := storetest.Read(t, f.st).QueryRowContext(context.Background(),
			`SELECT COUNT(*) FROM invites WHERE org_id=?`, org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := invites(acme.ID)
	form := url.Values{"role": {"viewer"}, "csrf": {shown}}
	if res := f.postForm(t, f.client, "/members/invite", f.origin(), form, nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("a page of the organisation left: %d, want 403", res.StatusCode)
	}
	if res := f.postForm(t, f.client, "/members/invite", f.origin(), form, map[string]string{"HX-Request": "true", "X-CSRF-Token": shown}); res.StatusCode != http.StatusForbidden {
		t.Errorf("htmx from a page of the organisation left: %d, want 403", res.StatusCode)
	}
	if n := invites(acme.ID); n != before {
		t.Errorf("invites in acme: %d, want %d", n, before)
	}
	if res := f.post(t, "/members/invite", url.Values{"role": {"viewer"}}); res.StatusCode != http.StatusOK {
		t.Errorf("a page of acme: %d, want 200", res.StatusCode)
	}
}

// An invite, accepted in the browser: the form takes the link's code, makes
// the account, answers once with the authenticator's URI as text and as a
// QR code, confirms with a code from it and signs in. The URI is on no
// other page, and the account then signs in the ordinary way.
func TestAcceptInviteInTheBrowser(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	owner := f.client
	// The link a member of the org would copy.
	res := f.post(t, "/members/invite", url.Values{"role": {"deployer"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("invite: %d", res.StatusCode)
	}
	m := tokenRE.FindAllStringSubmatch(body(t, res), -1)
	if len(m) != 2 || !strings.HasSuffix(m[0][1], "/invite/"+m[1][1]) {
		t.Fatalf("the invite page shows %v, want the link and the code", m)
	}
	code := m[1][1]

	anon := newClient(t)
	b := f.pageText(t, anon, "/invite/"+code)
	if !strings.Contains(b, `name="name"`) || !strings.Contains(b, `value="`+code+`"`) {
		t.Error("the invite page does not take the code from the link")
	}
	// A refusal is the form again, with no password in it.
	res = f.postForm(t, anon, "/invite", f.origin(), url.Values{"code": {code}, "name": {"owner"}, "password": {"short"}}, nil)
	if res.StatusCode != http.StatusBadRequest || strings.Contains(body(t, res), ">short<") {
		t.Errorf("a refused name or password: status %d", res.StatusCode)
	}
	res = f.postForm(t, anon, "/invite", f.origin(), url.Values{"code": {code}, "name": {"eli"}, "password": {uiPassword}}, nil)
	page := body(t, res)
	uri := authURI(page)
	if res.StatusCode != http.StatusOK || uri == "" {
		t.Fatalf("accept: status %d, no URI", res.StatusCode)
	}
	for _, want := range []string{"<svg ", `role="img"`, "<path d=\"M", `action="/enrol"`, `value="eli"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the set-up page lacks %q", want)
		}
	}
	if strings.Contains(page, uiPassword) {
		t.Error("the set-up page echoes the password")
	}
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	secret := uriSecret(t, uri)
	// Not signed in until the authenticator is confirmed.
	if res := f.postForm(t, newClient(t), "/sign-in", f.origin(),
		url.Values{"account": {"eli"}, "password": {uiPassword}, "code": {totpAt(secret, f.clock.next())}}, nil); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("sign-in before confirming: %d, want 401", res.StatusCode)
	}
	// Confirmed: the code and the password sign in.
	res = f.postForm(t, anon, "/enrol", f.origin(),
		url.Values{"account": {"eli"}, "password": {uiPassword}, "code": {totpAt(secret, f.clock.next())}}, nil)
	if res.StatusCode != http.StatusSeeOther || sessionCookie(res) == nil {
		t.Fatalf("confirm: %d", res.StatusCode)
	}
	if !f.signedIn(t, anon) {
		t.Error("the confirmed account is not signed in")
	}
	// The invite is single use, and the URI is on no later page.
	res = f.postForm(t, newClient(t), "/invite", f.origin(), url.Values{"code": {code}, "name": {"fay"}, "password": {uiPassword}}, nil)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("a used invite: %d, want 400", res.StatusCode)
	}
	for _, p := range []string{"/enrol", "/sign-in", "/invite", "/members", "/account"} {
		c := owner
		if p == "/enrol" || p == "/sign-in" || p == "/invite" {
			c = newClient(t)
		}
		if b := f.pageText(t, c, p); strings.Contains(b, "otpauth://") || strings.Contains(b, uriSecretText(uri)) {
			t.Errorf("%s carries the authenticator URI", p)
		}
	}
	// The member has the invite's role.
	ms, err := f.svc.Members(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, mm := range ms {
		if mm.Account == "eli" {
			found = mm.Role == api.RoleDeployer
		}
	}
	if !found {
		t.Errorf("eli is not a deployer: %+v", ms)
	}
	// Signs in with the form now.
	f.signInAs(t, &testAccount{ID: "", Name: "eli", Secret: secret})
}

// An operator reset an account's authenticator: the password alone, on the
// authenticator page, gives a new secret (once); the code from it confirms.
func TestEnrolAfterAReset(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	f.account(t, "vera", api.RoleViewer)
	op, err := f.svc.SessionActor(context.Background(), f.dana.ID, fixtureOrg)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.ResetTOTP(context.Background(), op, "vera", "lost phone"); err != nil {
		t.Fatal(err)
	}
	anon := newClient(t)
	// A wrong password gets the one refusal and no secret.
	res := f.postForm(t, anon, "/enrol", f.origin(), url.Values{"account": {"vera"}, "password": {"not the password 1"}}, nil)
	if res.StatusCode != http.StatusUnauthorized || strings.Contains(body(t, res), "otpauth://") {
		t.Errorf("wrong password: status %d", res.StatusCode)
	}
	res = f.postForm(t, anon, "/enrol", f.origin(), url.Values{"account": {"vera"}, "password": {uiPassword}}, nil)
	page := body(t, res)
	uri := authURI(page)
	if res.StatusCode != http.StatusOK || uri == "" || !strings.Contains(page, "<svg ") {
		t.Fatalf("re-enrol: status %d, URI %v", res.StatusCode, uri != "")
	}
	secret := uriSecret(t, uri)
	res = f.postForm(t, anon, "/enrol", f.origin(), url.Values{"account": {"vera"}, "password": {uiPassword}, "code": {totpAt(secret, f.clock.next())}}, nil)
	if res.StatusCode != http.StatusSeeOther || !f.signedIn(t, anon) {
		t.Fatalf("confirm: %d", res.StatusCode)
	}
}

// The invite and authenticator posts have no session, so only their Origin
// guards them: a foreign one is refused before anything is read.
func TestInviteAndEnrolNeedTheOrigin(t *testing.T) {
	f := newUIFixture(t)
	for _, path := range []string{"/invite", "/enrol"} {
		for _, origin := range []string{"", "null", "http://evil.example"} {
			res := f.postForm(t, newClient(t), path, origin, url.Values{"code": {"x"}, "account": {"dana"}}, nil)
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("POST %s with Origin %q: %d, want 403", path, origin, res.StatusCode)
			}
		}
	}
}

// A render that fails logs the route pattern, never the path: an invite
// code in /invite/<code> stays out of the server log.
func TestRenderFailureLogsNoInviteCode(t *testing.T) {
	f := newUIFixture(t)
	const code = "invite-code-that-must-not-be-logged"
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	req := httptest.NewRequest(http.MethodGet, "/invite/"+code, nil)
	rec := &failingWriter{header: http.Header{}}
	f.ui.Handler().ServeHTTP(rec, req)
	if !strings.Contains(logged.String(), "render GET /invite/{code}") {
		t.Fatalf("the failure was not logged with its pattern: %q", logged.String())
	}
	if strings.Contains(logged.String(), code) {
		t.Errorf("the log carries the invite code: %q", logged.String())
	}
}

// failingWriter is a ResponseWriter whose body write fails.
type failingWriter struct{ header http.Header }

func (w *failingWriter) Header() http.Header       { return w.header }
func (w *failingWriter) WriteHeader(int)           {}
func (w *failingWriter) Write([]byte) (int, error) { return 0, errors.New("write: connection reset") }
