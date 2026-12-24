package ui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// platformLog is the audit log of platform actions.
const platformLog = "_platform"

// platformPages are the operator's GET pages (the org page names the
// fixture's organisation).
var platformPages = []string{"/platform", "/platform/orgs", "/platform/orgs/" + fixtureOrg, "/platform/accounts", "/platform/audit",
	"/platform/nodes", "/platform/hosts", "/platform/notify", "/platform/encryption"}

// platformEntries are the platform log's entries with action.
func (f *uiFixture) platformEntries(t *testing.T, action string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, platformLog), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// bareOperator makes an operator account that belongs to no organisation,
// from a platform invite.
func (f *uiFixture) bareOperator(t *testing.T, name string) *testAccount {
	t.Helper()
	code, err := f.svc.CreatePlatformInvite(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), "test")
	if err != nil {
		t.Fatal(err)
	}
	return f.confirmed(t, code, name)
}

// accountView is name as the operator's account list shows it.
func (f *uiFixture) accountView(t *testing.T, name string) api.AccountView {
	t.Helper()
	as, err := f.svc.Accounts(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range as {
		if a.Name == name {
			return a
		}
	}
	t.Fatalf("no account %s", name)
	return api.AccountView{}
}

// A non-operator sees no Platform group and gets 404, not 403, on every
// platform route, whatever the method; an operator sees the group.
func TestPlatformHiddenFromNonOperators(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	if page := body(t, f.get(t, f.client, "/", nil)); !strings.Contains(page, `href="/platform"`) || !strings.Contains(page, "Platform") {
		t.Error("an operator's sidebar has no Platform group")
	}
	vera := f.account(t, "vera", api.RoleOwner) // an owner of the organisation, not an operator
	c := f.signInAs(t, vera)
	if page := body(t, f.get(t, c, "/", nil)); strings.Contains(page, "/platform") || strings.Contains(page, "Platform") {
		t.Error("a non-operator's sidebar names the Platform")
	}
	before := len(f.platformEntries(t, ""))
	for _, p := range append([]string{"/platform/nope"}, platformPages...) {
		res := f.get(t, c, p, nil)
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s as a non-operator: status %d, want 404", p, res.StatusCode)
		}
	}
	for _, p := range []string{"/platform/invites", "/platform/accounts/dana/operator", "/platform/accounts/dana/unlock", "/platform/accounts/dana/reset-totp",
		"/platform/nodes/box/grant", "/platform/nodes/box/revoke", "/platform/hosts", "/platform/hosts/x.example.com/unassign", "/platform/secrets",
		"/platform/notify/channels", "/platform/notify/channels/ops", "/platform/notify/channels/ops/delete", "/platform/notify/channels/ops/test",
		"/platform/notify/channels/ops/secret"} {
		res := f.post(t, p, url.Values{"reason": {"curious"}, "confirm": {"yes"}, "on": {"false"}})
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("POST %s as a non-operator: status %d, want 404", p, res.StatusCode)
		}
	}
	// 404 before the CSRF check, so a missing token cannot tell 403 from 404.
	if res := f.postForm(t, c, "/platform/accounts/dana/unlock", f.origin(), url.Values{"reason": {"x"}}, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("POST without a token as a non-operator: status %d, want 404", res.StatusCode)
	}
	if got := len(f.platformEntries(t, "")); got != before {
		t.Errorf("a non-operator's requests wrote %d platform entries", got-before)
	}
	if es := f.platformEntries(t, "account.unlock"); len(es) != 0 {
		t.Error("an unlock happened")
	}
}

// An operator with no organisation signs in and lands on /platform; its
// pages work, the organisation's own pages send it back, and it can sign
// out.
func TestOperatorWithNoOrganisationLandsOnPlatform(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t) // dana, the init operator (and owner)
	opie := f.bareOperator(t, "opie")
	c := newClient(t)
	res := f.postForm(t, c, "/sign-in", f.origin(), f.formFor(opie), nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/platform" {
		t.Fatalf("sign-in: status %d, Location %q; want 303 to /platform", res.StatusCode, res.Header.Get("Location"))
	}
	for _, p := range platformPages {
		res := f.get(t, c, p, nil)
		if res.StatusCode != http.StatusOK {
			t.Errorf("GET %s: status %d", p, res.StatusCode)
			continue
		}
		page := body(t, res)
		if !strings.Contains(page, `href="/platform/accounts"`) {
			t.Errorf("GET %s: no Platform sidebar", p)
		}
		for _, org := range []string{`href="/apps"`, `href="/secrets"`, `href="/members"`} {
			if strings.Contains(page, org) {
				t.Errorf("GET %s: the sidebar links %s to an operator of no organisation", p, org)
			}
		}
	}
	for _, p := range []string{"/", "/apps", "/audit", "/account"} {
		res := f.get(t, c, p, nil)
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/platform" {
			t.Errorf("GET %s: status %d, Location %q; want 303 to /platform", p, res.StatusCode, res.Header.Get("Location"))
		}
	}
	// An organisation's action is refused.
	u, _ := url.Parse(f.hs.URL)
	var cookie string
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == session.CookieName {
			cookie = ck.Value
		}
	}
	res = f.postForm(t, c, "/tokens", f.origin(), url.Values{"csrf": {session.CSRFToken(cookie)}, "name": {"x"}, "scope": {"read"}}, nil)
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("POST /tokens in a platform session: status %d, want 403", res.StatusCode)
	}
	res = f.postForm(t, c, "/sign-out", f.origin(), url.Values{"csrf": {session.CSRFToken(cookie)}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-out: status %d", res.StatusCode)
	}
	if res := f.get(t, c, "/platform", nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("after sign-out GET /platform: status %d, want 303 to sign-in", res.StatusCode)
	}
}

// An operator that is demoted loses its platform session at once.
func TestPlatformSessionEndsWhenOperatorIsRemoved(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	opie := f.bareOperator(t, "opie")
	c := newClient(t)
	if res := f.postForm(t, c, "/sign-in", f.origin(), f.formFor(opie), nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", res.StatusCode)
	}
	if res := f.get(t, c, "/platform", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("GET /platform: %d", res.StatusCode)
	}
	if err := f.svc.SetOperator(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), "opie", false, "left the team"); err != nil {
		t.Fatal(err)
	}
	res := f.get(t, c, "/platform", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Errorf("after demotion: status %d, Location %q; want 303 to /sign-in", res.StatusCode, res.Header.Get("Location"))
	}
}

// The platform pages show an organisation's names, members and apps with
// their state, and nothing of its content: no env name or value, no
// secret, no log, no other organisation's audit.
func TestPlatformOrgPageShowsNoContent(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	a := api.OwnerActor(fixtureOrg, api.SourceUI)
	const envName, envValue = "ZZCANARY_ENV_NAME", "zz-canary-env-value-0007"
	if err := f.svc.SetEnv(ctx, a, "galerie", "web."+envName, envValue); err != nil {
		t.Fatal(err)
	}
	// An audit entry of the organisation, with a distinctive target.
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: fixtureOrg, Actor: "dana", Action: "zz.canary", Target: "zz-canary-target"}); err != nil {
		t.Fatal(err)
	}
	opie := f.bareOperator(t, "opie") // an operator who is no member of the organisation
	// Sample pages as a member-operator and as a bare operator.
	sessions := map[string]*http.Client{"member operator": f.client}
	c := newClient(t)
	if res := f.postForm(t, c, "/sign-in", f.origin(), f.formFor(opie), nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in opie: %d", res.StatusCode)
	}
	sessions["bare operator"] = c
	for who, cl := range sessions {
		for _, p := range platformPages {
			res := f.get(t, cl, p, nil)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s: GET %s: status %d", who, p, res.StatusCode)
			}
			page := body(t, res)
			for _, bad := range []string{envName, envValue, "zz-canary-target", "zz.canary", "SESSION_SECRET", "DB_PASSWORD"} {
				if strings.Contains(page, bad) {
					t.Errorf("%s: GET %s carries %q", who, p, bad)
				}
			}
			for kind, v := range f.secretValues {
				if strings.Contains(page, v) {
					t.Errorf("%s: GET %s carries the %s", who, p, kind)
				}
			}
			if p == "/platform/orgs/"+fixtureOrg {
				if !strings.Contains(page, "galerie") || !strings.Contains(page, "dana") {
					t.Errorf("%s: the org page lacks its app or member", who)
				}
				// A link into the organisation's pages only for a member.
				hasSwitch := strings.Contains(page, `action="/org/switch"`)
				if who == "member operator" && !hasSwitch {
					t.Errorf("%s: no way into the organisation it belongs to", who)
				}
				if who == "bare operator" && (hasSwitch || strings.Contains(page, `href="/apps`)) {
					t.Errorf("%s: a link into an organisation it is no member of", who)
				}
			}
		}
	}
}

// Every account action needs a reason: without one the answer is a
// refusal and nothing changes; with one it first shows what it will do and
// changes nothing; only the confirmation acts, and the platform log keeps
// the reason.
func TestPlatformActionsNeedReason(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	f.account(t, "vera", api.RoleViewer)
	actions := []struct{ path, action string }{
		{"/platform/accounts/vera/operator", "account.operator"},
		{"/platform/accounts/vera/unlock", "account.unlock"},
		{"/platform/accounts/vera/reset-totp", "account.totp.reset"},
	}
	state := func() api.AccountView { return f.accountView(t, "vera") }
	before := state()
	for _, a := range actions {
		// No reason, with or without the confirmation: refused.
		for _, form := range []url.Values{{"on": {"true"}}, {"on": {"true"}, "confirm": {"yes"}}, {"reason": {"   "}, "confirm": {"yes"}, "on": {"true"}}} {
			res := f.post(t, a.path, form)
			page := body(t, res)
			if res.StatusCode != http.StatusBadRequest || !strings.Contains(page, "reason") {
				t.Errorf("POST %s %v: status %d, want 400 naming the reason", a.path, form, res.StatusCode)
			}
		}
		// A reason, no confirmation: the preview, nothing changed.
		res := f.post(t, a.path, url.Values{"reason": {"ticket 4412"}, "on": {"true"}})
		page := body(t, res)
		if res.StatusCode != http.StatusOK || !strings.Contains(page, "ticket 4412") || !strings.Contains(page, `name="confirm"`) {
			t.Errorf("POST %s (preview): status %d, want a confirmation form carrying the reason", a.path, res.StatusCode)
		}
		if len(f.platformEntries(t, a.action)) != 0 {
			t.Errorf("POST %s: the preview acted", a.path)
		}
	}
	if got := state(); got.TOTP != before.TOTP || got.Operator != before.Operator || !got.LockedUntil.Equal(before.LockedUntil) {
		t.Errorf("a refused or previewed action changed vera: %+v -> %+v", before, got)
	}

	// Confirmed: each acts and records its reason.
	if res := f.post(t, "/platform/accounts/vera/unlock", url.Values{"reason": {"ticket 4412"}, "confirm": {"yes"}}); res.StatusCode != http.StatusOK {
		t.Fatalf("unlock: status %d", res.StatusCode)
	}
	if res := f.post(t, "/platform/accounts/vera/reset-totp", url.Values{"reason": {"lost phone, ticket 4413"}, "confirm": {"yes"}}); res.StatusCode != http.StatusOK {
		t.Fatalf("reset-totp: status %d", res.StatusCode)
	}
	if res := f.post(t, "/platform/accounts/dana/operator", url.Values{"reason": {"ticket 4414"}, "confirm": {"yes"}, "on": {"false"}}); res.StatusCode != http.StatusConflict {
		t.Errorf("removing the last operator: status %d, want 409", res.StatusCode)
	}
	if got := state(); got.TOTP || !got.LockedUntil.IsZero() {
		t.Errorf("after unlock and reset vera is %+v", got)
	}
	for _, want := range []struct{ action, reason string }{{"account.unlock", "ticket 4412"}, {"account.totp.reset", "lost phone, ticket 4413"}} {
		es := f.platformEntries(t, want.action)
		if len(es) != 1 || es[0].Target != "vera" || es[0].Data["reason"] != want.reason || es[0].Actor != "dana" || es[0].Source != "ui" {
			t.Errorf("%s: platform entries %+v", want.action, es)
		}
	}
	// Making an operator needs a confirmed authenticator; vera has none now.
	if res := f.post(t, "/platform/accounts/vera/operator", url.Values{"reason": {"x"}, "confirm": {"yes"}, "on": {"true"}}); res.StatusCode != http.StatusConflict {
		t.Errorf("operator on without TOTP: status %d, want 409", res.StatusCode)
	}
	// And an operator on, for an account that can be one.
	f.account(t, "wes", api.RoleViewer)
	if res := f.post(t, "/platform/accounts/wes/operator", url.Values{"reason": {"covering the rota"}, "confirm": {"yes"}, "on": {"true"}}); res.StatusCode != http.StatusOK {
		t.Fatalf("operator on: status %d", res.StatusCode)
	}
	es := f.platformEntries(t, "account.operator")
	if len(es) != 1 || es[0].Target != "wes" || es[0].Data["reason"] != "covering the rota" || es[0].Data["on"] != true {
		t.Errorf("account.operator entries: %+v", es)
	}
}

// A platform invite's link is in the answer to the post that made it, and
// on no later page or audit entry; it needs a reason, which the log keeps.
func TestPlatformInviteShownOnce(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	base := len(f.platformEntries(t, "invite.platform.create")) // the init invite is one
	pending := func() int {
		n, err := f.svc.PendingInvites(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	pend := pending()
	if res := f.post(t, "/platform/invites", url.Values{"confirm": {"yes"}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("an invite without a reason: status %d, want 400", res.StatusCode)
	}
	// The preview makes no invite and shows no link.
	res := f.post(t, "/platform/invites", url.Values{"reason": {"a second pair of hands, ticket 77"}})
	if pg := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(pg, `name="confirm"`) || !strings.Contains(pg, "Nothing has changed yet") || tokenRE.MatchString(pg) {
		t.Errorf("preview: status %d, no confirmation form or a link in it", res.StatusCode)
	}
	if got := len(f.platformEntries(t, "invite.platform.create")); got != base || pending() != pend {
		t.Fatal("the preview made an invite")
	}
	if got := len(f.platformEntries(t, "invite.platform.create")); got != base {
		t.Fatal("a refused invite was made")
	}
	res = f.post(t, "/platform/invites", url.Values{"reason": {"a second pair of hands, ticket 77"}, "confirm": {"yes"}})
	page := body(t, res)
	m := tokenRE.FindAllStringSubmatch(page, -1)
	if res.StatusCode != http.StatusOK || len(m) != 2 {
		t.Fatalf("invite: status %d, %d copy boxes", res.StatusCode, len(m))
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q, want no-store", res.Header.Get("Cache-Control"))
	}
	link, code := m[0][1], m[1][1]
	if !strings.Contains(link, "/invite/"+code) || !strings.Contains(page, "not shown again") {
		t.Error("the answer lacks the link or says nothing about it being shown once")
	}
	for _, p := range append(platformPages, "/", "/members", "/audit", "/account", "/tokens") {
		if strings.Contains(body(t, f.get(t, f.client, p, nil)), code) {
			t.Errorf("GET %s carries the invite code", p)
		}
	}
	es := f.platformEntries(t, "invite.platform.create")
	if len(es) != base+1 {
		t.Fatalf("invite.platform.create entries: %+v", es)
	}
	es = es[base:]
	if es[0].Actor != "dana" || es[0].Data["reason"] != "a second pair of hands, ticket 77" {
		t.Fatalf("invite.platform.create entry: %+v", es[0])
	}
	if strings.Contains(es[0].Actor+es[0].Target+strings.Join(mapStrings(es[0].Data), " "), code) {
		t.Error("the audit entry carries the code")
	}
	// The code makes an operator account.
	f.confirmed(t, code, "newop")
	if v := f.accountView(t, "newop"); !v.Operator || len(v.Orgs) != 0 {
		t.Errorf("the invited account: %+v", v)
	}
}

// The overview counts, the account list and the platform log render with
// what they should: counts, TOTP gaps, locks, filters.
func TestPlatformPagesShowWhatTheyShould(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	// An admin who has not confirmed an authenticator.
	ctx := context.Background()
	code, err := f.svc.CreateInvite(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), api.InviteRequest{Role: api.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.AcceptInvite(ctx, code, "pam", uiPassword, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if res := f.post(t, "/platform/invites", url.Values{"reason": {"one pending"}, "confirm": {"yes"}}); res.StatusCode != http.StatusOK {
		t.Fatalf("invite: %d", res.StatusCode)
	}
	page := body(t, f.get(t, f.client, "/platform", nil))
	for _, want := range []string{"Organisations", "Accounts", "1 pending invite", "pam"} {
		if !strings.Contains(page, want) {
			t.Errorf("/platform lacks %q", want)
		}
	}
	page = body(t, f.get(t, f.client, "/platform/orgs", nil))
	if !strings.Contains(page, fixtureOrg) || !strings.Contains(page, `href="/platform/orgs/`+fixtureOrg+`"`) {
		t.Error("/platform/orgs lacks the organisation or its link")
	}
	page = body(t, f.get(t, f.client, "/platform/accounts", nil))
	for _, want := range []string{"dana", "pam", `action="/platform/accounts/pam/unlock"`, `action="/platform/accounts/pam/reset-totp"`, `name="reason"`, "Wrong codes"} {
		if !strings.Contains(page, want) {
			t.Errorf("/platform/accounts lacks %q", want)
		}
	}
	if strings.Contains(page, "Locked until") {
		t.Error("/platform/accounts shows a lock column, though nothing locks an account")
	}
	// The log lists platform entries only, filtered by actor and action.
	if _, err := f.log.Append(context.Background(), audit.Entry{OrgID: fixtureOrg, Actor: "dana", Action: "zz.canary", Target: "x"}); err != nil {
		t.Fatal(err)
	}
	page = body(t, f.get(t, f.client, "/platform/audit", nil))
	if strings.Contains(page, "zz.canary") || !strings.Contains(page, "invite.platform.create") {
		t.Error("/platform/audit: wrong log")
	}
	page = body(t, f.get(t, f.client, "/platform/audit?action=invite.platform.create&actor=dana", nil))
	if !strings.Contains(page, "invite.platform.create") || strings.Contains(page, "platform.accounts") {
		t.Error("/platform/audit does not filter")
	}
	page = body(t, f.get(t, f.client, "/platform/audit?actor=nobody-at-all", nil))
	if strings.Contains(page, "invite.platform.create") {
		t.Error("/platform/audit ignores the actor filter")
	}
}

// An operator of no organisation that later becomes a member can switch into
// the organisation from the platform pages, without signing in again.
func TestPlatformOnlySessionCanSwitchIntoANewMembership(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	opie := f.bareOperator(t, "opie")
	c := newClient(t)
	if res := f.postForm(t, c, "/sign-in", f.origin(), f.formFor(opie), nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", res.StatusCode)
	}
	if strings.Contains(body(t, f.get(t, c, "/platform", nil)), `action="/org/switch"`) {
		t.Error("a switcher with no organisation to switch to")
	}
	if err := allApps(f.st, fixtureOrg).SetMember(context.Background(), opie.ID, "viewer", ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body(t, f.get(t, c, "/platform", nil)), `action="/org/switch"`) {
		t.Fatal("no switcher after opie became a member")
	}
	cookie := cookieOf(t, f, c)
	res := f.postForm(t, c, "/org/switch", f.origin(), url.Values{"csrf": {session.CSRFToken(cookie)}, "org": {fixtureOrg}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("switch: status %d, Location %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res := f.get(t, c, "/apps", nil); res.StatusCode != http.StatusOK {
		t.Errorf("GET /apps after switching: %d", res.StatusCode)
	}
	if page := body(t, f.get(t, c, "/", nil)); !strings.Contains(page, `href="/platform"`) {
		t.Error("the operator's organisation session has no Platform group")
	}
}

// cookieOf is c's session cookie value.
func cookieOf(t *testing.T, f *uiFixture, c *http.Client) string {
	t.Helper()
	u, _ := url.Parse(f.hs.URL)
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == session.CookieName {
			return ck.Value
		}
	}
	t.Fatal("no session cookie")
	return ""
}

// An action on one's own account that ends one's own access does not
// re-render the page for the stale actor: it redirects.
func TestPlatformSelfActionsRedirect(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	opie := f.bareOperator(t, "opie")
	c := newClient(t)
	if res := f.postForm(t, c, "/sign-in", f.origin(), f.formFor(opie), nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", res.StatusCode)
	}
	tok := session.CSRFToken(cookieOf(t, f, c))
	res := f.postForm(t, c, "/platform/accounts/opie/operator", f.origin(),
		url.Values{"csrf": {tok}, "reason": {"stepping down"}, "confirm": {"yes"}, "on": {"false"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Errorf("self-demotion: status %d, Location %q; want 303 to /", res.StatusCode, res.Header.Get("Location"))
	}
	// Dana resets her own authenticator: her session ends.
	res = f.post(t, "/platform/accounts/dana/reset-totp", url.Values{"reason": {"new phone"}, "confirm": {"yes"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Errorf("self reset: status %d, Location %q; want 303 to /sign-in", res.StatusCode, res.Header.Get("Location"))
	}
}
