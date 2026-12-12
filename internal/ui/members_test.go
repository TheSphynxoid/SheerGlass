package ui

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// inviteFrom posts the invite form as the signed-in session and returns the
// response body and the code in it.
func (f *uiFixture) inviteFrom(t *testing.T, role string) (page, code string) {
	t.Helper()
	res := f.post(t, "/members/invite", url.Values{"role": {role}})
	page = body(t, res)
	m := tokenRE.FindAllStringSubmatch(page, -1)
	if res.StatusCode != http.StatusOK || len(m) != 2 {
		t.Fatalf("invite as %s: status %d, %d copy boxes", role, res.StatusCode, len(m))
	}
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("the invite answer's Cache-Control = %q", got)
	}
	return page, m[1][1]
}

// An invite's link is in the answer to the post that made it and on no
// later page: not the members page, not another page, not the audit log's
// page, not another session's pages.
func TestInviteLinkNotInLaterPages(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	page, code := f.inviteFrom(t, "viewer")
	if !strings.Contains(page, "/invite/"+code) || !strings.Contains(page, "not shown again") {
		t.Fatal("the answer lacks the link or says nothing about it being shown once")
	}
	f.signInAs(t, f.defaultAccount(t)) // a second session of the same account
	second := f.client
	vera := f.account(t, "vera", api.RoleViewer)
	other := f.signInAs(t, vera) // another account's session
	for _, c := range []*http.Client{second, other} {
		for _, p := range []string{"/members", "/tokens", "/account", "/", "/audit", "/apps", "/settings", "/sign-in", "/invite"} {
			res := f.get(t, c, p, nil)
			if strings.Contains(body(t, res), code) {
				t.Errorf("GET %s carries the invite code", p)
			}
		}
	}
	// The audit log names the invite, not its code.
	for _, e := range f.auditOf(t, "invite.create") {
		if strings.Contains(e.Actor+e.Target+strings.Join(mapStrings(e.Data), " "), code) {
			t.Errorf("the audit entry carries the code: %+v", e)
		}
	}
	f.signIn(t) // back to the owner
	// The same answer, asked again, makes another invite: the first is not
	// recoverable.
	_, code2 := f.inviteFrom(t, "viewer")
	if code2 == code {
		t.Error("two invites share a code")
	}
}

func mapStrings(m map[string]any) []string {
	var out []string
	for _, v := range m {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// An invite is at most the inviter's own role, and the form offers no more.
func TestInviteRolesFollowTheInviter(t *testing.T) {
	f := newUIFixture(t)
	adm := f.account(t, "adam", api.RoleAdmin)
	f.signInAs(t, adm)
	b := f.pageText(t, f.client, "/members")
	section := b[strings.Index(b, `id="invite-dialog"`):]
	for _, want := range []string{`<option value="admin"`, `<option value="deployer"`, `<option value="viewer"`} {
		if !strings.Contains(section, want) {
			t.Errorf("an admin's invite form lacks %q", want)
		}
	}
	if strings.Contains(section, `<option value="owner"`) {
		t.Error("an admin's invite form offers owner")
	}
	// Asking for it anyway is refused by the service.
	res := f.post(t, "/members/invite", url.Values{"role": {"owner"}})
	if res.StatusCode != http.StatusForbidden || tokenRE.MatchString(body(t, res)) {
		t.Errorf("an admin's owner invite: status %d", res.StatusCode)
	}
}

// Every control is shown to a session that may use it and only to one,
// and the server checks again: a viewer sees none of the write buttons of
// the members, tokens and account pages, a post that sidesteps the page is
// refused with 403 and audited, and nothing changes.
func TestViewerSeesNoWriteButtons(t *testing.T) {
	f := newUIFixture(t)
	vera := f.account(t, "vera", api.RoleViewer)
	eli := f.account(t, "eli", api.RoleDeployer)

	// What each role sees of /members.
	f.signIn(t)
	owner := f.pageText(t, f.client, "/members")
	for _, want := range []string{"Change role", ">Remove member<", "Make an invite link", `<option value="owner"`} {
		if !strings.Contains(owner, want) {
			t.Errorf("the owner's members page lacks %q", want)
		}
	}
	for _, who := range []*testAccount{vera, eli} {
		f.signInAs(t, who)
		b := f.pageText(t, f.client, "/members")
		for _, bad := range []string{"Change role", ">Remove member<", ">Remove role<", "Give the role", "Make an invite link", "/members/invite", "/access\"", "/remove\""} {
			if strings.Contains(b, bad) {
				t.Errorf("%s sees %q on /members", who.Name, bad)
			}
		}
		if !strings.Contains(b, "vera") || !strings.Contains(b, "dana") {
			t.Errorf("%s does not see the member list", who.Name)
		}
		// The tokens page: own tokens only, no integration option, and only
		// the scopes the role allows.
		tb := f.pageText(t, f.client, "/tokens")
		if strings.Contains(tb, `name="integration"`) {
			t.Errorf("%s is offered an integration token", who.Name)
		}
		for _, scope := range []string{"write", "secrets", "admin"} {
			if strings.Contains(tb, `name="scope" value="`+scope+`"`) {
				t.Errorf("%s is offered the %s scope", who.Name, scope)
			}
		}
		if !strings.Contains(tb, `name="scope" value="read"`) {
			t.Errorf("%s is not offered the read scope", who.Name)
		}
	}
	f.signInAs(t, eli)
	if tb := f.pageText(t, f.client, "/tokens"); !strings.Contains(tb, `name="scope" value="deploy"`) {
		t.Error("a deployer is not offered the deploy scope")
	}

	// The server checks again. A viewer posting what its page never offers:
	f.signInAs(t, vera)
	before := f.auditCount(t)
	for _, c := range []struct {
		path string
		form url.Values
	}{
		{"/members/dana/access", url.Values{"role": {"viewer"}}},
		{"/members/dana/remove", url.Values{"confirm": {"yes"}}},
		{"/members/invite", url.Values{"role": {"viewer"}}},
	} {
		res := f.post(t, c.path, c.form)
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("viewer POST %s = %d, want 403", c.path, res.StatusCode)
		}
	}
	if n := f.auditCount(t) - before; n != 3 {
		t.Errorf("%d audit entries for 3 refused writes, want 3", n)
	}
	ms, err := f.svc.Members(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil || len(ms) != 3 {
		t.Errorf("members after the refusals: %+v, %v", ms, err)
	}
	// A token request for more than the role: refused by the service, and no
	// token is made (the page does not show one either).
	for _, form := range []url.Values{
		{"name": {"sneaky"}, "scope": {"write"}, "expires": {"0"}},
		{"name": {"sneaky"}, "scope": {"read"}, "integration": {"yes"}, "expires": {"0"}},
	} {
		res := f.post(t, "/tokens", form)
		b := body(t, res)
		if res.StatusCode != http.StatusForbidden || tokenRE.MatchString(b) {
			t.Errorf("viewer POST /tokens %v = %d", form, res.StatusCode)
		}
	}
	ts, err := f.svc.Tokens(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range ts {
		if tk.Name == "sneaky" {
			t.Errorf("a refused token exists: %+v", tk)
		}
	}
}

// An owner changes a role and removes a member: the member's sessions end
// with it (the service does it in the same transaction), the page says how
// many things ended, and a post without the confirmation changes nothing.
func TestMemberRoleAndRemoval(t *testing.T) {
	f := newUIFixture(t)
	vera := f.account(t, "vera", api.RoleViewer)
	cv := f.signInAs(t, vera)
	f.signIn(t) // dana
	res := f.post(t, "/members/vera/access", url.Values{"role": {"deployer"}})
	b := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "vera is now deployer") || !strings.Contains(b, "Ended 0 tokens and 1 session") {
		t.Fatalf("change role: status %d, page says %.200s", res.StatusCode, b)
	}
	if f.signedIn(t, cv) {
		t.Error("the demoted or promoted member's session survived the change")
	}
	if es := f.auditOf(t, "member.access"); len(es) != 1 || es[0].Actor != "dana" {
		t.Errorf("member.access = %+v", es)
	}
	// An unknown role is refused with a notice and a status.
	res = f.post(t, "/members/vera/access", url.Values{"role": {"emperor"}})
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body(t, res), "unknown role") {
		t.Errorf("unknown role: status %d", res.StatusCode)
	}
	// Removal needs the box ticked.
	res = f.post(t, "/members/vera/remove", nil)
	if res.StatusCode != http.StatusBadRequest || len(f.auditOf(t, "member.remove")) != 0 {
		t.Errorf("unconfirmed removal: status %d", res.StatusCode)
	}
	res = f.post(t, "/members/vera/remove", url.Values{"confirm": {"yes"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(body(t, res), "vera is no longer a member") {
		t.Fatalf("removal: status %d", res.StatusCode)
	}
	if es := f.auditOf(t, "member.remove"); len(es) != 1 {
		t.Errorf("member.remove = %+v", es)
	}
	// Signing in as the removed member is no longer possible.
	res = f.postForm(t, newClient(t), "/sign-in", f.origin(), f.formFor(vera), nil)
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("a removed member signs in: %d, want 403 (no organisation)", res.StatusCode)
	}
	// The last owner cannot be removed or demoted, by themselves least of all.
	for _, c := range []struct {
		path string
		form url.Values
	}{
		{"/members/dana/remove", url.Values{"confirm": {"yes"}}},
		{"/members/dana/access", url.Values{"role": {"viewer"}}},
	} {
		res := f.post(t, c.path, c.form)
		if res.StatusCode < 400 {
			t.Errorf("POST %s as the last owner: %d", c.path, res.StatusCode)
		}
	}
	if !f.signedIn(t, f.client) {
		t.Error("a refused change ended the owner's session")
	}
}

// Demoting yourself ends your own session: the browser goes to the sign-in.
func TestOwnRoleChangeSignsOut(t *testing.T) {
	f := newUIFixture(t)
	f.account(t, "olly", api.RoleOwner) // a second owner, so dana may step down
	f.signIn(t)
	res := f.post(t, "/members/dana/access", url.Values{"role": {"viewer"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Fatalf("status %d to %q, want 303 to /sign-in", res.StatusCode, res.Header.Get("Location"))
	}
	if f.signedIn(t, f.client) {
		t.Error("the session survived the account's own demotion")
	}
}

// Leaving an organisation of several moves the session to the next one; the
// last organisation signs the browser out.
func TestLeaveMovesToTheNextOrg(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	vera := f.account(t, "vera", api.RoleOwner) // a second owner, so dana may leave
	_ = vera
	acme := f.otherOrg(t, f.dana, "acme", "Acme")
	res := f.post(t, "/org/leave", url.Values{"confirm": {"yes"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" || sessionCookie(res) == nil {
		t.Fatalf("leave: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	f.cookie = sessionCookie(res).Value
	sess, err := f.sessions.Lookup(context.Background(), f.cookie)
	if err != nil || sess.Org != acme.ID {
		t.Fatalf("the new session = %+v, %v; want it in acme", sess, err)
	}
	if !f.signedIn(t, f.client) {
		t.Error("not signed in after leaving")
	}
}

// Leaving: after the box is ticked the membership ends, the session with
// it; the last owner cannot leave.
func TestLeaveOrg(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	owner, ownerCookie := f.client, f.cookie
	vera := f.account(t, "vera", api.RoleViewer)
	f.signInAs(t, vera)
	if b := f.pageText(t, f.client, "/account"); !strings.Contains(b, "<dd>viewer</dd>") || !strings.Contains(b, `action="/org/leave"`) {
		t.Error("the account page lacks the role or the leave form")
	}
	if res := f.post(t, "/org/leave", nil); res.StatusCode != http.StatusBadRequest || !f.signedIn(t, f.client) {
		t.Errorf("unconfirmed leave: %d", res.StatusCode)
	}
	res := f.post(t, "/org/leave", url.Values{"confirm": {"yes"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" || f.signedIn(t, f.client) {
		t.Errorf("leave: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	f.client, f.cookie = owner, ownerCookie
	res = f.post(t, "/org/leave", url.Values{"confirm": {"yes"}})
	if res.StatusCode < 400 || !f.signedIn(t, owner) {
		t.Errorf("the last owner left: %d", res.StatusCode)
	}
}

// A token is shown once, in the answer to the post that made it; it works
// for the API; the page lists it by name and id, never by value; revoking
// needs the box ticked and ends it.
func TestTokenShownOnce(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	res := f.post(t, "/tokens", url.Values{"name": {"laptop"}, "scope": {"read", "deploy"}, "expires": {"2592000"}})
	page := body(t, res)
	m := tokenRE.FindStringSubmatch(page)
	if res.StatusCode != http.StatusOK || m == nil || !strings.Contains(page, "not shown again") {
		t.Fatalf("create: status %d", res.StatusCode)
	}
	tok := m[1]
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	a, err := f.svc.Authenticate(context.Background(), tok)
	if err != nil || a.Name != "dana" || !a.Holds(authz.AppRead) || !a.Holds(authz.Deploy) || a.Holds(authz.OrgWrite) {
		t.Fatalf("the token acts as %+v, %v", a, err)
	}
	other := f.signInAs(t, f.dana)
	for _, c := range []*http.Client{f.client, other} {
		for _, p := range []string{"/tokens", "/members", "/account", "/"} {
			if b := f.pageText(t, c, p); strings.Contains(b, tok) {
				t.Errorf("GET %s carries the token", p)
			}
		}
	}
	list := f.pageText(t, f.client, "/tokens")
	if !strings.Contains(list, "<b>laptop</b>") || !strings.Contains(list, "read, deploy") {
		t.Error("the list lacks the token's name or scopes")
	}
	re := regexpFirst(t, list[strings.Index(list, "<b>laptop</b>"):], `/tokens/([0-9a-f]+)/revoke`)
	// Unconfirmed: nothing changes.
	if res := f.post(t, "/tokens/"+re+"/revoke", nil); res.StatusCode != http.StatusBadRequest {
		t.Errorf("unconfirmed revoke: %d", res.StatusCode)
	}
	if _, err := f.svc.Authenticate(context.Background(), tok); err != nil {
		t.Error("an unconfirmed revoke ended the token")
	}
	if res := f.post(t, "/tokens/"+re+"/revoke", url.Values{"confirm": {"yes"}}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("revoke: %d", res.StatusCode)
	}
	if _, err := f.svc.Authenticate(context.Background(), tok); !api.IsUnauthenticated(err) {
		t.Errorf("the revoked token still authenticates: %v", err)
	}
	if es := f.auditOf(t, "token.create"); len(es) != 1 || es[0].Actor != "dana" || strings.Contains(es[0].Target+es[0].Actor, tok) {
		t.Errorf("token.create = %+v", es)
	}
}

// An owner makes an integration token (it belongs to no account) and sees
// every token of the organisation; a member sees its own only and revokes
// only those.
func TestTokensOfOthers(t *testing.T) {
	f := newUIFixture(t)
	eli := f.account(t, "eli", api.RoleDeployer)
	f.signIn(t)
	if res := f.post(t, "/tokens", url.Values{"name": {"ci"}, "scope": {"deploy"}, "integration": {"yes"}, "expires": {"0"}}); res.StatusCode != http.StatusOK {
		t.Fatalf("integration token: %d", res.StatusCode)
	}
	list := f.pageText(t, f.client, "/tokens")
	if !strings.Contains(list, "<b>ci</b>") || !strings.Contains(list, "integration") {
		t.Error("the owner does not see the integration token")
	}
	ciID := regexpFirst(t, list[strings.Index(list, "<b>ci</b>"):], `/tokens/([0-9a-f]+)/revoke`)
	f.signInAs(t, eli)
	if res := f.post(t, "/tokens", url.Values{"name": {"mine"}, "scope": {"read"}, "expires": {"0"}}); res.StatusCode != http.StatusOK {
		t.Fatalf("eli's token: %d", res.StatusCode)
	}
	list = f.pageText(t, f.client, "/tokens")
	if strings.Contains(list, "<b>ci</b>") || !strings.Contains(list, "<b>mine</b>") {
		t.Error("a member does not see exactly its own tokens")
	}
	// Another's token is not found to a member.
	res := f.post(t, "/tokens/"+ciID+"/revoke", url.Values{"confirm": {"yes"}})
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("a member revokes another's token: %d, want 404", res.StatusCode)
	}
	// A bad lifetime and no scope are refused with a notice.
	for _, form := range []url.Values{
		{"name": {"x"}, "scope": {"read"}, "expires": {"-5"}},
		{"name": {"x"}, "expires": {"0"}},
		{"name": {"x"}, "scope": {"bogus"}, "expires": {"0"}},
	} {
		if res := f.post(t, "/tokens", form); res.StatusCode != http.StatusBadRequest {
			t.Errorf("POST /tokens %v = %d, want 400", form, res.StatusCode)
		}
	}
}

// Removing an admin also revokes the integration tokens they made (R13):
// the page says how many tokens ended.
func TestRemovingAnAdminRevokesTheirIntegrationTokens(t *testing.T) {
	f := newUIFixture(t)
	adm := f.account(t, "adam", api.RoleAdmin)
	f.signInAs(t, adm)
	res := f.post(t, "/tokens", url.Values{"name": {"ci"}, "scope": {"deploy"}, "integration": {"yes"}, "expires": {"0"}})
	tok := tokenRE.FindStringSubmatch(body(t, res))
	if tok == nil {
		t.Fatal("no integration token")
	}
	f.signIn(t)
	res = f.post(t, "/members/adam/remove", url.Values{"confirm": {"yes"}})
	if !strings.Contains(body(t, res), "Ended 1 token and 1 session") {
		t.Error("the page does not say what ended")
	}
	if _, err := f.svc.Authenticate(context.Background(), tok[1]); !api.IsUnauthenticated(err) {
		t.Errorf("the departed admin's integration token still works: %v", err)
	}
}

// regexpFirst is the first capture of pattern in s.
func regexpFirst(t *testing.T, s, pattern string) string {
	t.Helper()
	m := regexp.MustCompile(pattern).FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("no %q in the page", pattern)
	}
	return m[1]
}

// bindingsIn is account id's bindings in the fixture's organisation as
// role@scope (role@org, role@<app name>), sorted.
func bindingsIn(t *testing.T, f *uiFixture, id string, names map[string]string) []string {
	t.Helper()
	bs, err := allApps(f.st, fixtureOrg).Bindings(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, b := range bs {
		scope := "org"
		if b.ScopeKind == store.ScopeKindApp {
			scope = names[b.ScopeID]
		}
		out = append(out, b.RoleID+"@"+scope)
	}
	slices.Sort(out)
	return out
}

// On the members page each person has one row, their roles one per line,
// and their actions in dialogs: the change dialog names the role it
// changes (the organisation's or an app's) and preselects the person's own
// role only when they hold one, never a default owner, listing the roles
// least powerful first; removing a role is offered only to a person with
// more than one, and ends that binding alone. A member whose one role is
// on an app is removed whole from the page.
func TestMembersPageAppRows(t *testing.T) {
	f := newUIFixture(t)
	ctx := context.Background()
	all := allApps(f.st, fixtureOrg)
	names := map[string]string{}
	for _, n := range []string{"shop", "blog"} {
		a, err := all.EnsureApp(ctx, n)
		if err != nil {
			t.Fatal(err)
		}
		names[a.ID] = n
	}
	vera := f.account(t, "vera", api.RoleViewer)
	owner := api.OwnerActor(fixtureOrg, api.SourceCLI)
	if _, err := f.svc.SetMemberAccess(ctx, owner, "vera", api.AccessRequest{Role: api.RoleDeployer, Apps: []string{"shop", "blog"}}); err != nil {
		t.Fatal(err)
	}
	// ada holds roles on apps alone.
	ada := f.account(t, "ada", api.RoleViewer)
	if _, err := f.svc.SetMemberAccess(ctx, owner, "ada", api.AccessRequest{Role: api.RoleAdmin, Apps: []string{"shop"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.RemoveMemberAccess(ctx, owner, "ada", ""); err != nil {
		t.Fatal(err)
	}
	c := f.signIn(t) // dana, the owner
	page := body(t, f.get(t, c, "/members", nil))
	rowOf := func(account string) string {
		return regexp.MustCompile(`(?s)<tr data-member="` + account + `">.*?</tr>`).FindString(page)
	}
	for _, who := range []string{"dana", "vera", "ada"} {
		if n := strings.Count(page, `<tr data-member="`+who+`">`); n != 1 {
			t.Errorf("%s has %d rows, want 1", who, n)
		}
	}
	veraRow, adaRow, danaRow := rowOf("vera"), rowOf("ada"), rowOf("dana")
	for _, line := range []string{`data-scope="Organisation">viewer · Organisation<`, `data-scope="shop">deployer · shop<`, `data-scope="blog">deployer · blog<`} {
		if !strings.Contains(veraRow, line) {
			t.Errorf("vera's roles lack %q: %s", line, veraRow)
		}
	}
	// The change dialog: which role, then the new one.
	change := func(row string) string {
		return regexp.MustCompile(`(?s)<dialog id="member-\d+-change".*?</dialog>`).FindString(row)
	}
	newRole := func(row string) string {
		return regexp.MustCompile(`(?s)<select class="input" name="role" required>.*?</select>`).FindString(change(row))
	}
	if got := regexp.MustCompile(`<option value="(\w*)">`).FindAllStringSubmatch(
		regexp.MustCompile(`(?s)name="apps" required>.*?</select>`).FindString(change(veraRow)), -1); len(got) != 3 || got[0][1] != "" {
		t.Errorf("vera's change dialog offers %v, want the organisation and her two apps", got)
	}
	if sel := newRole(veraRow); !strings.Contains(sel, `<option value="" disabled selected>`) || strings.Contains(sel, `" selected>`+"owner") {
		t.Errorf("vera's new role = %s, want the blank selected (she holds three)", sel)
	}
	if sel := newRole(adaRow); !strings.Contains(sel, `<option value="admin" selected>`) {
		t.Errorf("ada's new role = %s, want her own admin selected", sel)
	}
	if sel := newRole(danaRow); !strings.Contains(sel, `<option value="owner" selected>`) {
		t.Errorf("dana's new role = %s, want her own owner selected", sel)
	}
	if got := regexp.MustCompile(`<option value="(\w+)"`).FindAllStringSubmatch(newRole(veraRow), -1); len(got) != 4 || got[0][1] != "viewer" || got[3][1] != "owner" {
		t.Errorf("vera's new role lists %v, want viewer first and owner last", got)
	}
	// A select with no role chosen yet (giving one) preselects the blank.
	give := regexp.MustCompile(`(?s)<dialog id="member-\d+-give".*?</select>`).FindString(adaRow)
	if !strings.Contains(give, `<option value="" disabled selected>`) || strings.Contains(give, `value="owner" selected`) {
		t.Errorf("ada's give-a-role select = %s, want the blank selected", give)
	}
	if !strings.Contains(adaRow, `action="/members/ada/remove"`) || strings.Contains(adaRow, `/members/ada/access/remove`) || strings.Contains(adaRow, "Remove a role…") {
		t.Errorf("ada's row offers no whole removal, or removing her last role: %s", adaRow)
	}
	if !strings.Contains(veraRow, `action="/members/vera/access/remove"`) || !strings.Contains(veraRow, "Remove a role…") {
		t.Errorf("vera's row offers no role removal: %s", veraRow)
	}
	allIDs := regexp.MustCompile(` id="([^"]+)"`).FindAllStringSubmatch(page, -1)
	seen := map[string]bool{}
	for _, m := range allIDs {
		if seen[m[1]] {
			t.Errorf("id %q appears twice", m[1])
		}
		seen[m[1]] = true
	}

	// Remove on vera's shop row ends that binding alone.
	res := f.post(t, "/members/vera/access/remove", url.Values{"confirm": {"yes"}, "app": {"shop"}})
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "vera no longer has a role on shop") {
		t.Fatalf("remove vera on shop = %d %.300s", res.StatusCode, b)
	}
	if got, want := bindingsIn(t, f, vera.ID, names), []string{"deployer@blog", "viewer@org"}; !slices.Equal(got, want) {
		t.Errorf("vera = %v, want %v", got, want)
	}
	// ada's last binding: refused, nothing changes, and she gains no
	// organisation binding.
	res = f.post(t, "/members/ada/access/remove", url.Values{"confirm": {"yes"}, "app": {"shop"}})
	if res.StatusCode != http.StatusConflict {
		t.Errorf("remove ada's last binding = %d, want 409", res.StatusCode)
	}
	if got, want := bindingsIn(t, f, ada.ID, names), []string{"admin@shop"}; !slices.Equal(got, want) {
		t.Errorf("ada = %v, want %v", got, want)
	}
	if es := f.auditOf(t, "member.remove"); len(es) != 0 {
		t.Errorf("a whole membership was removed: %+v", es)
	}
	// Removing ada, the member, works from the page.
	res = f.post(t, "/members/ada/remove", url.Values{"confirm": {"yes"}})
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "ada is no longer a member") {
		t.Fatalf("remove ada = %d %.300s", res.StatusCode, b)
	}
	if es := f.auditOf(t, "member.remove"); len(es) != 1 || es[0].Target != "ada" {
		t.Errorf("member.remove = %+v", es)
	}
}

// The members page lists one row per binding (account, role, where), and
// its forms post the role and the apps: a role given on an app lands on
// that app alone; a form that says "apps" with none ticked, or the
// organisation with apps ticked, changes nothing.
func TestMembersPageBindings(t *testing.T) {
	f := newUIFixture(t)
	ctx := context.Background()
	owner := api.OwnerActor(fixtureOrg, api.SourceCLI)
	all := allApps(f.st, fixtureOrg)
	names := map[string]string{}
	a, err := all.EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	names[a.ID] = "shop"
	f.account(t, "ann", api.RoleOwner)
	dee := f.account(t, "dee", api.RoleViewer)
	if _, err := f.svc.SetMemberAccess(ctx, owner, "dee", api.AccessRequest{Role: api.RoleDeployer, Apps: []string{"shop"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.RemoveMemberAccess(ctx, owner, "dee", ""); err != nil {
		t.Fatal(err)
	}
	c := f.signIn(t)
	page := body(t, f.get(t, c, "/members", nil))
	row := regexp.MustCompile(`(?s)<tr data-member="([^"]+)">.*?</tr>`)
	line := regexp.MustCompile(`<div class="role-line" data-scope="([^"]+)">(\w+) · ([^<]+)</div>`)
	var rows []string
	for _, m := range row.FindAllStringSubmatch(page, -1) {
		for _, l := range line.FindAllStringSubmatch(m[0], -1) {
			if l[1] != l[3] {
				t.Errorf("role line %q: data-scope %q", l[0], l[1])
			}
			rows = append(rows, m[1]+" "+l[2]+" "+l[3])
		}
	}
	for _, want := range []string{"dee deployer shop", "ann owner Organisation"} {
		if !slices.Contains(rows, want) {
			t.Errorf("rows %q lack %q", rows, want)
		}
	}
	// What the change dialog posts: the app whose role it changes, no
	// scope (an empty app is the organisation's).
	if res := f.post(t, "/members/dee/access", url.Values{"apps": {"shop"}, "role": {"viewer"}}); res.StatusCode != http.StatusOK {
		t.Errorf("change dee on shop = %d", res.StatusCode)
	}
	if got := bindingsIn(t, f, dee.ID, names); !slices.Equal(got, []string{"viewer@shop"}) {
		t.Errorf("after the change dee = %v, want viewer@shop", got)
	}
	// What the give-a-role form posts.
	for _, c := range []struct {
		form url.Values
		code int
		want []string
	}{
		{url.Values{"role": {"viewer"}, "scope": {"apps"}}, http.StatusBadRequest, []string{"viewer@shop"}},
		{url.Values{"role": {"viewer"}, "scope": {"organisation"}, "apps": {"shop"}}, http.StatusBadRequest, []string{"viewer@shop"}},
		{url.Values{"role": {"admin"}, "scope": {"apps"}, "apps": {"shop"}}, http.StatusOK, []string{"admin@shop"}},
		{url.Values{"role": {"viewer"}, "scope": {"organisation"}}, http.StatusOK, []string{"admin@shop", "viewer@org"}},
	} {
		res := f.post(t, "/members/dee/access", c.form)
		if res.StatusCode != c.code {
			t.Errorf("POST /members/dee/access %v = %d, want %d", c.form, res.StatusCode, c.code)
		}
		if got := bindingsIn(t, f, dee.ID, names); !slices.Equal(got, c.want) {
			t.Errorf("after %v dee = %v, want %v", c.form, got, c.want)
		}
	}
	if es := f.auditOf(t, "member.access"); len(es) != 4 { // the set-up's, the change dialog's and the two that changed
		t.Errorf("member.access entries = %d, want 4", len(es))
	}
}
