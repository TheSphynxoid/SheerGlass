package ui

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// "New organisation" creates one over CreateOrg: the session's account is
// its owner and the session moves to it. A viewer is offered no form and is
// refused.
func TestUICreateOrg(t *testing.T) {
	f := newUIFixture(t)
	ctx := context.Background()
	f.signIn(t)
	if b := f.pageText(t, f.client, "/"); !strings.Contains(b, `action="/orgs"`) || !strings.Contains(b, "New organisation") {
		t.Fatal("the top bar offers no New organisation")
	}
	res := f.post(t, "/orgs", url.Values{"slug": {"acme"}, "name": {"Acme Studio"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("create: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	orgs, err := f.svc.AccountOrgs(ctx, f.dana.ID)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(orgs, func(o api.OrgView) bool { return o.Slug == "acme" })
	if i < 0 || orgs[i].Name != "Acme Studio" {
		t.Fatalf("AccountOrgs = %+v", orgs)
	}
	acme := orgs[i]
	if got := orgRoles(t, f.st, acme.ID, f.dana.ID); !slices.Equal(got, []string{"owner"}) {
		t.Errorf("dana in acme = %v; want owner", got)
	}
	sess, err := f.sessions.Lookup(ctx, f.cookie)
	if err != nil || sess.Org != acme.ID {
		t.Fatalf("session after the create = %+v, %v", sess, err)
	}
	if b := f.pageText(t, f.client, "/"); !strings.Contains(b, `<span class="crumb">Acme Studio`) {
		t.Error("the page does not show the new organisation")
	}
	// The same slug again: refused, shown on the Account page.
	res = f.post(t, "/orgs", url.Values{"slug": {"acme"}})
	if b := body(t, res); res.StatusCode != http.StatusConflict || !strings.Contains(b, "already exists") {
		t.Errorf("same slug: %d", res.StatusCode)
	}

	vera := f.account(t, "vera", api.RoleViewer)
	f.signInAs(t, vera)
	if b := f.pageText(t, f.client, "/"); strings.Contains(b, `action="/orgs"`) {
		t.Error("a viewer is offered New organisation")
	}
	if res := f.post(t, "/orgs", url.Values{"slug": {"vera-co"}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("viewer create: %d, want 403", res.StatusCode)
	}
	if orgs, _ := f.svc.AccountOrgs(ctx, vera.ID); len(orgs) != 1 {
		t.Errorf("vera's organisations = %+v", orgs)
	}
}

// A signed-in visitor of an invite page is offered to join with the
// account: the join adds a membership with the invite's role, the session
// moves to it, and the account keeps its first organisation. The used
// code is refused with the one invalid-invite answer; a visitor with no
// session sees only the new-account form.
func TestUIJoinOrg(t *testing.T) {
	f := newUIFixture(t)
	ctx := context.Background()
	f.signIn(t)
	olga := f.account(t, "olga", api.RoleOwner)
	acme := f.otherOrg(t, olga, "acme", "Acme Studio")
	act, err := f.svc.SessionActor(ctx, olga.ID, acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, err := f.svc.CreateInvite(ctx, act, api.InviteRequest{Role: api.RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	if b := f.pageText(t, newClient(t), "/invite/"+code); strings.Contains(b, `action="/invite/join"`) {
		t.Error("a visitor with no session is offered to join")
	}
	b := f.pageText(t, f.client, "/invite/"+code)
	if !strings.Contains(b, `action="/invite/join"`) || !strings.Contains(b, "Signed in as dana") || !strings.Contains(b, `action="/invite"`) {
		t.Fatal("the invite page does not offer the join to a signed-in account")
	}
	res := f.post(t, "/invite/join", url.Values{"code": {code}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("join: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if got := orgRoles(t, f.st, acme.ID, f.dana.ID); !slices.Equal(got, []string{"viewer"}) {
		t.Errorf("dana in acme = %v; want viewer", got)
	}
	if got := orgRoles(t, f.st, fixtureOrg, f.dana.ID); !slices.Equal(got, []string{"owner"}) {
		t.Errorf("dana in the first organisation = %v; want owner", got)
	}
	if sess, err := f.sessions.Lookup(ctx, f.cookie); err != nil || sess.Org != acme.ID {
		t.Errorf("session after the join = %+v, %v", sess, err)
	}
	res = f.post(t, "/invite/join", url.Values{"code": {code}})
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "invalid invite") {
		t.Errorf("second join: %d", res.StatusCode)
	}
}

// The Account page renames and deletes the session's organisation: Rename
// changes its slug and name; Delete needs its slug typed, is refused for
// the default organisation (not offered there), and moves the session to
// the account's next organisation. A viewer is offered neither and is
// refused both.
func TestUIRenameAndDeleteOrg(t *testing.T) {
	f := newUIFixture(t)
	ctx := context.Background()
	f.signIn(t)
	b := f.pageText(t, f.client, "/account")
	if !strings.Contains(b, `action="/org/rename"`) {
		t.Error("the owner is not offered Rename")
	}
	if strings.Contains(b, `action="/org/delete"`) {
		t.Error("the default organisation is offered Delete")
	}
	if res := f.post(t, "/org/delete", url.Values{"confirm": {"default"}}); res.StatusCode != http.StatusConflict {
		t.Errorf("deleting the default organisation: %d, want 409", res.StatusCode)
	}

	res := f.post(t, "/orgs", url.Values{"slug": {"acme"}, "name": {"Acme"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d", res.StatusCode)
	}
	if b := f.pageText(t, f.client, "/account"); !strings.Contains(b, `action="/org/delete"`) {
		t.Error("the owner of acme is not offered Delete")
	}
	res = f.post(t, "/org/rename", url.Values{"slug": {"acme-studio"}, "name": {"Acme Studio"}})
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "Renamed the organisation.") {
		t.Fatalf("rename: %d", res.StatusCode)
	}
	orgs, err := f.svc.AccountOrgs(ctx, f.dana.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(orgs, func(o api.OrgView) bool { return o.Slug == "acme-studio" && o.Name == "Acme Studio" }) {
		t.Fatalf("after the rename: %+v", orgs)
	}
	// The old slug no longer confirms.
	res = f.post(t, "/org/delete", url.Values{"confirm": {"acme"}})
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "Type the organisation") {
		t.Errorf("delete with the old slug: %d", res.StatusCode)
	}
	res = f.post(t, "/org/delete", url.Values{"confirm": {"acme-studio"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("delete: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	orgs, err = f.svc.AccountOrgs(ctx, f.dana.ID)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(orgs, func(o api.OrgView) bool { return o.Slug == "acme-studio" }) {
		t.Errorf("acme-studio is still there: %+v", orgs)
	}
	if b := f.pageText(t, f.client, "/account"); !strings.Contains(b, "<code>default</code>") {
		t.Error("the session did not move to the default organisation")
	}

	vera := f.account(t, "vera", api.RoleViewer)
	f.signInAs(t, vera)
	if b := f.pageText(t, f.client, "/account"); strings.Contains(b, `action="/org/rename"`) || strings.Contains(b, `action="/org/delete"`) {
		t.Error("a viewer is offered the organisation's actions")
	}
	for _, p := range []string{"/org/rename", "/org/delete"} {
		if res := f.post(t, p, url.Values{"name": {"Mine"}, "confirm": {"default"}}); res.StatusCode != http.StatusForbidden {
			t.Errorf("viewer %s: %d, want 403", p, res.StatusCode)
		}
	}
}

// The session that follows one whose organisation was deleted is the same
// sign-in: it ends 7 days after it, and the codes tried before count on.
func TestDeletedOrgKeepsTheSessionsLimits(t *testing.T) {
	f := newUIFixture(t)
	ctx := context.Background()
	f.signIn(t)
	first, err := f.sessions.Lookup(ctx, f.cookie)
	if err != nil {
		t.Fatal(err)
	}
	if res := f.post(t, "/orgs", url.Values{"slug": {"acme"}, "name": {"Acme"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d", res.StatusCode)
	}
	for range 5 {
		f.reauth(t, f.dana, "", "000000")
	}
	f.now = f.now.Add(time.Hour) // the sessions' clock: within the codes' window
	if res := f.post(t, "/org/delete", url.Values{"confirm": {"acme"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete: %d", res.StatusCode)
	}
	f.cookie = cookieOf(t, f, f.client)
	next, err := f.sessions.Lookup(ctx, f.cookie)
	if err != nil {
		t.Fatal(err)
	}
	if next.IDHash == first.IDHash || !next.CreatedAt.Equal(first.CreatedAt) {
		t.Errorf("the next session began at %v, want %v (the sign-in)", next.CreatedAt, first.CreatedAt)
	}
	if res := f.reauth(t, f.dana, "", ""); res.StatusCode == http.StatusSeeOther {
		t.Error("a right code after five wrong ones was taken: the count began again")
	}
	if s, _ := f.sessions.Lookup(ctx, f.cookie); !s.ReauthAt.IsZero() {
		t.Error("the session was re-authenticated")
	}
}
