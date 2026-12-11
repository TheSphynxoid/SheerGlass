package ui

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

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
	if m, err := allApps(f.st, acme.ID).Member(ctx, f.dana.ID); err != nil || m.Role != string(api.RoleOwner) {
		t.Errorf("dana in acme = %+v, %v; want owner", m, err)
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
	if m, err := allApps(f.st, acme.ID).Member(ctx, f.dana.ID); err != nil || m.Role != string(api.RoleViewer) {
		t.Errorf("dana in acme = %+v, %v; want viewer", m, err)
	}
	if m, err := allApps(f.st, fixtureOrg).Member(ctx, f.dana.ID); err != nil || m.Role != string(api.RoleOwner) {
		t.Errorf("dana in the first organisation = %+v, %v; want owner", m, err)
	}
	if sess, err := f.sessions.Lookup(ctx, f.cookie); err != nil || sess.Org != acme.ID {
		t.Errorf("session after the join = %+v, %v", sess, err)
	}
	res = f.post(t, "/invite/join", url.Values{"code": {code}})
	if b := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(b, "invalid invite") {
		t.Errorf("second join: %d", res.StatusCode)
	}
}
