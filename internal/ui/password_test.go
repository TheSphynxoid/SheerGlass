package ui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Changing the password on the Account page: a refusal changes nothing; a
// change keeps this session, ends the account's other sessions, and says
// what stays.
func TestChangePasswordInTheBrowser(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	dana := f.defaultAccount(t)
	other := newClient(t)
	if res := f.postForm(t, other, "/sign-in", f.origin(), f.formFor(dana), nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("second sign-in: %d", res.StatusCode)
	}
	const next = "a brand new passphrase for dana"
	putUIGrant(t, f, "grant-dana", dana.ID, []string{"read"})
	if page := body(t, f.get(t, f.client, "/account", nil)); !strings.Contains(page, `action="/account/password"`) ||
		!strings.Contains(page, `autocomplete="new-password"`) || !strings.Contains(page, `name="keep_grants"`) {
		t.Fatalf("the account page has no password form")
	}
	form := func(current, code, n1, n2 string) url.Values {
		return url.Values{"password": {current}, "code": {code}, "new_password": {n1}, "new_password_again": {n2}}
	}
	res := f.post(t, "/account/password", form(uiPassword, totpAt(dana.Secret, f.clock.next()), next, next+"x"))
	if page := body(t, res); res.StatusCode != http.StatusBadRequest || !strings.Contains(page, "differ") {
		t.Errorf("two new passwords that differ: %d %.300s", res.StatusCode, page)
	}
	res = f.post(t, "/account/password", form("wrong password here", totpAt(dana.Secret, f.clock.next()), next, next))
	if page := body(t, res); res.StatusCode != http.StatusForbidden || !strings.Contains(page, "refused") {
		t.Errorf("a wrong password: %d %.300s", res.StatusCode, page)
	}
	res = f.post(t, "/account/password", form(uiPassword, totpAt(dana.Secret, f.clock.next()), next, next))
	page := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(page, "Your password was changed") || !strings.Contains(page, "sheerglass tokens revoke") ||
		!strings.Contains(page, "Ended the access of Claude Code in default") {
		t.Fatalf("change: %d %.300s", res.StatusCode, page)
	}
	if strings.Contains(page, next) || strings.Contains(page, uiPassword) {
		t.Error("the answer carries a password")
	}
	if res := f.get(t, f.client, "/account", nil); res.StatusCode != http.StatusOK {
		t.Errorf("this session ended: %d", res.StatusCode)
	}
	if res := f.get(t, other, "/account", nil); res.StatusCode == http.StatusOK {
		t.Error("the other session survived")
	}
	req := signInReq(dana.Name, totpAt(dana.Secret, f.clock.next()))
	if _, err := f.svc.SignIn(context.Background(), req); err == nil {
		t.Error("the old password still signs in")
	}
	req = signInReq(dana.Name, totpAt(dana.Secret, f.clock.next()))
	req.Password = next
	if _, err := f.svc.SignIn(context.Background(), req); err != nil {
		t.Errorf("the new password does not sign in: %v", err)
	}
}

// A sign-in that checked the old password starts no session once the
// password changed: the session would outlive the change.
func TestSignInUnderwayStartsNoSession(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	ctx := context.Background()
	res, err := f.svc.SignIn(ctx, signInReq(dana.Name, totpAt(dana.Secret, f.clock.next())))
	if err != nil {
		t.Fatal(err)
	}
	acc, err := f.st.Account(ctx, dana.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := f.st.SetAccountPassword(ctx, dana.ID, acc.Password, "$argon2id$changed"); err != nil || !ok {
		t.Fatalf("change: %v %v", ok, err)
	}
	rec := httptest.NewRecorder()
	if err := f.ui.startSession(rec, httptest.NewRequest(http.MethodPost, "/sign-in", nil), res, dana.Name, ""); !api.IsUnauthenticated(err) {
		t.Errorf("startSession: %v, want refused", err)
	}
	var n int
	if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE account_id=?`, dana.ID).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d sessions (%v), want none", n, err)
	}
}

// With the box ticked, the agents keep their access.
func TestChangePasswordKeepsGrantsWhenAsked(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "grant-dana", dana.ID, []string{"read"})
	const next = "a brand new passphrase for dana"
	res := f.post(t, "/account/password", url.Values{"password": {uiPassword}, "code": {totpAt(dana.Secret, f.clock.next())},
		"new_password": {next}, "new_password_again": {next}, "keep_grants": {"yes"}})
	if page := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(page, "1 agent you granted access keeps it") ||
		strings.Contains(page, "Ended the access of") {
		t.Fatalf("change: %d %.400s", res.StatusCode, page)
	}
	if _, err := f.st.Grant(context.Background(), "grant-dana"); err != nil {
		t.Errorf("the grant ended: %v", err)
	}
}

// Leaving or deleting an organisation leaves no session in the next one
// behind when anything that ends every session of the account races it: a
// password change, an authenticator replacement, an operator's reset of the
// authenticator, or "sign out everywhere".
func TestNextOrgSessionWhenSessionsEnd(t *testing.T) {
	type world struct {
		f   *uiFixture
		ctx context.Context
	}
	enders := map[string]func(t *testing.T, w world){
		"password change": func(t *testing.T, w world) {
			acc, err := w.f.st.Account(w.ctx, w.f.dana.ID)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := w.f.st.SetAccountPassword(w.ctx, w.f.dana.ID, acc.Password, "$argon2id$changed"); err != nil || !ok {
				t.Fatalf("change: %v %v", ok, err)
			}
			if _, err := w.f.st.RevokeAccountSessionsExcept(w.ctx, w.f.dana.ID, ""); err != nil {
				t.Fatal(err)
			}
		},
		"authenticator replacement": func(t *testing.T, w world) {
			if _, err := w.f.st.RevokeAccountSessionsExcept(w.ctx, w.f.dana.ID, "another session"); err != nil {
				t.Fatal(err)
			}
		},
		"operator's reset": func(t *testing.T, w world) {
			if err := w.f.svc.ResetTOTP(w.ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), "dana", "lost phone"); err != nil {
				t.Fatal(err)
			}
		},
		"sign out everywhere": func(t *testing.T, w world) {
			if err := w.f.sessions.DeleteAll(w.ctx, fixtureOrg, w.f.dana.ID, "dana"); err != nil {
				t.Fatal(err)
			}
		},
	}
	for _, c := range []struct{ name, path, confirm string }{
		{"leave", "/org/leave", "yes"},
		{"delete", "/org/delete", "acme"},
	} {
		for ender, end := range enders {
			t.Run(c.name+" during "+ender, func(t *testing.T) {
				f := newUIFixture(t)
				f.signIn(t)
				ctx := context.Background()
				f.account(t, "vera", api.RoleOwner) // a second owner, so dana may leave
				if c.name == "leave" {
					f.otherOrg(t, f.dana, "acme", "Acme")
				} else if res := f.post(t, "/orgs", url.Values{"slug": {"acme"}, "name": {"Acme"}}); res.StatusCode != http.StatusSeeOther {
					t.Fatalf("create: %d", res.StatusCode)
				}
				f.ui.afterOrgLeft = func() { end(t, world{f, ctx}) }
				f.post(t, c.path, url.Values{"confirm": {c.confirm}})
				var n int
				if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE account_id=?`, f.dana.ID).Scan(&n); err != nil || n != 0 {
					t.Errorf("%d sessions of dana (%v), want none", n, err)
				}
				if f.signedIn(t, f.client) {
					t.Error("the browser is still signed in")
				}
			})
		}
	}
}
