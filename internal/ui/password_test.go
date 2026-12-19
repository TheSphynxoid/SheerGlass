package ui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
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
	if page := body(t, f.get(t, f.client, "/account", nil)); !strings.Contains(page, `action="/account/password"`) ||
		!strings.Contains(page, `autocomplete="new-password"`) {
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
	if res.StatusCode != http.StatusOK || !strings.Contains(page, "Your password was changed") || !strings.Contains(page, "sheerglass tokens revoke") {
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
