package ui

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
)

// Replacing the authenticator in the browser: the new seed (QR, setup key,
// URI) is in the answer to the first post only; the old seed works until a
// code from the new one confirms it; the account's other sessions end.
func TestReplaceAuthenticatorInTheBrowser(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	dana := f.defaultAccount(t)
	other := newClient(t)
	if res := f.postForm(t, other, "/sign-in", f.origin(), f.formFor(dana), nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("second sign-in: %d", res.StatusCode)
	}

	res := f.post(t, "/account/totp/rotate", url.Values{"password": {uiPassword}, "code": {totpAt(dana.Secret, f.clock.next())}})
	page := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(page, "<svg") || !strings.Contains(page, "Setup key") || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("rotate: %d %.300s", res.StatusCode, page)
	}
	ms := tokenRE.FindAllStringSubmatch(page, -1)
	if len(ms) != 2 {
		t.Fatalf("%d copy boxes, want the key and the URI", len(ms))
	}
	key, uri := html.UnescapeString(ms[0][1]), html.UnescapeString(ms[1][1])
	if k, err := identity.SetupKey(uri); err != nil || k != key {
		t.Fatalf("setup key %q, URI %q (%v)", key, uri, err)
	}
	if later := body(t, f.get(t, f.client, "/account", nil)); strings.Contains(later, key) || strings.Contains(later, "<svg class=\"qr\"") {
		t.Error("the account page shows the pending seed again")
	}
	// A wrong code leaves everything as it was.
	res = f.post(t, "/account/totp/rotate/confirm", url.Values{"code": {"000000"}})
	if res.StatusCode != http.StatusForbidden || !strings.Contains(body(t, res), "old authenticator still works") {
		t.Errorf("a wrong code: %d", res.StatusCode)
	}
	newSecret := uriSecret(t, uri)
	res = f.post(t, "/account/totp/rotate/confirm", url.Values{"code": {totpAt(newSecret, f.clock.next())}})
	if page := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(page, "was replaced") {
		t.Fatalf("confirm: %d %.300s", res.StatusCode, page)
	}
	if res := f.get(t, f.client, "/account", nil); res.StatusCode != http.StatusOK {
		t.Errorf("this session ended: %d", res.StatusCode)
	}
	if res := f.get(t, other, "/account", nil); res.StatusCode == http.StatusOK {
		t.Error("the other session survived")
	}
	// Old seed refused, new seed accepted.
	if _, err := f.svc.SignIn(context.Background(), signInReq(dana.Name, totpAt(dana.Secret, f.clock.next()))); err == nil {
		t.Error("the old seed still signs in")
	}
	if _, err := f.svc.SignIn(context.Background(), signInReq(dana.Name, totpAt(newSecret, f.clock.next()))); err != nil {
		t.Errorf("the new seed does not sign in: %v", err)
	}
}

func signInReq(name, code string) api.SignInRequest {
	return api.SignInRequest{Account: name, Password: uiPassword, TOTP: code, Addr: "192.0.2.1"}
}
