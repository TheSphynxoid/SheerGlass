package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestPrivateHostRefusesARebindingBrowser: a browser page whose name was
// rebound to the private listener cannot sign in through it, so it cannot
// use up the private sign-in counter; the CLI (no browser headers) and a
// browser at the listen address or an IP address still reach the API.
func TestPrivateHostRefusesARebindingBrowser(t *testing.T) {
	f, clock := signInFixture(t)
	_, secret := newAccount(t, f, clock, "dana", danaPassword, RoleDeployer)
	const listen = "100.64.0.1:8443"
	h := RequirePrivateHost(listen, NewServer(f.srv.Service(), PrivateSurface()).Handler())
	post := func(host, origin string, body SignInBody) int {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, "http://"+host+"/v1/signin", bytes.NewReader(b))
		r.Host = host
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.RemoteAddr = "100.64.0.7:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	wrong := SignInBody{Account: "dana", Password: "wrong password!!", TOTP: "000000"}
	for range 6 {
		if code := post("rebind.attacker.example:8443", "http://rebind.attacker.example:8443", wrong); code != http.StatusMisdirectedRequest {
			t.Fatalf("a rebound browser's sign-in: %d, want 421", code)
		}
	}
	got, err := f.srv.Service().SignIn(t.Context(), SignInRequest{Account: "dana", Password: danaPassword, TOTP: totpAt(secret, clock.Now()), Addr: "100.64.0.9"})
	if err != nil || got.AccountID == "" {
		t.Fatalf("the owner's sign-in after the refused ones: %v", err)
	}
	// The listen address, an IP, and a client with no browser headers
	// (the CLI, by any name) are not refused.
	for _, c := range []struct{ host, origin string }{
		{listen, "http://" + listen},
		{"100.64.0.1:8443", ""},
		{"[fd7a:115c:a1e0::1]:8443", "http://[fd7a:115c:a1e0::1]:8443"},
		{"box.tailnet.example:8443", ""},
	} {
		if code := post(c.host, c.origin, wrong); code == http.StatusMisdirectedRequest {
			t.Errorf("%s (Origin %q): refused", c.host, c.origin)
		}
	}
}
