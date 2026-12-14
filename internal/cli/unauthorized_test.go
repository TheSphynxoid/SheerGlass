package cli

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

const staleToken = "sg_stale_token_value_0123456789"

// staleHarness is a harness whose saved token the server no longer accepts.
func staleHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	if err := os.WriteFile(h.tokenFile, []byte(staleToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestCLITokenRevokedMessage(t *testing.T) {
	h := staleHarness(t)
	if code := h.run("apps"); code == 0 {
		t.Fatal("apps with a refused token succeeded")
	}
	want := "sheerglass: " + errTokenRevoked.Error() + "\n"
	if got := h.stderr.String(); got != want {
		t.Errorf("stderr = %q, want %q", got, want)
	}
	for _, s := range []string{staleToken, ownerToken, "bad token"} {
		if all := h.stdout.String() + h.stderr.String(); strings.Contains(all, s) {
			t.Errorf("output carries %q: %q", s, all)
		}
	}
	if !strings.Contains(errTokenRevoked.Error(), "sheerglass login") {
		t.Error("the message does not give the fix")
	}
}

func TestLoginKeepsItsOwnRefusalMessage(t *testing.T) {
	s := newSignInServer(t)
	secret := s.account(t, "dana", "deployer")
	s.h.cli.Stdin = strings.NewReader("dana\nnot the password\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login"); code == 0 {
		t.Fatal("login with a wrong password succeeded")
	}
	if !strings.Contains(s.h.stderr.String(), errSignInRefused.Error()) || strings.Contains(s.h.stderr.String(), "saved token") {
		t.Errorf("stderr = %q", s.h.stderr)
	}
}

func TestOtherStatusMessagesAreUnchanged(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		h := newHarness(t)
		h.mux.HandleFunc("/v1/apps", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"error":"nope here"}`, status)
		})
		if code := h.run("apps"); code == 0 {
			t.Fatalf("%d: apps succeeded", status)
		}
		got := h.stderr.String()
		if !strings.Contains(got, "nope here") || strings.Contains(got, "saved token") {
			t.Errorf("%d: stderr = %q", status, got)
		}
	}
}

func TestInviteRefusalIsNotATokenMessage(t *testing.T) {
	h := newHarness(t)
	// Signed out: with a saved token accept-invite would join instead.
	if err := os.Remove(h.tokenFile); err != nil {
		t.Fatal(err)
	}
	h.cli.Stdin = strings.NewReader("dana\nA password 12345\nA password 12345\n")
	// The harness answers 401 to any request without the owner token.
	if code := h.run("accept-invite", "bad-code"); code == 0 {
		t.Fatal("accept-invite succeeded")
	}
	if got := h.stderr.String(); strings.Contains(got, "saved token") {
		t.Errorf("stderr = %q", got)
	}
}

// A route the server does not serve says the server is older than the
// CLI: by its code, or, from a server older than codes, by the catch-all's
// bare "not found". Any other 404 keeps its own text.
func TestUnknownRouteSaysUpgradeTheServer(t *testing.T) {
	for _, c := range []struct {
		body    string
		unknown bool
	}{
		{`{"error":"not found","code":"unknown_route"}`, true},
		{`{"error":"not found"}`, true},
		{`{"error":"not found","code":"not_found"}`, false},
		{`{"error":"app \"x\" not found"}`, false},
	} {
		h := newHarness(t)
		h.mux.HandleFunc("/v1/apps", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, c.body, http.StatusNotFound)
		})
		if code := h.run("apps"); code == 0 {
			t.Fatalf("%s: apps succeeded", c.body)
		}
		got := strings.Contains(h.stderr.String(), errUnknownRoute.Error())
		if got != c.unknown {
			t.Errorf("%s: stderr = %q", c.body, h.stderr)
		}
	}
}
