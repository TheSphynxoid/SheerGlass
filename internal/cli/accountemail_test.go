package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// account email shows the address and its state; set asks for the
// authenticator code (never as an argument) and is refused, with the
// server's answer, while the box has no SMTP server; verify needs a
// pending check.
func TestAccountEmailCLI(t *testing.T) {
	s := newSignInServer(t)
	secret := s.account(t, "dana", api.RoleDeployer)
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login"); code != 0 {
		t.Fatalf("login: exit %d: %s", code, s.h.stderr)
	}
	s.clock.Add(30 * time.Second)
	s.h.stdout.Reset()
	if code := s.h.run("account", "email"); code != 0 || !strings.Contains(s.h.stdout.String(), "No email address") {
		t.Fatalf("account email: exit %d: %s %s", code, s.h.stdout, s.h.stderr)
	}
	s.h.stdout.Reset()
	if code := s.h.run("account", "email", "--json"); code != 0 || !strings.Contains(s.h.stdout.String(), `"verified": false`) {
		t.Errorf("account email --json: exit %d: %s", code, s.h.stdout)
	}
	s.h.cli.Stdin = strings.NewReader(totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("account", "email", "set", "dana@example.net"); code == 0 ||
		!strings.Contains(s.h.stderr.String(), "the box has no SMTP server yet") {
		t.Errorf("set without SMTP: exit %d, stderr %q", code, s.h.stderr)
	}
	s.h.stderr.Reset()
	if code := s.h.run("account", "email", "verify", "123456"); code == 0 ||
		!strings.Contains(s.h.stderr.String(), "no address is waiting for a code") {
		t.Errorf("verify with nothing pending: exit %d, stderr %q", code, s.h.stderr)
	}
	s.h.stderr.Reset()
	if code := s.h.run("account", "email", "set"); code == 0 {
		t.Error("set without an address succeeded")
	}
}
