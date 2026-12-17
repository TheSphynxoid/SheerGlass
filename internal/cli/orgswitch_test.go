package cli

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// Signed in, org use moves the sign-in to another of the account's
// organisations, as the web UI's switcher does: nothing is asked, and the
// token file holds the new token. The old one is spent.
func TestOrgUseSwitchesWithoutSigningInAgain(t *testing.T) {
	s := newSignInServer(t)
	ctx := context.Background()
	secret := s.account(t, "dana", api.RoleDeployer)
	acc, err := s.st.AccountByName(ctx, "dana")
	if err != nil {
		t.Fatal(err)
	}
	acme, err := s.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(s.st, acme.ID).SetMember(ctx, acc.ID, string(api.RoleAdmin), ""); err != nil {
		t.Fatal(err)
	}
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login", "--org", "default"); code != 0 {
		t.Fatalf("login: exit %d: %s", code, s.h.stderr)
	}
	old, _ := os.ReadFile(s.h.tokenFile)
	s.h.stdout.Reset()
	s.h.cli.Stdin = strings.NewReader("")
	if code := s.h.run("org", "use", "acme"); code != 0 {
		t.Fatalf("org use: exit %d: %s", code, s.h.stderr)
	}
	if a := s.tokenOrg(t); a.Org != acme.ID || !holdsRole(a, api.RoleAdmin) {
		t.Errorf("token acts as %+v, want an admin of acme", a)
	}
	if out := s.h.stdout.String(); !strings.Contains(out, "switched to acme (Acme)") || strings.Contains(out, "account:") {
		t.Errorf("stdout %q", out)
	}
	if _, err := s.svc.Authenticate(ctx, strings.TrimSpace(string(old))); err == nil {
		t.Error("the old token still works")
	}
	// Again: nothing changes, and it says so.
	s.h.stdout.Reset()
	if code := s.h.run("org", "use", "acme"); code != 0 || !strings.Contains(s.h.stdout.String(), "already signed in to acme") {
		t.Errorf("org use acme again: exit %d, %s %s", code, s.h.stdout, s.h.stderr)
	}
	// An organisation that isn't the account's: refused, nothing asked.
	if code := s.h.run("org", "use", "nowhere"); code == 0 || !strings.Contains(s.h.stderr.String(), "nowhere") {
		t.Errorf("org use nowhere: exit %d, %s", code, s.h.stderr)
	}
}

// A token that can't switch (one made with tokens create) signs in again,
// and says why.
func TestOrgUseSignsInWhenTheTokenCannotSwitch(t *testing.T) {
	s := newSignInServer(t)
	ctx := context.Background()
	secret := s.account(t, "dana", api.RoleDeployer)
	acc, err := s.st.AccountByName(ctx, "dana")
	if err != nil {
		t.Fatal(err)
	}
	acme, err := s.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(s.st, acme.ID).SetMember(ctx, acc.ID, string(api.RoleAdmin), ""); err != nil {
		t.Fatal(err)
	}
	dana, err := s.svc.SessionActor(ctx, acc.ID, api.DefaultOrg)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.svc.CreateToken(ctx, dana, api.TokenRequest{Name: "laptop", Scopes: []api.Scope{api.ScopeRead}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.h.tokenFile, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("org", "use", "acme"); code != 0 {
		t.Fatalf("exit %d: %s", code, s.h.stderr)
	}
	if a := s.tokenOrg(t); a.Org != acme.ID {
		t.Errorf("token acts as %+v", a)
	}
	if !strings.Contains(s.h.stderr.String(), "this token can't switch organisation") {
		t.Errorf("stderr %q", s.h.stderr)
	}
}
