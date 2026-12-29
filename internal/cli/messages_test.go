package cli

import (
	"os"
	"strings"
	"testing"
)

// Before any sign-in a command says to sign in, not that a file is missing.
func TestNotSignedInSaysSignIn(t *testing.T) {
	h := newHarness(t)
	if err := os.Remove(h.tokenFile); err != nil {
		t.Fatal(err)
	}
	code := h.run("status")
	s := h.stderr.String()
	if code == 0 || !strings.Contains(s, "not signed in") || !strings.Contains(s, "sheerglass login") || strings.Contains(s, "owner token: open") {
		t.Errorf("exit %d: %s", code, s)
	}
}

// A flag before the command is said to belong after it: it is no unknown
// command, and no sign that the program is older than the server.
func TestFlagBeforeTheCommand(t *testing.T) {
	h := newHarness(t)
	code := h.run("--server", "https://box:7700", "status")
	s := h.stderr.String()
	if code != exitUsage || strings.Contains(s, "unknown command") || strings.Contains(s, "older") || !strings.Contains(s, "after the command") {
		t.Errorf("exit %d: %s", code, s)
	}
}
