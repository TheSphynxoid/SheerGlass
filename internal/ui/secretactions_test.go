package ui

import (
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// The app page offers a member only the secret actions its role allows: a
// deployer (no secrets.write, no secrets.read) gets no Rotate, Delete or Set
// secret, and no secret to tick in Run a command; an admin gets them all.
func TestSecretActionsFollowTheRole(t *testing.T) {
	f := newSecretsFixture(t)
	offers := map[string]string{
		"Rotate":                 "Rotate…",
		"Delete":                 `id="delete-`,
		"Set secret":             "Set secret",
		"a secret to tick a run": `name="secret"`,
	}
	page := getPage(t, f, "/apps/galerie/env")
	for what, mark := range offers {
		if !strings.Contains(page, mark) {
			t.Errorf("the owner is not offered %s", what)
		}
	}
	f.signInAs(t, f.account(t, "dep", api.RoleDeployer))
	page = getPage(t, f, "/apps/galerie/env")
	for what, mark := range offers {
		if strings.Contains(page, mark) {
			t.Errorf("a deployer is offered %s", what)
		}
	}
	if !strings.Contains(page, "app-run") {
		t.Error("a deployer is not offered Run a command")
	}
}
