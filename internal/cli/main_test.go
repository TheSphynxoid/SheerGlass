package cli

import (
	"fmt"
	"os"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/testnet"
)

// TestMain points the user config directory at an empty temporary one, so
// no test can read the owner's cli.yaml and reach a real box (AGENTS.md),
// and keeps the tests off GitHub: deploy --oidc and the server's rule
// creation speak HTTP through http.DefaultTransport, which refuses every
// GitHub host.
func TestMain(m *testing.M) {
	testnet.RefuseGitHub()
	dir, err := os.MkdirTemp("", "sheerglass-cli-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, k := range []string{"APPDATA", "XDG_CONFIG_HOME", "HOME"} {
		os.Setenv(k, dir)
	}
	for _, k := range []string{"SHEERGLASS_SERVER", "SHEERGLASS_TOKEN"} {
		os.Unsetenv(k)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
