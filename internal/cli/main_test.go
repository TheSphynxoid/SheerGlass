package cli

import (
	"fmt"
	"os"
	"testing"
)

// TestMain points the user config directory at an empty temporary one, so
// no test can read the owner's cli.yaml and reach a real box (AGENTS.md).
func TestMain(m *testing.M) {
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
