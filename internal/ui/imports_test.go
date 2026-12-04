package ui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The UI reads and writes through api.Service only: it never imports the
// packages that write state, so a page cannot change anything the CLI
// cannot.
func TestUIImportsNoStateWriters(t *testing.T) {
	const mod = "github.com/TheSphynxoid/sheerglass/"
	forbidden := []string{
		mod + "internal/store",
		mod + "internal/secrets",
		mod + "internal/audit",
		mod + "internal/settings",
	}
	out, err := exec.Command(goTool(), "list", "-deps=false", "-f", "{{join .Imports \"\\n\"}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	imports := strings.Fields(string(out))
	if len(imports) == 0 {
		t.Fatal("go list reported no imports")
	}
	if !slices.Contains(imports, mod+"internal/api") {
		t.Fatalf("go list did not report internal/api among %d imports: stale module path?", len(imports))
	}
	for _, f := range forbidden {
		if slices.Contains(imports, f) {
			t.Errorf("internal/ui imports %s", f)
		}
	}
}

// goTool is the go command: on PATH, else the running toolchain's.
func goTool() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return filepath.Join(runtime.GOROOT(), "bin", "go")
}
