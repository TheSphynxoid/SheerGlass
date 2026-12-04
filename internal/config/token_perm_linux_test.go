package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadReleaseTokenWarnsOfALooseFile(t *testing.T) {
	var warn bytes.Buffer
	old := TokenWarnings
	TokenWarnings = &warn
	t.Cleanup(func() { TokenWarnings = old })
	p := filepath.Join(t.TempDir(), "release.token")
	if err := os.WriteFile(p, []byte("ghp_secretvalue\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	tok, err := ReadReleaseToken(p)
	if err != nil || tok != "ghp_secretvalue" {
		t.Fatalf("a loose token file was refused: %v", err)
	}
	w := warn.String()
	if !strings.Contains(w, "mode 0644") || !strings.Contains(w, p) || strings.Contains(w, "ghp_secretvalue") {
		t.Fatalf("warning = %q", w)
	}
	if (os.Geteuid() != 0) != strings.Contains(w, "not owned by root") {
		t.Fatalf("owner warning = %q (euid %d)", w, os.Geteuid())
	}

	warn.Reset()
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadReleaseToken(p); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(warn.String(), "mode") || (os.Geteuid() == 0 && warn.Len() != 0) {
		t.Fatalf("warning for a 0600 file: %q", warn.String())
	}
}
