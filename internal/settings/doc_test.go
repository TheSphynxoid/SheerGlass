package settings

import (
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the settings reference in docs/install.md")

const (
	docBegin = "<!-- settings:begin -->\n"
	docEnd   = "<!-- settings:end -->"
)

func TestInstallDocSettingsReference(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller information")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", "docs", "install.md")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	i := strings.Index(doc, docBegin)
	j := strings.Index(doc, docEnd)
	if i < 0 || j < i {
		t.Fatalf("%s lacks the %q and %q markers", path, strings.TrimSpace(docBegin), docEnd)
	}
	start := i + len(docBegin)
	want := "\n" + Markdown() + "\n"
	if *update {
		doc = doc[:start] + want + doc[j:]
		if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if got := doc[start:j]; got != want {
		t.Errorf("the settings reference in %s is stale: run go test ./internal/settings/ -run TestInstallDoc -update", path)
	}
}

// Every system setting says who saves it, and where.
func TestMarkdownNamesSystemSettings(t *testing.T) {
	md := Markdown()
	for _, e := range All() {
		i := strings.Index(md, "#### `"+e.Key+"`\n")
		if i < 0 {
			t.Fatalf("Markdown omits %s", e.Key)
		}
		sec := md[i+1:]
		if j := strings.Index(sec, "\n#"); j >= 0 {
			sec = sec[:j]
		}
		def := strings.Contains(sec, "System setting in the default organisation: an operator saves it there.")
		server := strings.Contains(sec, "System setting: an operator saves it.")
		switch {
		case e.Scope == ScopeServer && (!server || def):
			t.Errorf("%s (server scope) is not described as a system setting", e.Key)
		case e.System && (!def || server):
			t.Errorf("%s is not described as a system setting in the default organisation", e.Key)
		case e.Scope != ScopeServer && !e.System && (def || server):
			t.Errorf("%s is described as a system setting", e.Key)
		}
	}
}

func TestMarkdownCoversEveryKey(t *testing.T) {
	md := Markdown()
	for _, e := range All() {
		if !strings.Contains(md, "`"+e.Key+"`") {
			t.Errorf("Markdown omits %s", e.Key)
		}
	}
}
