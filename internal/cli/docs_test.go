package cli

import (
	"strings"
	"testing"
)

// TestDocsWorkOffline: `sheerglass docs` needs no server or config; it
// prints the docs shipped in the binary.
func TestDocsWorkOffline(t *testing.T) {
	h := newHarness(t)
	if code := h.run("docs"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	for _, w := range []string{"agents", "install", "llms", "galerie-takeover", "sheerglass docs <topic>"} {
		if !strings.Contains(h.stdout.String(), w) {
			t.Errorf("topic list lacks %q:\n%s", w, h.stdout)
		}
	}
	h.stdout.Reset()
	if code := h.run("docs", "agents"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "# Operating SheerGlass") {
		t.Errorf("docs agents:\n%.200s", h.stdout)
	}
	if code := h.run("docs", "nope"); code == 0 || !strings.Contains(h.stderr.String(), "no topic") {
		t.Errorf("docs nope: exit %d, %s", code, h.stderr)
	}
}
