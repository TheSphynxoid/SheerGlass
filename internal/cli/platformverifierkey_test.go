package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// platform verifier-key replace makes a new key for a node whose key is
// gone, says what it made again, and refuses a key that can be read.
func TestPlatformVerifierKeyReplace(t *testing.T) {
	h, st := operatorServer(t)
	if err := st.UpsertNode(context.Background(), store.Node{ID: "n-box", Name: "box"}); err != nil {
		t.Fatal(err)
	}
	if code := h.run("platform", "verifier-key", "replace", "box"); code != 0 {
		t.Fatalf("platform verifier-key replace: exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "the verifier key of box is replaced (it was verifier-key-missing): 0 apps, 0 token entries made again") {
		t.Errorf("platform verifier-key replace = %q", out)
	}
	// A retry of a replacement whose node waited for its compose says so,
	// and claims to have replaced nothing.
	if err := st.MarkRecomposeDue(context.Background(), "n-box"); err != nil {
		t.Fatal(err)
	}
	h.stdout.Reset()
	if code := h.run("platform", "verifier-key", "replace", "box"); code != 0 {
		t.Fatalf("a retry: exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "replaced already") || strings.Contains(out, "is replaced (it was") {
		t.Errorf("a retry = %q", out)
	}
	h.stderr.Reset()
	if code := h.run("platform", "verifier-key", "replace", "box"); code == 0 || !strings.Contains(h.stderr.String(), "can be read") {
		t.Errorf("replacing a key that can be read: exit %d: %s", code, h.stderr)
	}
	if code := h.run("platform", "verifier-key", "replace"); code == 0 {
		t.Error("platform verifier-key replace with no node succeeded")
	}
	if code := h.run("platform", "verifier-key"); code == 0 {
		t.Error("platform verifier-key with no subcommand succeeded")
	}
}
