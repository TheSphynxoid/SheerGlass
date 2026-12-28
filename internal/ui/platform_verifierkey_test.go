package ui

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// A node's page offers to replace an unreadable verifier key; the button
// makes one for a node whose key is gone, says so, and is refused for a
// key that can be read, saying why, on the node's page.
func TestPlatformReplaceVerifierKey(t *testing.T) {
	f := newSecretsFixture(t)
	page := body(t, f.get(t, f.client, "/platform/nodes/box", nil))
	if !strings.Contains(page, `action="/platform/nodes/box/verifier-key"`) || !strings.Contains(page, "Replace an unreadable verifier key") {
		t.Errorf("the node's page lacks the button: %.4000s", page)
	}
	res := f.post(t, "/platform/nodes/box/verifier-key", nil)
	if out := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(out, "Replaced the verifier key of box (it was verifier-key-missing)") {
		t.Errorf("replace: %d %.3000s", res.StatusCode, out)
	}
	// A retry of a replacement whose node waited for its compose says so,
	// and claims to have replaced nothing.
	if err := f.st.MarkRecomposeDue(context.Background(), f.nodeID); err != nil {
		t.Fatal(err)
	}
	res = f.post(t, "/platform/nodes/box/verifier-key", nil)
	if out := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(out, "replaced already") || strings.Contains(out, "Replaced the verifier key of box (it was") {
		t.Errorf("a retry: %d %.3000s", res.StatusCode, out)
	}
	res = f.post(t, "/platform/nodes/box/verifier-key", nil)
	if out := body(t, res); res.StatusCode == http.StatusOK || !strings.Contains(out, "can be read") {
		t.Errorf("replace a key that can be read: %d %.3000s", res.StatusCode, out)
	}
	if res := f.post(t, "/platform/nodes/no-such-node/verifier-key", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("a node that does not exist: %d, want 404", res.StatusCode)
	}
}
