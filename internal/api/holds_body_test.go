package api

import (
	"strings"
	"testing"
)

// A risky request whose JSON body has data after its first value is refused
// before any hold is made: the approver could not be shown the body.
func TestRiskyBodyWithTrailingDataRefused(t *testing.T) {
	h := newHoldFixture(t)
	deployGalerie(t, h.fixture)
	const run = `{"service":"api","image":"evil/image:1","command":["sh"]}`
	for _, tail := range []string{` {"x":1}`, ` junk`, `{}`} {
		code, _, body := h.call(t, h.agent.Token, "POST", "/v1/apps/galerie/runs", run+tail, nil)
		if code != 400 || strings.Contains(body, "approval_required") {
			t.Errorf("trailing %q: %d %s, want 400", tail, code, body)
		}
	}
	if _, ok := findEntry(h.auditActions(t), "approval.held"); ok {
		t.Error("a hold was made for a body with trailing data")
	}
	// The same body with only whitespace after it is held as usual.
	if code, _, body := h.call(t, h.agent.Token, "POST", "/v1/apps/galerie/runs", run+" \n", nil); code != 403 || !strings.Contains(body, "approval_required") {
		t.Errorf("clean body: %d %s, want held", code, body)
	}
}
