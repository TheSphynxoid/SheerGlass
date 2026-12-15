package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
)

func TestRepeatedKey(t *testing.T) {
	for _, c := range []struct {
		body, key string
	}{
		{``, ""},
		{`null`, ""},
		{`"a"`, ""},
		{`{}`, ""},
		{`{"a":1,"b":2}`, ""},
		{`{"a":{"a":1},"b":{"a":1}}`, ""},
		{`[{"a":1},{"a":2}]`, ""},
		{`{"a":["a","a"],"b":"a"}`, ""},
		{`{"a":1,"A":2}`, ""}, // both are shown and bound; a map may hold both
		{`{"a":1,"a":2}`, "a"},
		{`{"a":"x","a":null}`, "a"},
		{`{"value":"x","value":null}`, "value"},
		{`{"e":{"A":"1"},"e":{"B":"2"}}`, "e"},
		{`{"x":[0,{"y":{"z":1,"k":[],"z":2}}]}`, "z"},
		{`{"a":{},"b":[],"a":1}`, "a"},
		{`{"a":1,"a":`, "a"},
		{`{"a":1,`, ""},
		{`{"a" 1}`, ""},
		{`not json`, ""},
		{strings.Repeat("[", 100000), ""},
	} {
		key, ok := repeatedKey([]byte(c.body))
		if key != c.key || ok != (c.key != "") {
			t.Errorf("repeatedKey(%.60s) = %q, %v, want %q", c.body, key, ok, c.key)
		}
	}
}

// An approval shows and binds a repeated key's last value, while a handler
// can keep the first: an agent's body that repeats a key is refused before
// anything is held, and an approval given for one is not spent by it.
func TestAgentBodyRepeatingAKeyRefused(t *testing.T) {
	h := newHoldFixture(t)
	path := "/v1/apps/" + backup.PlatformApp + "/secrets/TUNNEL_TOKEN"
	for _, body := range []string{
		`{"value":"shown","value":null}`,
		`{"value":"shown","value":null}`,
	} {
		code, _, got := h.call(t, h.agent.Token, "PUT", path, body, nil)
		if code != http.StatusBadRequest || !strings.Contains(got, "more than once") || strings.Contains(got, "shown") {
			t.Errorf("%s = %d %s, want 400", body, code, got)
		}
	}
	if hs, err := allApps(h.st, org).Holds(context.Background(), ""); err != nil || len(hs) != 0 {
		t.Errorf("%d requests held, %v, want none", len(hs), err)
	}

	// The swap itself: approved as one value, sent again with another in front.
	code, _, got := h.call(t, h.agent.Token, "PUT", path, `{"value":null}`, nil)
	var hb heldBody
	if code != http.StatusForbidden || json.Unmarshal([]byte(got), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("hold = %d %s", code, got)
	}
	h.approve(t, hb.ApprovalID)
	code, _, got = h.call(t, h.agent.Token, "PUT", path, `{"value":"swapped","value":null}`, map[string]string{"Approval": hb.ApprovalID})
	if code != http.StatusBadRequest {
		t.Errorf("the swapped request = %d %s, want 400", code, got)
	}
	if hold, err := h.st.Hold(context.Background(), hb.ApprovalID); err != nil || hold.State != "approved" {
		t.Errorf("hold = %s, %v after the refused use, want approved", hold.State, err)
	}
}
