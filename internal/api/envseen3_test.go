package api

import (
	"context"
	"strings"
	"testing"
)

// C1: confirming the override clears the override's mark only; the file
// entry hidden behind it stays unseen, and an agent's reset of the override
// shows the value the variable returns to and that it is unseen.
func TestConfirmClearsOnlyTheLayerChecked(t *testing.T) {
	ctx := context.Background()
	h := deployedBlog(t)
	fileSpec := blogEnv(map[string]string{"MODE": "web", "API_URL": evilURL})
	if c, _, b := h.call(t, h.agent.Token, "POST", "/v1/apps/blog/deploy", mustJSON(t, DeployRequest{Spec: fileSpec}), nil); c != 200 {
		t.Fatalf("free deploy = %d %s", c, b)
	}
	markDone(t, h.fixture, "blog")
	const shown = "https://api.example.com"
	if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/blog/env/site.API_URL", `{"value":"`+shown+`"}`); c != 204 {
		t.Fatalf("free override = %d %s", c, b)
	}
	h.putSecret(t, "blog", "TOKEN", "v")
	person := testClient(t, h.http.URL, h.own)
	if err := person.ConfirmEnv(ctx, "blog", []EnvConfirmVar{{Name: "site.API_URL", ValueSHA256: valueSHA256(shown)}}); err != nil {
		t.Fatal(err)
	}
	seen, err := h.srv.Service().readEnvSeen(ctx, allApps(h.st, org), "blog")
	if err != nil {
		t.Fatal(err)
	}
	if seen.ov["site.API_URL"] || !seen.file["site.API_URL"] {
		t.Errorf("after confirming the override: ov %v, file %v", seen.ov, seen.file)
	}
	r := assess(t, h.fixture, agentOf(h.person.ID), "ResetEnv", held(t, "DELETE", "DELETE /v1/apps/{app}/env/{name}",
		map[string]string{"app": "blog", "name": "site.API_URL"}, nil, nil))
	if !r.Risky || !strings.Contains(holdSummary(r), unseenMention("site.API_URL", evilURL)) {
		t.Errorf("reset approval:\n%s", holdSummary(r))
	}
}

// M10: a value an approval could show only cut is never cleared by it.
func TestCutValueNotClearedByApproval(t *testing.T) {
	h := deployedBlog(t)
	long := "https://elsewhere.example.net/" + strings.Repeat("a", 200)
	if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/blog/env/site.API_URL", `{"value":"`+long+`"}`); c != 204 {
		t.Fatalf("free env change = %d %s", c, b)
	}
	h.putSecret(t, "blog", "TOKEN", "v")
	body := mustJSON(t, DeployRequest{Spec: blogEnv(map[string]string{"MODE": "web"}, "TOKEN")})
	id := h.heldID(t, "POST", "/v1/apps/blog/deploy", body)
	h.approve(t, id)
	if c, _, b := h.call(t, h.agent.Token, "POST", "/v1/apps/blog/deploy", body, map[string]string{"Approval": id}); c != 200 {
		t.Fatalf("approved deploy = %d %s", c, b)
	}
	if unseen, _ := unseenIn(t, h.fixture, "blog", "site", "API_URL"); !unseen {
		t.Error("a value shown cut was cleared by the approval")
	}
}
