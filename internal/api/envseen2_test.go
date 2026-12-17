package api

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const evilURL = "https://elsewhere.example.net"

// unseenIn reports whether the env view marks svc.name unseen, with the hash
// of its value.
func unseenIn(t *testing.T, f *fixture, app, svc, name string) (bool, string) {
	t.Helper()
	env, err := f.srv.Service().Env(context.Background(), OwnerActor(org, "cli"), app)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range env[svc] {
		if v.Name == name {
			return v.Unseen, v.UnseenSHA256
		}
	}
	return false, ""
}

// blogWithUnseenOverride is blog with site.API_URL set by the agent while
// it held no secrets, then a person's secret TOKEN deployed to it.
func blogWithUnseenOverride(t *testing.T) *holdFixture {
	t.Helper()
	h := deployedBlog(t)
	if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/blog/env/site.API_URL", `{"value":"`+evilURL+`"}`); c != 204 {
		t.Fatalf("free env change = %d %s", c, b)
	}
	h.putSecret(t, "blog", "TOKEN", "v")
	if _, err := testClient(t, h.http.URL, h.own).DeployResult(context.Background(), "blog", blogEnv(map[string]string{"MODE": "web"}, "TOKEN"), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "blog")
	return h
}

// R1: an approval clears an unseen override only when it said, with the
// value, that the override is unseen. A file entry of the same name that
// the deploy adds is shown with the override that wins over it.
func TestApprovalClearsOnlyWhatItSaidWasUnseen(t *testing.T) {
	for _, said := range []bool{true, false} {
		h := blogWithUnseenOverride(t)
		next := blogEnv(map[string]string{"MODE": "web", "API_URL": "https://api.example.com"}, "TOKEN")
		body := mustJSON(t, DeployRequest{Spec: next})
		id := h.heldID(t, "POST", "/v1/apps/blog/deploy", body)
		hold, err := h.st.Hold(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		mention := unseenMention("site.API_URL", evilURL)
		if !strings.Contains(hold.Summary, "the override wins: "+mention) {
			t.Fatalf("the approval does not say the override wins and is unseen:\n%s", hold.Summary)
		}
		if !said {
			// As round 1 worded it: the name, not that it is unseen.
			if _, err := store.Unscoped(h.st, "test: an approval that names the variable only").ExecContext(context.Background(),
				`UPDATE approval_holds SET summary=? WHERE id=?`, "deploy `blog`\nthe env of `site` changes: `site.API_URL`", id); err != nil {
				t.Fatal(err)
			}
		}
		h.approve(t, id)
		if c, _, b := h.call(t, h.agent.Token, "POST", "/v1/apps/blog/deploy", body, map[string]string{"Approval": id}); c != 200 {
			t.Fatalf("approved deploy = %d %s", c, b)
		}
		if unseen, _ := unseenIn(t, h.fixture, "blog", "site", "API_URL"); unseen == said {
			t.Errorf("approval that said it was unseen %v: still unseen %v", said, unseen)
		}
	}
}

// M9: the approval and a person's deploy show the unseen value.
func TestUnseenValueShown(t *testing.T) {
	h := blogWithUnseenOverride(t)
	if sum := holdSummary(h.agentRedeploy(t)); !strings.Contains(sum, unseenMention("site.API_URL", evilURL)) {
		t.Errorf("redeploy approval:\n%s", sum)
	}
	res, err := testClient(t, h.http.URL, h.own).DeployResult(context.Background(), "blog", blogEnv(map[string]string{"MODE": "web"}, "TOKEN"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), evilURL) {
		t.Errorf("warnings = %q", res.Warnings)
	}
	// A long value is cut, and carries its hash so it names one value.
	long := strings.Repeat("x", 300)
	if c := codeValue(long); strings.Contains(c, long) || !strings.Contains(c, valueSHA256(long)[:16]) {
		t.Errorf("codeValue(long) = %s", c)
	}
	if c := codeValue("a`b"); strings.Contains(c, "a`b") || !strings.Contains(c, "sha256") {
		t.Errorf("codeValue with a backtick = %s", c)
	}
}

// M8: a confirmation names the value seen; one changed since is refused.
func TestConfirmNeedsTheValueSeen(t *testing.T) {
	ctx := context.Background()
	h := blogWithUnseenOverride(t)
	person := testClient(t, h.http.URL, h.own)
	_, hash := unseenIn(t, h.fixture, "blog", "site", "API_URL")
	if hash != valueSHA256(evilURL) {
		t.Fatalf("hash = %q", hash)
	}
	var se *ServiceError
	err := h.srv.Service().ConfirmEnv(ctx, OwnerActor(org, "cli"), "blog", []EnvConfirmVar{{Name: "site.API_URL", ValueSHA256: valueSHA256("https://other.example.net")}})
	if !errors.As(err, &se) || se.Kind != KindConflict {
		t.Errorf("confirm of another value = %v", err)
	}
	if unseen, _ := unseenIn(t, h.fixture, "blog", "site", "API_URL"); !unseen {
		t.Error("cleared by a confirmation of another value")
	}
	if err := person.ConfirmEnv(ctx, "blog", []EnvConfirmVar{{Name: "site.API_URL", ValueSHA256: hash}}); err != nil {
		t.Fatal(err)
	}
	if unseen, _ := unseenIn(t, h.fixture, "blog", "site", "API_URL"); unseen {
		t.Error("still unseen after confirming the value seen")
	}
}

// M6: an app with no recorded state starts with the overrides an agent set
// (an env.set entry with a grant) as unseen; a person's are seen.
func TestOverridesAnAgentSetBeforeStartUnseen(t *testing.T) {
	ctx := context.Background()
	h := newHoldFixture(t)
	putPlain(t, h.fixture) // stored by an earlier release: no state recorded
	all := allApps(h.st, org)
	for _, o := range []struct {
		name  string
		agent bool
	}{{"AGENT_SET", true}, {"PERSON_SET", false}} {
		if err := all.PutOverride(ctx, "plain", "web.env."+o.name, "v", "dana"); err != nil {
			t.Fatal(err)
		}
		data := map[string]any{"app": "plain", "service": "web", "name": o.name}
		if o.agent {
			data["grant"], data["client_id"] = "g-old", "client-1"
		}
		if _, err := h.log.Append(ctx, audit.Entry{OrgID: org, Actor: "dana", Action: "env.set", Target: "plain/web." + o.name, App: "plain", Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	if unseen, _ := unseenIn(t, h.fixture, "plain", "web", "AGENT_SET"); !unseen {
		t.Error("an override an agent set before is taken for seen")
	}
	if unseen, _ := unseenIn(t, h.fixture, "plain", "web", "PERSON_SET"); unseen {
		t.Error("a person's override is marked")
	}
	// The first entry that records the state keeps it.
	if err := testClient(t, h.http.URL, h.own).SetEnv(ctx, "plain", "web.OTHER", "x"); err != nil {
		t.Fatal(err)
	}
	if unseen, _ := unseenIn(t, h.fixture, "plain", "web", "AGENT_SET"); !unseen {
		t.Error("lost once the state was recorded")
	}
}

// M7: an entry holds the change it makes, not the whole state.
func TestEnvEntriesHoldOnlyTheChange(t *testing.T) {
	ctx := context.Background()
	h := deployedBlog(t)
	for i := range 30 {
		name := "V" + strings.Repeat("A", 100) + string(rune('A'+i%26)) + string(rune('A'+i/26))
		if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/blog/env/site."+name, `{"value":"x"}`); c != 204 {
			t.Fatalf("%d = %d %s", i, c, b)
		}
	}
	es, err := h.log.List(ctx, allApps(h.st, org), audit.Filter{Action: "env.set", Newest: true, Limit: 1})
	if err != nil || len(es) != 1 {
		t.Fatal(es, err)
	}
	raw, _ := json.Marshal(es[0].Data)
	if len(raw) > 600 {
		t.Errorf("the 30th entry is %d bytes: %s", len(raw), raw)
	}
	seen, err := h.srv.Service().readEnvSeen(ctx, allApps(h.st, org), "blog")
	if err != nil || len(seen.ov) != 30 {
		t.Errorf("state has %d overrides (%v), want 30", len(seen.ov), err)
	}
}

// M5: a move carries the state into the target organisation.
func TestMoveCarriesUnseenEnv(t *testing.T) {
	ctx := context.Background()
	r := newMoveRig(t, nil)
	all := allApps(r.st, org)
	if err := all.PutOverride(ctx, "galerie", "api.env.PEER", evilURL, "olga"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.log.Append(ctx, audit.Entry{OrgID: org, Actor: "olga", Action: "env.set", Target: "galerie/api.PEER", App: "galerie",
		Data: map[string]any{"app": "galerie", "service": "api", "name": "PEER", envAddKey: []string{"ov:api.PEER"}}}); err != nil {
		t.Fatal(err)
	}
	r.move(t, "perline")
	seen, err := r.svc.readEnvSeen(ctx, allApps(r.st, r.acme.ID), "perline")
	if err != nil {
		t.Fatal(err)
	}
	if !seen.ov["api.PEER"] {
		t.Errorf("after the move: %+v", seen)
	}
}
