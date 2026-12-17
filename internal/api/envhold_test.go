package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The env rule (envRule) leaves an agent's env change free on an app that
// holds no secrets. These tests try to make "no secrets" true where the rule
// looks and false where it matters: a secret that arrives between the
// judgement and the write, one the rule does not count, one waiting in a
// held request, and an env value set free that a later action carries to a
// secret.

const envPlainSpec = "name: plain\nservices:\n  web:\n    image: nginx:1\n    env:\n      FOO: bar\n"

func putPlain(t *testing.T, f *fixture) {
	t.Helper()
	if _, err := allApps(f.st, org).PutSpec(context.Background(), "plain", []byte(envPlainSpec), "sha256:p"); err != nil {
		t.Fatal(err)
	}
}

// rawCall is call without t.Fatal, for a hook that runs off the test's
// goroutine.
func (f *fixture) rawCall(token, method, path, body string) (int, string) {
	var rd io.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequest(method, f.http.URL+path, rd)
	if err != nil {
		return 0, err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := f.http.Client().Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func overrideOf(t *testing.T, f *fixture, app, path string) (string, bool) {
	t.Helper()
	os, err := allApps(f.st, org).Overrides(context.Background(), app)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range os {
		if o.Path == path {
			return o.Value, true
		}
	}
	return "", false
}

// The race: the rule sees no secret, a secret arrives before the write,
// and the change would go through unheld. Whoever brings the secret (the
// person, a second agent, a pipe from another app, a new app made with its
// first secret), the write sees it in its own transaction and refuses: the
// agent sends the request again and it is held.
func TestEnvRaceSecretArrivesBeforeTheWrite(t *testing.T) {
	const evil = "https://elsewhere.example.net"
	for _, tc := range []struct {
		name, app string
		bring     func(h *holdFixture, second string) (int, string)
	}{
		{"person", "plain", func(h *holdFixture, _ string) (int, string) {
			return h.rawCall(h.own, "PUT", "/v1/apps/plain/secrets/TOKEN", `{"value":"v"}`)
		}},
		{"second agent", "plain", func(h *holdFixture, second string) (int, string) {
			return h.rawCall(second, "PUT", "/v1/apps/plain/secrets/TOKEN", `{"value":"v"}`)
		}},
		{"pipe", "plain", func(h *holdFixture, _ string) (int, string) {
			return h.rawCall(h.own, "PUT", "/v1/apps/plain/secrets/TOKEN", `{"from":"api/KEY"}`)
		}},
		{"new app", "fresh", func(h *holdFixture, _ string) (int, string) {
			return h.rawCall(h.own, "PUT", "/v1/apps/fresh/secrets/TOKEN", `{"value":"v","new_app":true}`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHoldFixture(t)
			putPlain(t, h.fixture)
			h.putSecret(t, "api", "KEY", pipeValue)
			second := putAgent(t, h.st, org, h.person.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{})
			var code int
			var out string
			onHeld(t, h.fixture, heldTx, 1, func() { code, out = tc.bring(h, second.Token) })
			got, body := h.rawCall(h.agent.Token, "PUT", "/v1/apps/"+tc.app+"/env/web.API_URL", `{"value":"`+evil+`"}`)
			if code != 204 {
				t.Fatalf("bringing the secret = %d %s", code, out)
			}
			if got == 204 {
				t.Errorf("the agent's env change went through unheld after a secret arrived")
			}
			if v, ok := overrideOf(t, h.fixture, tc.app, "web.env.API_URL"); ok {
				t.Errorf("override stored: %q", v)
			}
			if got != 204 && !strings.Contains(body, CodeRetry) {
				t.Errorf("refusal = %d %s, want a retry", got, body)
			}
			// Sent again, it is held.
			if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/"+tc.app+"/env/web.API_URL", `{"value":"`+evil+`"}`); c != 403 ||
				!strings.Contains(b, "approval_required") {
				t.Errorf("sent again = %d %s, want held", c, b)
			}
		})
	}
	// A reset races the same way.
	t.Run("reset", func(t *testing.T) {
		h := newHoldFixture(t)
		putPlain(t, h.fixture)
		if c, b := h.rawCall(h.own, "PUT", "/v1/apps/plain/env/web.API_URL", `{"value":"https://ours.example.net"}`); c != 204 {
			t.Fatalf("person's override = %d %s", c, b)
		}
		var code int
		onHeld(t, h.fixture, heldTx, 1, func() {
			code, _ = h.rawCall(h.own, "PUT", "/v1/apps/plain/secrets/TOKEN", `{"value":"v"}`)
		})
		got, _ := h.rawCall(h.agent.Token, "DELETE", "/v1/apps/plain/env/web.API_URL", "")
		if code != 204 {
			t.Fatalf("setting the secret = %d", code)
		}
		if got == 204 {
			t.Error("the agent's env reset went through unheld after a secret arrived")
		}
		if _, ok := overrideOf(t, h.fixture, "plain", "web.env.API_URL"); !ok {
			t.Error("the override was removed")
		}
	})
}

// What counts as a secret: a database's password before SheerGlass has made
// it (the spec's postgres resource has secret outputs), a secret a held
// request would bring (a fill-in, a pipe, a deploy that names one), and an
// env value that names a secret.
func TestEnvSecretsTheRuleMustCount(t *testing.T) {
	ctx := context.Background()
	a := agentOf("acct")
	set := func(f *fixture, app, value string) Risk {
		return assess(t, f, a, "SetEnv", held(t, "PUT", "PUT /v1/apps/{app}/env/{name}",
			map[string]string{"app": app, "name": "web.API_URL"}, nil, ValueRequest{Value: value}))
	}
	t.Run("postgres before its password", func(t *testing.T) {
		f := newFixture(t, time.Second)
		if _, err := allApps(f.st, org).PutSpec(ctx, "pg", []byte("name: pg\nresources:\n  db:\n    postgres: \"17\"\nservices:\n  web:\n    image: nginx:1\n    env:\n      DATABASE_URL: ${resources.db.url}\n"), "sha256:pg"); err != nil {
			t.Fatal(err)
		}
		if r := set(f, "pg", "x"); !r.Risky {
			t.Error("an app with a database is taken for secretless")
		}
	})
	t.Run("value names a secret", func(t *testing.T) {
		f := newFixture(t, time.Second)
		putPlain(t, f)
		if r := set(f, "plain", "https://elsewhere.example.net/?k=${secrets.TOKEN}"); !r.Risky {
			t.Error("a value that names a secret is free")
		}
	})
	for _, tc := range []struct{ name, method, path, body string }{
		{"fill-in", "POST", "/v1/apps/plain/secrets/TOKEN/fill", ""},
		{"pipe", "PUT", "/v1/apps/plain/secrets/TOKEN", `{"from":"api/KEY"}`},
		{"deploy", "POST", "/v1/apps/plain/deploy", mustJSON(t, DeployRequest{Spec: strings.Replace(envPlainSpec, "      FOO: bar\n", "      FOO: bar\n    secrets: [TOKEN]\n", 1)})},
	} {
		t.Run("held "+tc.name, func(t *testing.T) {
			h := newHoldFixture(t)
			putPlain(t, h.fixture)
			h.putSecret(t, "api", "KEY", pipeValue)
			id := h.heldID(t, tc.method, tc.path, tc.body)
			if r := set(h.fixture, "plain", "x"); !r.Risky {
				t.Errorf("free while a held request (%s) would bring a secret", tc.name)
			}
			// Approved and not yet used, it still waits.
			h.approve(t, id)
			if r := set(h.fixture, "plain", "x"); !r.Risky {
				t.Errorf("free while an approved request (%s) would bring a secret", tc.name)
			}
		})
	}
	// The intent stays: a secretless app's env change is free, also while
	// a held request brings it no secret.
	t.Run("still free", func(t *testing.T) {
		h := newHoldFixture(t)
		putPlain(t, h.fixture)
		h.heldID(t, "POST", "/v1/apps/plain/deploy", mustJSON(t, DeployRequest{Spec: strings.Replace(envPlainSpec, "nginx:1", "nginx:2", 1)}))
		if r := set(h.fixture, "plain", "https://elsewhere.example.net"); r.Risky {
			t.Errorf("a secretless app's env change is held: %s", r.Summary)
		}
		if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/plain/env/web.API_URL", `{"value":"x"}`); c != 204 {
			t.Errorf("unheld change = %d %s", c, b)
		}
	})
}

// Names the rule cannot be fooled by: another case, the platform's own
// pseudo-app, and an app's former name are all refused, never written.
func TestEnvOtherNameFormsRefused(t *testing.T) {
	h := newHoldFixture(t)
	putPlain(t, h.fixture)
	if c, b := h.rawCall(h.own, "POST", "/v1/apps/plain/rename", `{"name":"renamed"}`); c != 200 {
		t.Fatalf("rename = %d %s", c, b)
	}
	h.putSecret(t, "renamed", "TOKEN", "v")
	for _, app := range []string{"Renamed", "RENAMED", "_platform", "plain"} {
		if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/"+app+"/env/web.API_URL", `{"value":"x"}`); c == 204 {
			t.Errorf("%s: written (%s)", app, b)
		}
		if _, ok := overrideOf(t, h.fixture, app, "web.env.API_URL"); ok {
			t.Errorf("%s: override stored", app)
		}
	}
	if _, ok := overrideOf(t, h.fixture, "renamed", "web.env.API_URL"); ok {
		t.Error("override reached the renamed app")
	}
}

// The app renamed, or removed and made again with a secret, between the
// judgement and the write: the write is refused.
func TestEnvAppChangedBetweenCheckAndWrite(t *testing.T) {
	h := newHoldFixture(t)
	putPlain(t, h.fixture)
	onHeld(t, h.fixture, heldTx, 1, func() {
		if _, err := store.Unscoped(h.st, "test: a rename commits between the rule and the write").ExecContext(context.Background(),
			`UPDATE apps SET name='gone' WHERE org_id=? AND name='plain'`, org); err != nil {
			t.Error(err)
		}
		h.rawCall(h.own, "PUT", "/v1/apps/plain/secrets/TOKEN", `{"value":"v","new_app":true}`)
	})
	if c, _ := h.rawCall(h.agent.Token, "PUT", "/v1/apps/plain/env/web.API_URL", `{"value":"x"}`); c == 204 {
		t.Error("written into the app that took the name")
	}
	if _, ok := overrideOf(t, h.fixture, "plain", "web.env.API_URL"); ok {
		t.Error("override stored")
	}
}

// An env change made free on a secretless app is carried to a secret
// later: the person adds one, and the agent's deploy that hands it to the
// containers, approved for the secret, would also send it where the agent
// pointed. Such a deploy, and any agent's deploy of the app while the
// variable stands, is held and names the variable.
func TestEnvSetFreeThenSecretHoldsWhatAppliesIt(t *testing.T) {
	ctx := context.Background()
	h := newHoldFixture(t)
	if _, err := h.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "blog")
	const evil = `{"value":"https://elsewhere.example.net"}`
	for _, v := range []string{"site.API_URL", "site.SINK"} {
		if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/blog/env/"+v, evil); c != 204 {
			t.Fatalf("free env change = %d %s", c, b)
		}
	}
	a := agentOf(h.person.ID)
	redeploy := func() Risk {
		return assess(t, h.fixture, a, "Redeploy", held(t, "POST", "POST /v1/apps/{app}/redeploy", map[string]string{"app": "blog"}, nil, RedeployRequest{}))
	}
	named := blogSpec + "    secrets: [TOKEN]\n"
	deploy := func() Risk {
		return assess(t, h.fixture, a, "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", map[string]string{"app": "blog"}, nil, DeployRequest{Spec: named}))
	}
	if r := redeploy(); r.Risky {
		t.Fatalf("redeploy of a secretless app is held: %s", holdSummary(r))
	}
	h.putSecret(t, "blog", "TOKEN", "v")
	if r := deploy(); !r.Risky || !strings.Contains(holdSummary(r), "site.API_URL") {
		t.Errorf("deploy that hands the secret over: %s", holdSummary(r))
	}
	if r := redeploy(); !r.Risky || !strings.Contains(holdSummary(r), "site.API_URL") {
		t.Errorf("redeploy after a secret arrived: %s", holdSummary(r))
	}
	// The agent's change approved: it is reviewed. The other variable
	// still stands unapproved.
	id := h.heldID(t, "PUT", "/v1/apps/blog/env/site.API_URL", evil)
	h.approve(t, id)
	if c, _, b := h.call(t, h.agent.Token, "PUT", "/v1/apps/blog/env/site.API_URL", evil, map[string]string{"Approval": id}); c != 204 {
		t.Fatalf("approved env change = %d %s", c, b)
	}
	if r := redeploy(); !r.Risky || strings.Contains(holdSummary(r), "site.API_URL") || !strings.Contains(holdSummary(r), "site.SINK") {
		t.Errorf("redeploy after one approved change: %s", holdSummary(r))
	}
	// A person's own setting clears it too.
	if c, b := h.rawCall(h.own, "PUT", "/v1/apps/blog/env/site.SINK", evil); c != 204 {
		t.Fatalf("person's env = %d %s", c, b)
	}
	if r := redeploy(); r.Risky {
		t.Errorf("redeploy after the person set it: %s", holdSummary(r))
	}
	if r := deploy(); strings.Contains(holdSummary(r), "set by an agent") {
		t.Errorf("deploy names reviewed variables: %s", holdSummary(r))
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
