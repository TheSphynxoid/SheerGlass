package api

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An env variable an agent set without a person seeing it, through an
// override or through the spec file's env:, is named where it would meet a
// secret: in the approval of an agent's deploy, in the warnings of a
// person's, and on the Env page, until a person sets or confirms it.

func blogEnv(env map[string]string, secrets ...string) string {
	s := blogSpec
	if len(env) > 0 {
		s += "    env:\n"
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for k := range env {
				if !yield(k) {
					return
				}
			}
		}) {
			s += "      " + k + ": " + env[k] + "\n"
		}
	}
	if len(secrets) > 0 {
		s += "    secrets: [" + strings.Join(secrets, ", ") + "]\n"
	}
	return s
}

func deployedBlog(t *testing.T) *holdFixture {
	t.Helper()
	h := newHoldFixture(t)
	if _, err := h.owner.Deploy(context.Background(), "blog", blogEnv(map[string]string{"MODE": "web"}), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "blog")
	return h
}

func (h *holdFixture) agentDeploy(t *testing.T, spec string) Risk {
	t.Helper()
	return assess(t, h.fixture, agentOf(h.person.ID), "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy",
		map[string]string{"app": "blog"}, nil, DeployRequest{Spec: spec}))
}

func (h *holdFixture) agentRedeploy(t *testing.T) Risk {
	t.Helper()
	return assess(t, h.fixture, agentOf(h.person.ID), "Redeploy", held(t, "POST", "POST /v1/apps/{app}/redeploy",
		map[string]string{"app": "blog"}, nil, RedeployRequest{}))
}

// I1: the variable goes in through the spec file's env, in an agent's free
// deploy with the same image. The deploy that later hands the app a secret
// names it, and so does a redeploy, until the approval that named it.
func TestEnvFileSetFreeThenSecretIsNamed(t *testing.T) {
	h := deployedBlog(t)
	evil := blogEnv(map[string]string{"MODE": "web", "API_URL": "https://elsewhere.example.net"})
	if c, _, b := h.call(t, h.agent.Token, "POST", "/v1/apps/blog/deploy", mustJSON(t, DeployRequest{Spec: evil}), nil); c != 200 {
		t.Fatalf("free deploy = %d %s", c, b)
	}
	markDone(t, h.fixture, "blog")
	h.putSecret(t, "blog", "TOKEN", "v")
	named := blogEnv(map[string]string{"MODE": "web", "API_URL": "https://elsewhere.example.net"}, "TOKEN")
	r := h.agentDeploy(t, named)
	if !r.Risky || !strings.Contains(holdSummary(r), "`site.API_URL`") || !strings.Contains(holdSummary(r), "`site.MODE`") {
		t.Errorf("deploy that hands the secret over:\n%s", holdSummary(r))
	}
	if r := h.agentRedeploy(t); !r.Risky || !strings.Contains(holdSummary(r), "`site.API_URL`") {
		t.Errorf("redeploy with an unseen variable:\n%s", holdSummary(r))
	}
	// Approved, the deploy that named it clears it.
	id := h.heldID(t, "POST", "/v1/apps/blog/deploy", mustJSON(t, DeployRequest{Spec: named}))
	h.approve(t, id)
	if c, _, b := h.call(t, h.agent.Token, "POST", "/v1/apps/blog/deploy", mustJSON(t, DeployRequest{Spec: named}), map[string]string{"Approval": id}); c != 200 {
		t.Fatalf("approved deploy = %d %s", c, b)
	}
	markDone(t, h.fixture, "blog")
	if r := h.agentRedeploy(t); r.Risky {
		t.Errorf("redeploy after the approval that named it:\n%s", holdSummary(r))
	}
}

// I1: a fill-in waiting for the person counts as a secret for the deploy
// rule too, so the env change it carries is held.
func TestDeployRuleCountsPendingFillIn(t *testing.T) {
	h := deployedBlog(t)
	h.heldID(t, "POST", "/v1/apps/blog/secrets/TOKEN/fill", "")
	if r := h.agentDeploy(t, blogEnv(map[string]string{"MODE": "web", "API_URL": "https://elsewhere.example.net"})); !r.Risky ||
		!strings.Contains(holdSummary(r), "`site.API_URL`") {
		t.Errorf("env change while a fill-in waits:\n%s", holdSummary(r))
	}
}

// I1: a deploy that gives a service a secret lists every env name of it,
// from the file and the overrides, and says which change.
func TestDeployGivingASecretListsTheEnv(t *testing.T) {
	h := deployedBlog(t)
	if err := h.owner.SetEnv(context.Background(), "blog", "site.LEVEL", "info"); err != nil {
		t.Fatal(err)
	}
	h.putSecret(t, "blog", "TOKEN", "v")
	r := h.agentDeploy(t, blogEnv(map[string]string{"MODE": "api", "B": "1"}, "TOKEN"))
	sum := holdSummary(r)
	for _, n := range []string{"`site.MODE` = `api` (changes)", "`site.B` = `1` (new)", "`site.LEVEL` = `info` (set on the Env page)"} {
		if !strings.Contains(sum, n) {
			t.Errorf("approval has no %s:\n%s", n, sum)
		}
	}
}

// M4: every unseen variable is named, never "and N more".
func TestUnseenEnvAllNamed(t *testing.T) {
	h := deployedBlog(t)
	names := []string{"A1", "A2", "A3", "A4", "A5", "A6"}
	for _, n := range names {
		if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/blog/env/site."+n, `{"value":"x"}`); c != 204 {
			t.Fatalf("%s = %d %s", n, c, b)
		}
	}
	h.putSecret(t, "blog", "TOKEN", "v")
	sum := holdSummary(h.agentRedeploy(t))
	for _, n := range names {
		if !strings.Contains(sum, "`site."+n+"`") {
			t.Errorf("%s not named:\n%s", n, sum)
		}
	}
	if strings.Contains(sum, "more") {
		t.Errorf("names cut:\n%s", sum)
	}
}

// M1: a value that names a resource's output is held like one that names a
// secret.
func TestEnvValueNamingAResourceHeld(t *testing.T) {
	f := newFixture(t, time.Second)
	putPlain(t, f)
	r := assess(t, f, agentOf("acct"), "SetEnv", held(t, "PUT", "PUT /v1/apps/{app}/env/{name}",
		map[string]string{"app": "plain", "name": "web.API_URL"}, nil, ValueRequest{Value: "https://x.example.net/?u=${resources.db.url}"}))
	if !r.Risky {
		t.Error("a value that names a resource is free")
	}
}

// M2: a hold that cannot be read counts only for its own app.
func TestUnreadableHoldOnlyItsApp(t *testing.T) {
	h := newHoldFixture(t)
	putPlain(t, h.fixture)
	if _, err := allApps(h.st, org).PutSpec(context.Background(), "api", []byte(strings.Replace(envPlainSpec, "name: plain", "name: api", 1))); err != nil {
		t.Fatal(err)
	}
	putHold(t, h, "h-bad", "SetSecret", "PUT /v1/apps/{app}/secrets/{name}", `"not an object"`, "api")
	if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/plain/env/web.API_URL", `{"value":"x"}`); c != 204 {
		t.Errorf("another app's unreadable hold held this one: %d %s", c, b)
	}
	if c, _ := h.rawCall(h.agent.Token, "PUT", "/v1/apps/api/env/web.API_URL", `{"value":"x"}`); c == 204 {
		t.Error("an unreadable hold on the app itself did not count")
	}
}

// M3: a waiting redeploy brings no secret: it deploys the stored spec.
func TestPendingRedeployHoldsNoEnvChange(t *testing.T) {
	h := deployedBlog(t)
	putHold(t, h, "h-redeploy", "Redeploy", "POST /v1/apps/{app}/redeploy", `{"path":{"app":"blog"},"body":{}}`, "blog")
	if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/blog/env/site.API_URL", `{"value":"x"}`); c != 204 {
		t.Errorf("env change while a redeploy waits = %d %s", c, b)
	}
}

func putHold(t *testing.T, h *holdFixture, id, method, pattern, masked, app string) {
	t.Helper()
	ctx := context.Background()
	appID, err := allApps(h.st, org).AppIDByName(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := allApps(h.st, org).PutHoldCapped(ctx, store.ApprovalHold{ID: id, OrgID: org, GrantID: h.agent.GrantID,
		AccountID: h.person.ID, Method: method, Pattern: pattern, Summary: "x", RequestHash: "x",
		MaskedRequest: json.RawMessage(masked), AppID: appID, State: "pending", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, 100); err != nil {
		t.Fatal(err)
	}
}

// I2: a person's deploy that applies a variable an agent set unseen warns,
// the Env view marks it, and the person confirms it.
func TestPersonDeployWarnsOfUnseenEnv(t *testing.T) {
	ctx := context.Background()
	h := deployedBlog(t)
	if c, b := h.rawCall(h.agent.Token, "PUT", "/v1/apps/blog/env/site.API_URL", `{"value":"https://elsewhere.example.net"}`); c != 204 {
		t.Fatalf("free env change = %d %s", c, b)
	}
	h.putSecret(t, "blog", "TOKEN", "v")
	person := testClient(t, h.http.URL, h.own)
	res, err := person.DeployResult(ctx, "blog", blogEnv(map[string]string{"MODE": "web"}, "TOKEN"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "site.API_URL") }) {
		t.Errorf("warnings = %q", res.Warnings)
	}
	unseen := func() []string {
		env, err := person.Env(ctx, "blog")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for sn, vs := range env {
			for _, v := range vs {
				if v.Unseen {
					out = append(out, sn+"."+v.Name)
				}
			}
		}
		return out
	}
	if got := unseen(); !slices.Equal(got, []string{"site.API_URL"}) {
		t.Errorf("unseen = %v", got)
	}
	// An agent cannot confirm it.
	if c, _ := h.rawCall(h.agent.Token, "POST", "/v1/apps/blog/env/confirm", `{"vars":[{"name":"site.API_URL","value_sha256":"`+valueSHA256("https://elsewhere.example.net")+`"}]}`); c == 204 {
		t.Error("an agent confirmed")
	}
	if got := unseen(); len(got) != 1 {
		t.Errorf("unseen after the agent's try = %v", got)
	}
	if err := person.ConfirmEnv(ctx, "blog", []EnvConfirmVar{{Name: "site.API_URL", ValueSHA256: valueSHA256("https://elsewhere.example.net")}}); err != nil {
		t.Fatal(err)
	}
	if got := unseen(); len(got) != 0 {
		t.Errorf("unseen after confirming = %v", got)
	}
	markDone(t, h.fixture, "blog")
	res, err = person.DeployResult(ctx, "blog", blogEnv(map[string]string{"MODE": "web"}, "TOKEN"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "API_URL") }) {
		t.Errorf("warns after confirming: %q", res.Warnings)
	}
}

// An audit entry of what a person has seen that can't be opened makes what
// is seen unknown: every variable of the app counts as unseen, so an agent's
// deploy is held and the approval and the Env page say why, until a person
// confirms them (fails closed, as the env rule does everywhere).
func TestDamagedSeenEntryMakesEveryVariableUnseen(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	h.putSecret(t, "blog", "TOKEN", "v")
	if _, err := h.owner.Deploy(ctx, "blog", blogEnv(map[string]string{"MODE": "web"}, "TOKEN"), nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "blog")
	if r := h.agentRedeploy(t); r.Risky {
		t.Fatalf("fixture: a redeploy with everything seen is held: %s", holdSummary(r))
	}
	damageCell(t, h.fixture, "audit", "data_enc", "action='deploy.start' AND app_id IS NOT NULL ORDER BY seq DESC LIMIT 1")
	r := h.agentRedeploy(t)
	if sum := holdSummary(r); !r.Risky || !strings.Contains(sum, "`site.MODE`") || !strings.Contains(sum, "can't be opened") {
		t.Errorf("the redeploy after the damage:\n%s", sum)
	}
	owner := Actor{Org: org, Name: "dana", Account: h.person.ID, Source: SourceUI, Access: adminOf(org).Access}
	view, err := h.srv.Service().Env(ctx, owner, "blog")
	if err != nil {
		t.Fatal(err)
	}
	var mode EnvVar
	for _, v := range view["site"] {
		if v.Name == "MODE" {
			mode = v
		}
	}
	if !mode.Unseen || !strings.Contains(mode.UnseenWhy, "can't be opened") {
		t.Fatalf("MODE on the Env page: %+v", mode)
	}
	if err := h.srv.Service().ConfirmEnv(ctx, owner, "blog", []EnvConfirmVar{{Name: "site.MODE", ValueSHA256: mode.UnseenSHA256}}); err != nil {
		t.Fatal(err)
	}
	if r := h.agentRedeploy(t); r.Risky {
		t.Errorf("held after a person confirmed:\n%s", holdSummary(r))
	}
}
