package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/redact"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

func TestProposableOnlyAppWrites(t *testing.T) {
	want := []string{"CheckBackup", "Deploy", "Redeploy", "ResetEnv", "RestartService", "RunBackup", "RunJob", "SetEnv",
		"SetSecret", "StartRun", "StopRun"}
	var got []string
	for name, m := range methodTable {
		if !m.proposable {
			continue
		}
		got = append(got, name)
		if m.reads {
			t.Errorf("%s is proposable but only reads", name)
		}
		if k := m.check.Kind; k != CheckApp && k != CheckRecord {
			t.Errorf("%s is proposable but its check is kind %v, not an app's or a record's", name, k)
		}
		if m.notForAgents != "" {
			t.Errorf("%s is proposable but never for agents", name)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("proposable = %v, want %v", got, want)
	}
	if len(proposableMethods) != len(want) {
		t.Errorf("proposableMethods has %d, want %d", len(proposableMethods), len(want))
	}
}

// proposeBody is a proposal of diagnosis and actions, as JSON.
func proposeBody(t *testing.T, diagnosis string, actions ...ProposedAction) string {
	t.Helper()
	b, err := json.Marshal(ProposalRequest{Diagnosis: diagnosis, Actions: actions})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func runNightly(why string) ProposedAction {
	return ProposedAction{Method: "POST", Path: "/v1/apps/galerie/jobs/nightly/run", Why: why}
}

// propose sends c's proposal on app and answers the status and body.
func propose(t *testing.T, f *fixture, token, app, body string) (int, string) {
	t.Helper()
	code, _, out := f.call(t, token, "POST", "/v1/apps/"+app+"/proposals", body, nil)
	return code, out
}

func errorOf(t *testing.T, body string) string {
	t.Helper()
	var eb ErrorBody
	if err := json.Unmarshal([]byte(body), &eb); err != nil {
		t.Fatalf("not an error body: %s", body)
	}
	return eb.Error
}

func TestProposeRefusesNonProposable(t *testing.T) {
	f, c := carefulAgent(t)
	for _, a := range []ProposedAction{
		{Method: "POST", Path: "/v1/apps/galerie/secrets/EXTRA/reveal"},
		{Method: "PUT", Path: "/v1/apps/galerie/secrets/NEW", Body: json.RawMessage(`{"value":"x"}`)},
		{Method: "PUT", Path: "/v1/apps/galerie/domains/web", Body: json.RawMessage(`{"value":"new.example.net"}`)},
		{Method: "POST", Path: "/v1/apps/other/jobs/nightly/run"},
		{Method: "GET", Path: "/v1/apps/galerie"},
		{Method: "POST", Path: "/v1/apps/galerie/runs", Body: json.RawMessage(`{"service":"api","command":["true"],"env":{"K":"v"}}`)},
		{Method: "POST", Path: "/v1/nowhere"},
	} {
		code, body := propose(t, f, c.Token, "galerie", proposeBody(t, "d", a))
		if code < 400 || code >= 500 {
			t.Errorf("%s %s = %d %s, want a refusal", a.Method, a.Path, code, body)
			continue
		}
		if msg := errorOf(t, body); !strings.HasPrefix(msg, "action 1: ") {
			t.Errorf("%s %s: %q does not name the action", a.Method, a.Path, msg)
		}
		if strings.Contains(body, `"x"`) {
			t.Errorf("%s %s: the answer repeats the body: %s", a.Method, a.Path, body)
		}
	}
	// A second action is named as such.
	code, body := propose(t, f, c.Token, "galerie", proposeBody(t, "d", runNightly("first"), ProposedAction{Method: "GET", Path: "/v1/apps/galerie"}))
	if code < 400 || !strings.HasPrefix(errorOf(t, body), "action 2: ") {
		t.Errorf("second action: %d %s", code, body)
	}
	// The secret-value refusal is the never-for-agents one.
	code, body = propose(t, f, c.Token, "galerie", proposeBody(t, "d", ProposedAction{Method: "POST", Path: "/v1/apps/galerie/secrets/EXTRA/reveal"}))
	if code != http.StatusForbidden || errorOf(t, body) != "action 1: forbidden: agents cannot read secret values or copy files out; ask the person, or pipe the secret" {
		t.Errorf("reveal: %d %s", code, body)
	}
	// Nothing was stored.
	ps, err := allApps(f.st, org).Proposals(context.Background(), store.ProposalFilter{})
	if err != nil || len(ps) != 0 {
		t.Fatalf("proposals stored: %v %v", ps, err)
	}
	// A secret piped from another app is proposable.
	if code, body := propose(t, f, c.Token, "galerie", proposeBody(t, "d",
		ProposedAction{Method: "PUT", Path: "/v1/apps/galerie/secrets/NEW", Body: json.RawMessage(`{"from":"galerie/EXTRA"}`)})); code != http.StatusCreated {
		t.Errorf("piped secret: %d %s", code, body)
	}
}

func TestProposeLimits(t *testing.T) {
	f, c := carefulAgent(t)
	var eleven []ProposedAction
	for range 11 {
		eleven = append(eleven, runNightly("x"))
	}
	for name, tc := range map[string]struct {
		body, want string
	}{
		"actions":   {proposeBody(t, "d", eleven...), "at most 10 actions"},
		"none":      {proposeBody(t, "d"), "at least one action"},
		"diagnosis": {proposeBody(t, strings.Repeat("d", maxDiagnosis+1), runNightly("x")), "at most 16 KiB"},
		"why":       {proposeBody(t, "d", runNightly(strings.Repeat("w", maxWhy+1))), "action 1: why is at most 1 KiB"},
	} {
		code, body := propose(t, f, c.Token, "galerie", tc.body)
		if code != http.StatusBadRequest || !strings.Contains(errorOf(t, body), tc.want) {
			t.Errorf("%s: %d %s, want 400 naming %q", name, code, body, tc.want)
		}
	}
	// At the limits it is taken.
	var ten []ProposedAction
	for range 10 {
		ten = append(ten, runNightly(strings.Repeat("w", maxWhy)))
	}
	if code, body := propose(t, f, c.Token, "galerie", proposeBody(t, strings.Repeat("d", maxDiagnosis), ten...)); code != http.StatusCreated {
		t.Fatalf("at the limits: %d %s", code, body)
	}
}

// rollbackAgent is galerie deployed twice (with a job), and dana's agent.
func rollbackAgent(t *testing.T) (f *fixture, c agentCred, oldID string) {
	t.Helper()
	f = jobsGalerie(t, hourlyJob)
	ctx := context.Background()
	ds, err := f.owner.Deployments(ctx, "galerie", 0)
	if err != nil {
		t.Fatal(err)
	}
	oldID = ds[0].ID
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t)+"\n"+hourlyJob, map[string]string{
		"api": "ghcr.io/x/galerie-api@sha256:a2", "web": "ghcr.io/x/galerie-web@sha256:b2", "caddy": "ghcr.io/x/galerie-caddy@sha256:c2",
	}); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	dana := putMember(t, f.st, org, "dana", RoleAdmin, false)
	return f, putAgent(t, f.st, org, dana.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{}), oldID
}

func TestProposeTagsAndReasons(t *testing.T) {
	f, c, oldID := rollbackAgent(t)
	ctx := context.Background()
	rollback := ProposedAction{Method: "POST", Path: "/v1/apps/galerie/redeploy", Body: json.RawMessage(`{"deployment_id":"` + oldID + `"}`), Why: "back"}
	code, body := propose(t, f, c.Token, "galerie", proposeBody(t, "the new build fails", rollback, runNightly("then the job")))
	if code != http.StatusCreated {
		t.Fatalf("propose: %d %s", code, body)
	}
	var v ProposalView
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err)
	}
	a, err := f.srv.Service().Authenticate(ctx, c.Token)
	if err != nil {
		t.Fatal(err)
	}
	risk, err := redeployRule(ctx, f.srv.Service(), a, HeldRequest{Method: "POST", Pattern: "POST /v1/apps/{app}/redeploy",
		Path: map[string]string{"app": "galerie"}, Body: rollback.Body})
	if err != nil || !risk.Risky {
		t.Fatalf("the rule: %+v %v", risk, err)
	}
	if len(v.Actions) != 2 || v.State != store.ProposalOpen || v.App != "galerie" {
		t.Fatalf("view = %+v", v)
	}
	if r := v.Actions[0]; r.Tag != "risky" || r.Reason != risk.Summary || r.Method != "Redeploy" || r.Auto || r.AutoWhyNot == "" {
		t.Errorf("rollback = %+v, want risky with %q", r, risk.Summary)
	}
	if r := v.Actions[1]; r.Tag != "safe" || r.Reason != "run job nightly on galerie" || r.Method != "RunJob" || r.Why != "then the job" {
		t.Errorf("job = %+v", r)
	}
	if !v.ExpiresAt.Equal(v.CreatedAt.Add(24 * time.Hour)) {
		t.Errorf("expires %v, created %v", v.ExpiresAt, v.CreatedAt)
	}
	// Stored as it was judged: the request in full, the basis, the audit.
	p, err := allApps(f.st, org).Proposal(ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p.Actions[0].Request), oldID) || p.Actions[0].RequestHash == "" || p.Actions[0].State != store.ActionWaiting {
		t.Errorf("stored action = %+v", p.Actions[0])
	}
	var b Basis
	if err := json.Unmarshal(p.Basis, &b); err != nil || b.AppName != "galerie" || b.Grant.ID != c.GrantID {
		t.Errorf("basis = %s (%v)", p.Basis, err)
	}
	if es := auditActions(t, f, "proposal.create"); len(es) != 1 || es[0].Target != v.ID {
		t.Errorf("audit = %+v", es)
	}
	// Proposing was not itself held.
	hs, err := allApps(f.st, org).Holds(ctx, a.Account)
	if err != nil || len(hs) != 0 {
		t.Errorf("holds = %+v", hs)
	}
}

func TestProposeSupersedes(t *testing.T) {
	f, c := carefulAgent(t)
	ctx := context.Background()
	dana, err := f.st.AccountByName(ctx, "dana")
	if err != nil {
		t.Fatal(err)
	}
	other := putAgent(t, f.st, org, dana.ID, []string{"read", "deploy"}, time.Time{})
	ids := map[string]string{}
	for _, step := range []struct{ name, token string }{{"first", c.Token}, {"other", other.Token}, {"second", c.Token}} {
		code, body := propose(t, f, step.token, "galerie", proposeBody(t, step.name, runNightly(step.name)))
		if code != http.StatusCreated {
			t.Fatalf("%s: %d %s", step.name, code, body)
		}
		var v ProposalView
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatal(err)
		}
		ids[step.name] = v.ID
	}
	for name, want := range map[string]string{"first": store.ProposalSuperseded, "other": store.ProposalOpen, "second": store.ProposalOpen} {
		p, err := allApps(f.st, org).Proposal(ctx, ids[name])
		if err != nil || p.State != want {
			t.Errorf("%s: state %q (%v), want %q", name, p.State, err, want)
		}
	}
}

func TestProposalDiagnosisRedacted(t *testing.T) {
	f, c := carefulAgent(t)
	ctx := context.Background()
	code, body := propose(t, f, c.Token, "galerie", proposeBody(t, "the job logs "+runExtraSecret+" and fails", runNightly("it printed "+runExtraSecret)))
	if code != http.StatusCreated || strings.Contains(body, runExtraSecret) {
		t.Fatalf("propose: %d %s", code, body)
	}
	var v ProposalView
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err)
	}
	p, err := allApps(f.st, org).Proposal(ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p.Diagnosis != "the job logs "+redact.Marker+" and fails" || p.Actions[0].Why != "it printed "+redact.Marker {
		t.Errorf("stored %q / %q", p.Diagnosis, p.Actions[0].Why)
	}
	for _, e := range auditActions(t, f, "proposal.create") {
		if strings.Contains(fmt.Sprint(e.Data), runExtraSecret) {
			t.Errorf("audit carries the value: %v", e.Data)
		}
	}
}

func TestProposePersonRefused(t *testing.T) {
	f, _ := carefulAgent(t)
	_, err := f.srv.Service().Propose(context.Background(), OwnerActor(org, SourceCLI), "galerie", ProposalRequest{Diagnosis: "d",
		Actions: []ProposedAction{runNightly("x")}})
	wantKind(t, "a person's proposal", err, KindForbidden)
	if !strings.Contains(err.Error(), "only an agent proposes") {
		t.Errorf("err = %v", err)
	}
}

func TestProposalOutOfScopeIsUnknown(t *testing.T) {
	f, c := carefulAgent(t)
	ctx := context.Background()
	// A second app, and an agent limited to galerie.
	if _, err := allApps(f.st, org).PutSpec(ctx, "shop",
		[]byte("name: shop\nservices:\n  web:\n    image: nginx:1\n"), "sha256:p"); err != nil {
		t.Fatal(err)
	}
	galerieID, err := allApps(f.st, org).AppIDByName(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE agent_access SET apps=? WHERE id=?`,
		`["`+galerieID+`"]`, c.GrantID); err != nil {
		t.Fatal(err)
	}
	body := proposeBody(t, "d", ProposedAction{Method: "POST", Path: "/v1/apps/shop/redeploy", Body: json.RawMessage(`{}`)})
	gotCode, got := propose(t, f, c.Token, "shop", body)
	wantCode, want := propose(t, f, c.Token, "nosuch", strings.ReplaceAll(body, "/shop/", "/nosuch/"))
	if gotCode != http.StatusNotFound || gotCode != wantCode || strings.ReplaceAll(got, "shop", "nosuch") != want {
		t.Errorf("shop = %d %s; unknown = %d %s", gotCode, got, wantCode, want)
	}
	// On galerie, an action on shop is refused like one on an unknown app.
	_, onShop := propose(t, f, c.Token, "galerie", body)
	_, onNone := propose(t, f, c.Token, "galerie", strings.ReplaceAll(body, "/shop/", "/nosuch/"))
	if onShop != onNone || !strings.Contains(onShop, "action 1: ") {
		t.Errorf("action on shop = %s; on an unknown app = %s", onShop, onNone)
	}
}
