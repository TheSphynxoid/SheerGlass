package api

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// held makes a HeldRequest whose body is v, as JSON.
func held(t *testing.T, method, pattern string, path map[string]string, q url.Values, v any) HeldRequest {
	t.Helper()
	var body json.RawMessage
	if v != nil {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		body = b
	}
	return HeldRequest{Method: method, Pattern: pattern, Path: path, Query: q, Body: body}
}

// agentOf is an agent acting for account in org, with every scope.
func agentOf(account string) Actor {
	return Actor{Org: org, Name: "vera", Account: account, Source: "oauth", GrantID: "g1", ClientID: "c1", ClientName: "Claude Code",
		Access: testAccess(org, account, RoleOwner, "read", "deploy", "write", "secrets")}
}

func assess(t *testing.T, f *fixture, a Actor, method string, req HeldRequest) Risk {
	t.Helper()
	r, err := f.srv.Service().assessRisk(context.Background(), a, method, req)
	if err != nil {
		t.Fatalf("assessRisk(%s): %v", method, err)
	}
	return r
}

// Every exported *Service method has a risk rule, and every rule names one.
func TestEveryMethodHasARiskRule(t *testing.T) {
	files, err := astcheck.ParseDir(".")
	if err != nil {
		t.Fatal(err)
	}
	methods := astcheck.ExportedMethods(files, "Service")
	if len(methods) < 30 {
		t.Fatalf("found only %d exported Service methods; the parse is broken", len(methods))
	}
	for _, m := range methods {
		if RiskRules[m] == nil {
			t.Errorf("(*Service).%s has no entry in RiskRules", m)
		}
	}
	for m := range RiskRules {
		if !slices.Contains(methods, m) {
			t.Errorf("RiskRules names %s, which is not an exported *Service method", m)
		}
	}
}

// Every perm route names the method its risk rule is read from; the
// handler reaches it, and a route naming a method with no risk reaches
// only methods with none.
func TestRouteMethodMatchesReach(t *testing.T) {
	ix := apiIndex(t)
	names := slices.Sorted(maps.Keys(RiskRules))
	seen := map[string]bool{}
	for _, rt := range routeTable {
		if rt.access.kind != byPerm {
			if m, ok := routeMethod[rt.pattern]; ok {
				t.Errorf("%s: not a perm route, yet routeMethod names %s", rt.pattern, m)
			}
			continue
		}
		seen[rt.pattern] = true
		m, ok := routeMethod[rt.pattern]
		if !ok {
			t.Errorf("%s: no entry in routeMethod", rt.pattern)
			continue
		}
		if RiskRules[m] == nil {
			t.Errorf("%s: routeMethod names %s, which has no risk rule", rt.pattern, m)
		}
		reached := ix.ReachesAll("Server."+routeHandlerName(rt.h), names)
		if _, ok := reached[m]; !ok {
			t.Errorf("%s: handler does not reach %s", rt.pattern, m)
		}
		if ruleIsNotRisky(RiskRules[m]) {
			for _, r := range slices.Sorted(maps.Keys(reached)) {
				if !ruleIsNotRisky(RiskRules[r]) {
					t.Errorf("%s: names %s (not risky) but reaches %s, which can be (through %s)",
						rt.pattern, m, r, strings.Join(reached[r], " → "))
				}
			}
		}
	}
	for p := range routeMethod {
		if !seen[p] {
			t.Errorf("routeMethod names %s, which is not a perm route", p)
		}
	}
}

func specWith(t *testing.T, old, new string) string {
	t.Helper()
	s := galerieSpec(t)
	if !strings.Contains(s, old) {
		t.Fatalf("galerie spec has no %q", old)
	}
	return strings.Replace(s, old, new, 1)
}

func TestDeployRisk(t *testing.T) {
	f := deployedGalerie(t)
	markDone(t, f, "galerie")
	deps, err := allApps(f.st, org).Deployments(context.Background(), "galerie")
	if err != nil || len(deps) == 0 {
		t.Fatal(deps, err)
	}
	a := agentOf("acct")
	path := map[string]string{"app": "galerie"}
	deploy := func(spec string, images map[string]string) Risk {
		return assess(t, f, a, "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", path, nil, DeployRequest{Spec: spec, Images: images}))
	}

	if r := deploy(galerieSpec(t), galerieImages); r.Risky {
		t.Errorf("same images, domains and secrets: risky (%s)", r.Summary)
	}

	newImages := maps.Clone(galerieImages)
	newImages["web"] = "ghcr.io/x/galerie-web@sha256:new"
	r := deploy(galerieSpec(t), newImages)
	if !r.Risky || r.TargetGen != deps[0].ID || !strings.Contains(r.Summary, "galerie") || !strings.Contains(r.Summary, "web") {
		t.Errorf("new image: %+v, want risky with TargetGen %s", r, deps[0].ID)
	}

	r = deploy(specWith(t, "domain: galerie.example.net", "domain: other.example.net"), galerieImages)
	if !r.Risky || r.TargetGen != deps[0].ID || !strings.Contains(r.Summary, "domain") {
		t.Errorf("changed domain: %+v", r)
	}

	r = deploy(specWith(t, "secrets: [SESSION_SECRET]", "secrets: [SESSION_SECRET, EXTRA]"), galerieImages)
	if !r.Risky || r.TargetGen != deps[0].ID || !strings.Contains(r.Summary, "secret") {
		t.Errorf("added secret name: %+v", r)
	}

	// Dropping a service that has a domain takes its host away; dropping
	// one without a domain, with the images otherwise as they are, does not.
	g := galerieSpec(t)
	cut := func(from, to string) string {
		i, j := strings.Index(g, from), strings.Index(g, to)
		if i < 0 || j < i {
			t.Fatalf("galerie spec has no %q..%q", from, to)
		}
		return g[:i] + g[j:]
	}
	if r := deploy(cut("  caddy:\n", "\nresources:"), galerieImages); !r.Risky || !strings.Contains(r.Summary, "caddy") {
		t.Errorf("dropping the service with a domain: %+v", r)
	}
	if r := deploy(cut("  web:\n", "  caddy:\n"), galerieImages); r.Risky {
		t.Errorf("dropping a service with no domain: risky (%s)", r.Summary)
	}

	// A redeploy of the latest deployment changes nothing; of an older
	// one it puts old images back.
	rd := func(id string) Risk {
		return assess(t, f, a, "Redeploy", held(t, "POST", "POST /v1/apps/{app}/redeploy", path, nil, RedeployRequest{DeploymentID: id}))
	}
	if r := rd(""); r.Risky {
		t.Errorf("redeploy of the latest: risky (%s)", r.Summary)
	}
	old := store.Deployment{ID: "dp-old", OrgID: org, App: "galerie", SpecVersion: deps[0].SpecVersion, State: DeployDone,
		Images: newImages, StartedAt: time.Now().Add(-time.Hour), FinishedAt: time.Now().Add(-time.Hour)}
	if err := allApps(f.st, "default").PutDeployment(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	if r := rd("dp-old"); !r.Risky {
		t.Errorf("redeploy of another deployment's images: not risky")
	}
	dry := held(t, "POST", "POST /v1/apps/{app}/redeploy", path, url.Values{"dry_run": {"true"}}, RedeployRequest{DeploymentID: "dp-old"})
	if r := assess(t, f, a, "Redeploy", dry); r.Risky {
		t.Error("a dry-run redeploy is risky")
	}
}

func TestRunRisk(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	acc := putMember(t, f.st, org, "vera", RoleAdmin, false)
	a := agentOf(acc.ID)
	path := map[string]string{"app": "galerie"}
	run := func(req RunRequest) Risk {
		return assess(t, f, a, "StartRun", held(t, "POST", "POST /v1/apps/{app}/runs", path, nil, req))
	}
	req := RunRequest{Service: "api", Command: []string{"sh", "-c", "x"}, Env: map[string]string{"TOKEN": "hunter2"}}

	if r := run(req); !r.Risky {
		t.Error("an argv never run: not risky")
	}
	if err := allApps(f.st, org).RecordCommand(ctx, acc.ID, "galerie", reqKey(req)); err != nil {
		t.Fatal(err)
	}
	r := run(req)
	if r.Risky {
		t.Errorf("a known argv: risky (%s)", r.Summary)
	}
	if !slices.Equal(r.SecretFields, []string{"env.TOKEN"}) {
		t.Errorf("secret fields = %v, want [env.TOKEN]", r.SecretFields)
	}
	// The same argv is a new command when it receives a new secret; the
	// order of the secrets does not matter.
	withSecret := RunRequest{Service: "api", Command: req.Command, Secrets: []string{"DB_PASSWORD"}}
	if !run(withSecret).Risky {
		t.Error("a known argv given a new secret: not risky")
	}
	if err := allApps(f.st, org).RecordCommand(ctx, acc.ID, "galerie", commandKey("api", req.Command, []string{"B", "A"}, nil)); err != nil {
		t.Fatal(err)
	}
	if r := run(RunRequest{Service: "api", Command: req.Command, Secrets: []string{"A", "B"}}); r.Risky {
		t.Errorf("the recorded argv and secret set, in another order: risky (%s)", r.Summary)
	}
	if !run(RunRequest{Service: "api", Command: req.Command, Secrets: []string{"A"}}).Risky {
		t.Error("a subset of the recorded secrets: not risky")
	}
	if !run(RunRequest{Service: "api", Command: []string{"sh", "-c", "x "}}).Risky {
		t.Error("argv with a trailing space is taken as the known one")
	}
	img := req
	img.Image = "evil/image:1"
	if !run(img).Risky {
		t.Error("a run with an image: not risky")
	}
	// Known for the person and the app only.
	if r := assess(t, f, agentOf("someone-else"), "StartRun", held(t, "POST", "POST /v1/apps/{app}/runs", path, nil, req)); !r.Risky {
		t.Error("another person's known command counts")
	}
	if r := assess(t, f, a, "StartRun", held(t, "POST", "POST /v1/apps/{app}/runs", map[string]string{"app": "blog"}, nil, req)); !r.Risky {
		t.Error("another app's known command counts")
	}
	if r := assess(t, f, a, "RunJob", held(t, "POST", "POST /v1/apps/{app}/jobs/{job}/run", map[string]string{"app": "galerie", "job": "j"}, nil, nil)); r.Risky {
		t.Error("RunJob is risky")
	}
}

func TestStartRunRecordsTheCommand(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	acc := putMember(t, f.st, org, "vera", RoleAdmin, false)
	a := Actor{Org: org, Name: "vera", Account: acc.ID, Source: "test", Access: testAccess(org, acc.ID, RoleAdmin, "read", "deploy", "secrets")}
	req := RunRequest{Service: "api", Command: []string{"rake", "db:migrate"}}
	known := func() bool {
		ok, err := allApps(f.st, org).KnownCommand(ctx, acc.ID, "galerie", reqKey(req))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if known() {
		t.Fatal("known before the run")
	}
	// A refused run records nothing.
	bad := RunRequest{Service: "nope", Command: req.Command}
	if _, err := f.srv.Service().StartRun(ctx, a, "galerie", bad); err == nil {
		t.Fatal("run of an unknown service succeeded")
	}
	if known() {
		t.Fatal("a failed run was recorded")
	}
	if _, err := f.srv.Service().StartRun(ctx, a, "galerie", req); err != nil {
		t.Fatal(err)
	}
	if !known() {
		t.Error("a run did not record its command")
	}
}

func TestSettingsRisk(t *testing.T) {
	f := newFixture(t, time.Second)
	a := agentOf("acct")
	save := func(q url.Values, kv map[string]any) Risk {
		vals := map[string]json.RawMessage{}
		for k, v := range kv {
			b, _ := json.Marshal(v)
			vals[k] = b
		}
		return assess(t, f, a, "SaveSettings", held(t, "PUT", "PUT /v1/settings", nil, q, SettingsRequest{Values: vals}))
	}
	for _, k := range []string{"domain", "cloudflare.enabled", "cloudflare.zones", "public.hostname", "ingress.node",
		"listen.plain_http", "backup.targets", "backup.self_target", "agents.max_grant_days", "agents.extra_risky", "registry", "registry.username", "registry.pull_token", "telemetry.images"} {
		if r := save(nil, map[string]any{k: "x"}); !r.Risky {
			t.Errorf("saving %s: not risky", k)
		}
	}
	for _, k := range []string{"ui.checklist.dismissed", "backup.schedule"} {
		if r := save(nil, map[string]any{k: "x"}); r.Risky {
			t.Errorf("saving %s: risky (%s)", k, r.Summary)
		}
	}
	if r := save(nil, map[string]any{"agents.extra_risky": []string{}}); !r.Risky {
		t.Error("emptying agents.extra_risky is not risky")
	}
	if r := save(url.Values{"dry_run": {"true"}}, map[string]any{"domain": "x"}); r.Risky {
		t.Error("a dry run is risky")
	}
	r := save(nil, map[string]any{"registry.pull_token": "tok-123", "registry": "x"})
	if !slices.Equal(r.SecretFields, []string{"values.registry.pull_token"}) {
		t.Errorf("secret fields = %v", r.SecretFields)
	}
	if !r.Risky {
		t.Error("a pull token with the registry host is not risky")
	}
	r = save(nil, map[string]any{"cloudflare.api_token": "tok-123"})
	if !r.Risky || strings.Contains(r.Summary, "tok-123") {
		t.Errorf("cloudflare token: %+v", r)
	}
}

func TestSetSecretAndOthersRisk(t *testing.T) {
	f := deployedGalerie(t)
	acc := putMember(t, f.st, org, "vera", RoleAdmin, false)
	a := agentOf(acc.ID)
	setNamed := func(app, name string) Risk {
		return assess(t, f, a, "SetSecret", held(t, "PUT", "PUT /v1/apps/{app}/secrets/{name}",
			map[string]string{"app": app, "name": name}, nil, ValueRequest{Value: "s3cret"}))
	}
	set := func(app string) Risk { return setNamed(app, "X") }
	if r := set("galerie"); r.Risky || !slices.Equal(r.SecretFields, []string{"value"}) {
		t.Errorf("a first value of a secret nothing names: %+v", r)
	}
	if r := set("_platform"); !r.Risky {
		t.Error("a platform secret is not risky")
	}
	// A new value of a secret the app's spec names, or one it already
	// holds, is held: the secret may be where the app sends the others.
	if r := setNamed("galerie", "SESSION_SECRET"); !r.Risky || !strings.Contains(r.Summary, "SESSION_SECRET") ||
		!slices.Equal(r.SecretFields, []string{"value"}) {
		t.Errorf("a secret the spec names: %+v", r)
	}
	if err := f.vault.Set(context.Background(), allApps(f.st, org), "galerie", "HELD", "old", "owner"); err != nil {
		t.Fatal(err)
	}
	if r := setNamed("galerie", "HELD"); !r.Risky {
		t.Errorf("a secret the app holds: %+v", r)
	}
	for _, m := range []string{"RevealSecret", "CopyOut", "SetBackupSecret", "DeleteOrg", "SetMemberAccess", "RemoveMemberAccess", "RemoveMember",
		"LeaveOrg", "SetDomain", "ResetDomain", "DeleteDNS", "CreateOrg"} {
		if r := assess(t, f, a, m, HeldRequest{}); !r.Risky || r.Summary == "" {
			t.Errorf("%s: %+v, want risky with a summary", m, r)
		}
	}
	for _, m := range []string{"Apps", "SetEnv", "StopRun", "RenameOrg"} {
		if r := assess(t, f, a, m, HeldRequest{}); r.Risky {
			t.Errorf("%s is risky", m)
		}
	}
	imp := func(replace bool) Risk {
		return assess(t, f, a, "Import", held(t, "POST", "POST /v1/apps/{app}/resources/{resource}/import",
			map[string]string{"app": "galerie", "resource": "db"}, nil, ImportRequest{Kind: "postgres", Replace: replace}))
	}
	if imp(false).Risky || !imp(true).Risky {
		t.Error("Import is risky exactly when it replaces")
	}
	// A token is the person's own, or another's.
	mine := putToken(t, f.st, org, acc.ID, kindPersonal, "laptop", []string{"read"}, time.Time{})
	other := putMember(t, f.st, org, "olly", RoleAdmin, false)
	theirs := putToken(t, f.st, org, other.ID, kindPersonal, "theirs", []string{"read"}, time.Time{})
	idOf := func(tok string) string {
		tk, err := f.st.APIToken(context.Background(), hashToken(tok))
		if err != nil {
			t.Fatal(err)
		}
		return tk.ID
	}
	rev := func(id string) Risk {
		return assess(t, f, a, "RevokeToken", held(t, "DELETE", "DELETE /v1/tokens/{id}", map[string]string{"id": id}, nil, nil))
	}
	if rev(idOf(mine)).Risky {
		t.Error("revoking the person's own token is risky")
	}
	if !rev(idOf(theirs)).Risky {
		t.Error("revoking another's token is not risky")
	}
}

func TestExtraRiskyFromOrg(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	a := agentOf("acct")
	job := held(t, "POST", "POST /v1/apps/{app}/jobs/{job}/run", map[string]string{"app": "galerie", "job": "j"}, nil, nil)
	if assess(t, f, a, "RunJob", job).Risky {
		t.Fatal("RunJob risky before the org asks")
	}
	save := func(v any) error {
		b, _ := json.Marshal(v)
		_, err := svc.SaveSettings(ctx, OwnerActor(org, "test"), SettingsRequest{Values: map[string]json.RawMessage{"agents.extra_risky": b}}, false)
		return err
	}
	if err := save([]string{"RunJob", "NoSuchMethod"}); err == nil || !strings.Contains(err.Error(), "NoSuchMethod") {
		t.Fatalf("unknown name saved: %v", err)
	}
	if assess(t, f, a, "RunJob", job).Risky {
		t.Error("a refused save took effect")
	}
	if err := save([]string{"RunJob"}); err != nil {
		t.Fatal(err)
	}
	if r := assess(t, f, a, "RunJob", job); !r.Risky || r.Summary == "" {
		t.Errorf("RunJob after the org asked: %+v", r)
	}
	// Built-in entries stay, whatever the list holds.
	if err := save([]string{}); err != nil {
		t.Fatal(err)
	}
	if assess(t, f, a, "RunJob", job).Risky {
		t.Error("RunJob still risky after the list was emptied")
	}
	if !assess(t, f, a, "RevealSecret", HeldRequest{}).Risky {
		t.Error("a built-in entry was removed")
	}
}

// A summary says what will happen in words and never carries a value of a
// secret field.
func TestSummariesCarryNoValues(t *testing.T) {
	f := runnableGalerie(t)
	acc := putMember(t, f.st, org, "vera", RoleAdmin, false)
	a := agentOf(acc.ID)
	const v = "zx-secret-value-9"
	reqs := map[string]HeldRequest{
		"StartRun": held(t, "POST", "POST /v1/apps/{app}/runs", map[string]string{"app": "galerie"}, nil,
			RunRequest{Service: "api", Image: "x/y:1", Command: []string{"sh"}, Env: map[string]string{"K": v}}),
		"SetSecret":         held(t, "PUT", "PUT /v1/apps/{app}/secrets/{name}", map[string]string{"app": "_platform", "name": "N"}, nil, ValueRequest{Value: v}),
		"SetPlatformSecret": held(t, "PUT", "PUT /v1/platform/secrets/{name}", map[string]string{"name": "TUNNEL_TOKEN"}, nil, ValueRequest{Value: v}),
		"SaveSettings": held(t, "PUT", "PUT /v1/settings", nil, nil,
			SettingsRequest{Values: map[string]json.RawMessage{"cloudflare.api_token": json.RawMessage(`"` + v + `"`)}}),
	}
	for m, req := range reqs {
		r := assess(t, f, a, m, req)
		if !r.Risky || len(r.SecretFields) == 0 {
			t.Errorf("%s: %+v, want risky with secret fields", m, r)
		}
		if strings.Contains(r.Summary, v) || strings.Contains(strings.Join(r.SecretFields, " "), v) {
			t.Errorf("%s: the value reached the risk: %+v", m, r)
		}
	}
	// Every rule's summary, on an empty request, is words.
	for m := range RiskRules {
		if r, err := f.srv.Service().assessRisk(context.Background(), a, m, HeldRequest{}); err == nil && strings.Contains(r.Summary, v) {
			t.Errorf("%s: %q", m, r.Summary)
		}
	}
}

// An agent's request to create an organisation is held for the person's
// approval, and creates nothing until then; the person's own is not.
func TestAgentCreateOrgHeld(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	code, _, body := h.call(t, h.agent.Token, "POST", "/v1/orgs", `{"slug":"acme","name":"Acme"}`, nil)
	if code != 403 || !strings.Contains(body, "approval_required") {
		t.Fatalf("agent create org = %d %s, want held", code, body)
	}
	if _, err := h.st.OrgBySlug(ctx, "acme"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("acme after the agent's held request: %v", err)
	}
	if r := assess(t, h.fixture, agentOf(h.person.ID), "CreateOrg", HeldRequest{}); !r.Risky || r.Summary != "create an organisation" {
		t.Errorf("risk = %+v", r)
	}
	code, _, body = h.call(t, h.own, "POST", "/v1/orgs", `{"slug":"acme","name":"Acme"}`, nil)
	if code != 201 {
		t.Fatalf("person create org = %d %s, want 201", code, body)
	}
	o, err := h.st.OrgBySlug(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if got := bindingsIn(t, h.st, o.ID, h.person.ID); !slices.Equal(got, []string{"owner@org"}) {
		t.Errorf("creator in acme = %v", got)
	}
}
