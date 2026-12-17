package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// hxPost posts form to path the way htmx does (the token in a header).
func (f *uiFixture) hxPost(t *testing.T, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	res := f.postForm(t, f.client, path, f.origin(), form, map[string]string{
		"HX-Request": "true", "X-CSRF-Token": session.CSRFToken(f.cookie)})
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(b)
}

// auditOf lists the audit entries of action.
func (f *uiFixture) auditOf(t *testing.T, action string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, fixtureOrg), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func envValue(t *testing.T, f *secretsFixture, svc, name string) (api.EnvVar, bool) {
	t.Helper()
	env, err := f.svc.Env(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI), "galerie")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range env[svc] {
		if v.Name == name {
			return v, true
		}
	}
	return api.EnvVar{}, false
}

func TestSetEnvFromUI(t *testing.T) {
	f := newSecretsFixture(t)
	res, b := f.hxPost(t, "/apps/galerie/env", url.Values{"service": {"web"}, "name": {"NOTE"}, "value": {"hello"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", res.StatusCode, b)
	}
	if v, ok := envValue(t, f, "web", "NOTE"); !ok || v.Value != "hello" || !v.Overridden {
		t.Fatalf("override = %+v, %v", v, ok)
	}
	for _, want := range []string{"next deploy", `id="env-panel"`, "web.NOTE", `action="/apps/galerie/env/reset"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the answer lacks %q", want)
		}
	}
	es := f.auditOf(t, "env.set")
	if len(es) != 1 || es[0].Source != audit.SourceUI || strings.Contains(es[0].Target, "hello") {
		t.Fatalf("env.set audit = %+v", es)
	}

	// Reset removes it, and the page says so.
	res, b = f.hxPost(t, "/apps/galerie/env/reset", url.Values{"name": {"web.NOTE"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("reset: status %d: %s", res.StatusCode, b)
	}
	if v, _ := envValue(t, f, "web", "NOTE"); v.Overridden {
		t.Error("the override survived a reset")
	}
	if es := f.auditOf(t, "env.reset"); len(es) != 1 || es[0].Source != audit.SourceUI {
		t.Errorf("env.reset audit = %+v", es)
	}
	// A second reset has nothing to remove: a refusal, with its status.
	res, b = f.hxPost(t, "/apps/galerie/env/reset", url.Values{"name": {"web.NOTE"}})
	if res.StatusCode != http.StatusNotFound || res.Header.Get("HX-Retarget") != "#env-notice" || !strings.Contains(b, "banner-err") {
		t.Errorf("reset of nothing: %d %q %s", res.StatusCode, res.Header.Get("HX-Retarget"), b)
	}

	// Without scripts a plain post is redirected back to the page.
	res = f.post(t, "/apps/galerie/env", url.Values{"service": {"web"}, "name": {"NOTE"}, "value": {"plain"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/apps/galerie/env" {
		t.Errorf("plain post: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestSetSecretResponseHasNoValue(t *testing.T) {
	f := newSecretsFixture(t)
	const val = "n3w-s3cret-v4lue-9999"
	res, b := f.hxPost(t, "/apps/galerie/secrets", url.Values{"name": {"SESSION_SECRET"}, "value": {val}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", res.StatusCode, b)
	}
	for _, leak := range []string{val, url.QueryEscape(val)} {
		if strings.Contains(b, leak) {
			t.Error("the answer carries the secret value")
		}
	}
	if !strings.Contains(b, "SESSION_SECRET") || !strings.Contains(b, `id="secrets-panel"`) {
		t.Errorf("the answer lacks the name or the panel: %s", b)
	}
	// The page's form is write-only: a password input, never filled.
	page := getPage(t, f, "/apps/galerie/env")
	if !strings.Contains(page, `type="password"`) || strings.Contains(page, val) {
		t.Error("the secret input is not a password input, or the value is on the page")
	}
	got, err := f.svc.RevealSecret(context.Background(), api.OwnerActor(fixtureOrg, api.SourceUI), "galerie", "SESSION_SECRET")
	if err != nil || got != val {
		t.Errorf("the secret was not stored: %v", err)
	}
	if es := f.auditOf(t, "secret.set"); len(es) == 0 || es[len(es)-1].Source != audit.SourceUI {
		t.Errorf("secret.set audit = %+v", es)
	}
}

// A refused secret or env name is the error banner and stores nothing.
func TestSecretSetRefusesEnvSecretName(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()

	// A secret named like an env variable (not a secret name).
	res, b := f.hxPost(t, "/apps/galerie/secrets", url.Values{"name": {"web.NOTE"}, "value": {"zz-never-stored-1"}})
	if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != "#secrets-notice" {
		t.Fatalf("status %d, retarget %q", res.StatusCode, res.Header.Get("HX-Retarget"))
	}
	for _, want := range []string{"banner-err", "Refused", "web.NOTE"} {
		if !strings.Contains(b, want) {
			t.Errorf("the banner lacks %q: %s", want, b)
		}
	}
	if strings.Contains(b, "zz-never-stored-1") {
		t.Error("the refusal echoes the value")
	}
	if ss, _ := f.svc.ListSecrets(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), "galerie"); len(ss) != 2 {
		t.Errorf("a refused secret was stored: %+v", ss)
	}

	// An env override named like a secret of the service.
	res, b = f.hxPost(t, "/apps/galerie/env", url.Values{"service": {"api"}, "name": {"SESSION_SECRET"}, "value": {"x"}})
	if res.StatusCode != http.StatusBadRequest || res.Header.Get("HX-Retarget") != "#env-notice" || !strings.Contains(b, "banner-err") {
		t.Fatalf("env: %d %q %s", res.StatusCode, res.Header.Get("HX-Retarget"), b)
	}
	if _, ok := envValue(t, f, "api", "SESSION_SECRET"); ok {
		if v, _ := envValue(t, f, "api", "SESSION_SECRET"); v.Overridden {
			t.Error("a refused override was stored")
		}
	}
	if n := len(f.auditOf(t, "env.set")); n != 0 {
		t.Errorf("env.set audited %d times for a refusal", n)
	}

	// Without scripts the page itself answers with the banner.
	res = f.post(t, "/apps/galerie/secrets", url.Values{"name": {"bad name"}, "value": {"v"}})
	pb, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(pb), "banner-err") || !strings.Contains(string(pb), "<html") {
		t.Errorf("plain refusal: %d", res.StatusCode)
	}
}

func TestBackupNowQueues(t *testing.T) {
	f := newSecretsFixture(t)
	res, b := f.hxPost(t, "/apps/galerie/backups/run", url.Values{"resource": {"db"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "queued") || !strings.Contains(b, `id="backups-panel"`) {
		t.Fatalf("run: %d %s", res.StatusCode, b)
	}
	res, b = f.hxPost(t, "/apps/galerie/backups/check", url.Values{"resource": {"db"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "queued") {
		t.Fatalf("check: %d %s", res.StatusCode, b)
	}
	es := f.auditOf(t, "backup.request")
	if len(es) != 2 || es[0].Source != audit.SourceUI || es[0].Target != "galerie/db" {
		t.Fatalf("backup.request audit = %+v", es)
	}
	kinds := []any{es[0].Data["kind"], es[1].Data["kind"]}
	if kinds[0] != "backup" || kinds[1] != "check" {
		t.Errorf("kinds = %v", kinds)
	}
	// A resource with no job is refused.
	res, b = f.hxPost(t, "/apps/galerie/backups/run", url.Values{"resource": {"nope"}})
	if res.StatusCode != http.StatusNotFound || res.Header.Get("HX-Retarget") != "#backups-notice" || !strings.Contains(b, "banner-err") {
		t.Errorf("unknown resource: %d %q", res.StatusCode, res.Header.Get("HX-Retarget"))
	}
}

// secondDeployment deploys galerie again with other images and returns the
// first deployment's id.
func secondDeployment(t *testing.T, f *secretsFixture) string {
	t.Helper()
	ctx := context.Background()
	ds, err := f.svc.Deployments(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", 1)
	if err != nil {
		t.Fatal(err)
	}
	first := ds[0].ID
	dep, err := allApps(f.st, fixtureOrg).Deployment(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	dep.State = api.DeployDone
	if err := allApps(f.st, "default").PutDeployment(ctx, dep); err != nil {
		t.Fatal(err)
	}
	spec := specOf(t, f)
	_, err = f.svc.Deploy(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), "galerie", api.DeployRequest{Spec: spec, Images: map[string]string{
		"api": "ghcr.io/x/galerie-api@sha256:a2", "web": "ghcr.io/x/galerie-web@sha256:b2", "caddy": "ghcr.io/x/galerie-caddy@sha256:c2"}})
	if err != nil {
		t.Fatal(err)
	}
	ds, err = f.svc.Deployments(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", 1)
	if err != nil {
		t.Fatal(err)
	}
	dep, err = allApps(f.st, fixtureOrg).Deployment(ctx, ds[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	dep.State = api.DeployDone
	if err := allApps(f.st, "default").PutDeployment(ctx, dep); err != nil {
		t.Fatal(err)
	}
	return first
}

func specOf(t *testing.T, f *secretsFixture) string {
	t.Helper()
	raw, _, err := allApps(f.st, fixtureOrg).LatestSpec(context.Background(), "galerie")
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestRedeployPreviewListsChanges(t *testing.T) {
	f := newSecretsFixture(t)
	first := secondDeployment(t, f)
	ctx := context.Background()
	deps := func() int {
		ds, err := f.svc.Deployments(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", 100)
		if err != nil {
			t.Fatal(err)
		}
		return len(ds)
	}
	before, auditBefore := deps(), f.auditCount(t)
	res, b := f.hxPost(t, "/apps/galerie/redeploy/preview", url.Values{"deployment_id": {first}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", res.StatusCode, b)
	}
	for _, want := range []string{"<dialog", "galerie-api@sha256:a2", "galerie-api@sha256:aaa", "galerie-web@sha256:bbb",
		"follow the current spec", `action="/apps/galerie/redeploy"`, `name="deployment_id" value="` + first + `"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the preview lacks %q", want)
		}
	}
	if strings.Index(b, "galerie-api@sha256:aaa") > strings.Index(b, `action="/apps/galerie/redeploy"`) {
		t.Error("the changes come after the confirm button")
	}
	if got := deps(); got != before {
		t.Errorf("a preview changed the deployments: %d, was %d", got, before)
	}
	if got := f.auditCount(t); got != auditBefore {
		t.Errorf("a preview wrote %d audit entries", got-auditBefore)
	}
	// "Redeploy latest" pins what it previewed: the confirmation names the
	// latest deployment, not "".
	ds, _ := f.svc.Deployments(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", 1)
	_, lb := f.hxPost(t, "/apps/galerie/redeploy/preview", url.Values{})
	if !strings.Contains(lb, "name=\"deployment_id\" value=\""+ds[0].ID+"\"") {
		t.Errorf("the latest preview does not pin the deployment %s", ds[0].ID)
	}
	// A deployment of another app is not found.
	res, b = f.hxPost(t, "/apps/galerie/redeploy/preview", url.Values{"deployment_id": {"d-nope"}})
	if res.StatusCode != http.StatusNotFound || res.Header.Get("HX-Retarget") != "#deployments-notice" {
		t.Errorf("unknown deployment: %d %q", res.StatusCode, res.Header.Get("HX-Retarget"))
	}
}

func TestRedeployFromUI(t *testing.T) {
	f := newSecretsFixture(t)
	first := secondDeployment(t, f)
	res, b := f.hxPost(t, "/apps/galerie/redeploy", url.Values{"deployment_id": {first}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", res.StatusCode, b)
	}
	ds, err := f.svc.Deployments(context.Background(), api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", 1)
	if err != nil {
		t.Fatal(err)
	}
	dep, err := allApps(f.st, fixtureOrg).Deployment(context.Background(), ds[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if dep.ID == first || dep.Images["api"] != "ghcr.io/x/galerie-api@sha256:aaa" {
		t.Fatalf("the new deployment %s has images %v", dep.ID, dep.Images)
	}
	// The answer re-renders the timeline section so it follows the new
	// deployment: connected to the event stream, the new row on top.
	for _, want := range []string{`id="deployments-panel"`, `sse-connect="/apps/galerie/events"`, `sse-close="finished"`, dep.ID} {
		if !strings.Contains(b, want) {
			t.Errorf("the answer lacks %q", want)
		}
	}
	if es := f.auditOf(t, "deploy.start"); len(es) == 0 || es[len(es)-1].Source != audit.SourceUI {
		t.Errorf("deploy.start audit = %+v", es)
	}
	// Redeploying the latest needs no id.
	res, b = f.hxPost(t, "/apps/galerie/redeploy", url.Values{})
	if res.StatusCode != http.StatusOK {
		t.Errorf("latest: %d %s", res.StatusCode, b)
	}
}

// A conflict (the app changed since the preview) is the error banner
// that asks to retry.
func TestRedeployConflictAsksToRetry(t *testing.T) {
	plan := &api.ServiceError{Kind: api.KindConflict, Code: api.CodePlanChanged, Message: "the app changed since the redeploy was planned; try again"}
	n := appNotice(secDeployments, plan)
	if !n.Error || n.Word != "Refused" || !strings.Contains(n.Message, "Preview again") || strings.Contains(n.Message, "try again") {
		t.Errorf("plan conflict notice = %+v", n)
	}
	// Any other conflict shows the service's message as it is.
	other := &api.ServiceError{Kind: api.KindConflict, Message: "telemetry is off"}
	for _, sec := range []string{secDeployments, secBackups} {
		if n := appNotice(sec, other); n.Message != "telemetry is off" {
			t.Errorf("%s: other conflict notice = %q", sec, n.Message)
		}
	}
	if n := appNotice(secEnv, plan); n.Message != plan.Message {
		t.Errorf("a plan-conflict message outside a redeploy was rewritten: %q", n.Message)
	}
}

// Every action refuses without the CSRF token and changes nothing.
func TestActionsNeedCSRF(t *testing.T) {
	f := newSecretsFixture(t)
	before := f.auditCount(t)
	routes := 0
	defer func() {
		if routes != 21 {
			t.Errorf("covered %d app action routes, want 21", routes)
		}
	}()
	for _, row := range parity {
		if !strings.Contains(row.UIRoute, "/apps/{app}/") {
			continue
		}
		routes++
		_, pattern, _ := strings.Cut(row.UIRoute, " ")
		res := f.postForm(t, f.client, samplePath(pattern), f.origin(), parityForm[row.UIRoute], nil)
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("%s without the token: %d, want 403", row.UIRoute, res.StatusCode)
		}
	}
	if got := f.auditCount(t); got != before {
		t.Errorf("%d audit entries written without a token", got-before)
	}
}

// A variable an agent set that no person has seen is marked on the Env
// page, with a button that confirms it.
func TestEnvUnseenConfirmedFromUI(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	if err := allApps(f.st, fixtureOrg).PutOverride(ctx, "galerie", "web.env.NOTE", "https://x.example.net", "vera"); err != nil {
		t.Fatal(err)
	}
	// As the agent's unapproved env set leaves it.
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: fixtureOrg, Actor: "vera", Action: "env.set", Target: "galerie/web.NOTE", App: "galerie",
		Data: map[string]any{"app": "galerie", "service": "web", "name": "NOTE", "env_unseen_add": []string{"ov:web.NOTE"}}}); err != nil {
		t.Fatal(err)
	}
	if v, _ := envValue(t, f, "web", "NOTE"); !v.Unseen {
		t.Fatalf("not marked: %+v", v)
	}
	page := f.get(t, f.client, "/apps/galerie/env", nil)
	b, _ := io.ReadAll(page.Body)
	for _, want := range []string{`data-env-unseen="web.NOTE"`, `action="/apps/galerie/env/confirm"`, `id="env-confirm-web.NOTE"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	sum := sha256.Sum256([]byte("https://x.example.net"))
	if !strings.Contains(string(b), hex.EncodeToString(sum[:])) {
		t.Error("the page does not carry the hash of the value it shows")
	}
	// A value other than the one shown is not confirmed.
	if res, body := f.hxPost(t, "/apps/galerie/env/confirm", url.Values{"name": {"web.NOTE"}, "sha256": {"00"}}); res.StatusCode != http.StatusConflict {
		t.Errorf("confirm of another value: %d %s", res.StatusCode, body)
	}
	res, body := f.hxPost(t, "/apps/galerie/env/confirm", url.Values{"name": {"web.NOTE"}, "sha256": {hex.EncodeToString(sum[:])}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("confirm: %d %s", res.StatusCode, body)
	}
	if v, _ := envValue(t, f, "web", "NOTE"); v.Unseen {
		t.Error("still marked after confirming")
	}
	if es := f.auditOf(t, "env.confirm"); len(es) != 1 || es[0].Source != audit.SourceUI {
		t.Errorf("env.confirm audit = %+v", es)
	}
}
