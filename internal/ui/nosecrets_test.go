package ui

import (
	"bufio"
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// sweepRunID is the run the secrets fixture stores, for the run page's sample.
const sweepRunID = "rn-00000000000000f0"

// sweepRuleID is the CI trust rule the sweep stores (ciSweepState).
const sweepRuleID = "cr-00000000000000f0"

// ciSweepState stores a CI trust rule on galerie, the CI deploy that made
// galerie's deployment and a CI deploy held for approval, each with a
// follow handle: none of the handles is ever served.
func ciSweepState(t *testing.T, f *secretsFixture) {
	t.Helper()
	ctx := context.Background()
	rule := putCIRule(t, f.uiFixture, store.CIRule{ID: sweepRuleID, Name: "sweep-shop", Repository: "acme/shop", RepositoryID: "101", OwnerID: "201",
		Refs: []string{"refs/heads/main"}, Workflow: ".github/workflows/sheerglass.yml", AppIDs: []string{uiAppID(t, f.uiFixture, "galerie")}})
	ds, err := f.svc.Deployments(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), "galerie", 1)
	if err != nil || len(ds) != 1 {
		t.Fatalf("galerie's deployment: %v", err)
	}
	galerie := uiAppID(t, f.uiFixture, "galerie")
	f.secretValues["follow handle"] = "sgf_sweep-started-handle-0001"
	f.secretValues["held follow handle"] = "sgf_sweep-held-handle-0002"
	putCIDeploy(t, f.uiFixture, store.CIDeploy{ID: "cd-sweep-1", AppID: galerie, App: "galerie", RuleID: rule.ID, RuleName: rule.Name,
		State: store.CIStarted, DeploymentID: ds[0].ID, Provenance: ciProvenanceJSON(t, rule.Name, "2")}, f.secretValues["follow handle"])
	now := time.Now().UTC()
	if err := allApps(f.st, fixtureOrg).PutHold(ctx, store.ApprovalHold{ID: "h-ci-sweep", OrgID: fixtureOrg, Method: "DeployFromCI",
		Pattern: "POST /v1/ci/deploy", Summary: "deploy galerie from CI with a changed spec", RequestHash: "hash-ci-sweep", AppID: galerie,
		MaskedRequest: json.RawMessage(`{"method":"POST","pattern":"POST /v1/ci/deploy","path":{"app":"galerie"},"query":{},"body":{"app":"galerie"}}`),
		State:         "pending", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute), CIRule: rule.ID + ":1", CISHA: ciSHA}); err != nil {
		t.Fatal(err)
	}
	putCIDeploy(t, f.uiFixture, store.CIDeploy{ID: "cd-sweep-2", AppID: galerie, App: "galerie", RuleID: rule.ID, RuleName: rule.Name,
		State: store.CIHeld, HoldID: "h-ci-sweep", Provenance: ciProvenanceJSON(t, rule.Name, "1")}, f.secretValues["held follow handle"])
}

// readRoutes lists every GET route of the UI with a sample path, for the
// no-secrets sweep. A task that adds a GET route adds its entry;
// TestNoSecretsInPages fails without it.
var readRoutes = map[string]string{
	"GET /{$}":                     "/",
	"GET /events/overview":         "/events/overview",
	"GET /apps":                    "/apps",
	"GET /apps/{app}":              "/apps/galerie",
	"GET /apps/{app}/deployments":  "/apps/galerie/deployments",
	"GET /apps/{app}/domains":      "/apps/galerie/domains",
	"GET /apps/{app}/env":          "/apps/galerie/env",
	"GET /apps/{app}/resources":    "/apps/galerie/resources",
	"GET /apps/{app}/backups":      "/apps/galerie/backups",
	"GET /apps/{app}/logs":         "/apps/galerie/logs?service=api",
	"GET /apps/{app}/settings":     "/apps/galerie/settings",
	"GET /apps/{app}/audit":        "/apps/galerie/audit",
	"GET /apps/{app}/runs":         "/apps/galerie/runs",
	"GET /apps/{app}/runs/{id}":    "/apps/galerie/runs/" + sweepRunID,
	"GET /apps/{app}/events":       "/apps/galerie/events",
	"GET /apps/{app}/logs/stream":  "/apps/galerie/logs/stream?service=api&since=1h",
	"GET /apps/{app}/metrics.json": "/apps/galerie/metrics.json?range=1h",
	"GET /apps/{app}/move":         "/apps/galerie/move",
	"GET /audit":                   "/audit",
	"GET /logs":                    "/logs",
	"GET /logs/stream":             "/logs/stream?app=galerie&since=1h",
	"GET /logs/metrics.json":       "/logs/metrics.json?app=galerie&range=1h",
	"GET /sign-in":                 "/sign-in",
	"GET /secrets":                 "/secrets",
	"GET /nodes":                   "/nodes",
	"GET /backups":                 "/backups",
	"GET /dns":                     "/dns",
	"GET /settings":                "/settings",
	"GET /settings/updates":        "/settings/updates",
	"GET /settings/updates/status": "/settings/updates/status",
	"GET /settings/{group}":        "/settings/cloudflare",
	"GET /members":                 "/members",
	"GET /tokens":                  "/tokens",
	"GET /approvals":               "/approvals",
	"GET /ci":                      "/ci",
	"GET /ci/rules/{id}/workflow":  "/ci/rules/" + sweepRuleID + "/workflow",
	"GET /account":                 "/account",
	"GET /invite":                  "/invite",
	"GET /invite/{code}":           "/invite/sample-invite-code",
	"GET /enrol":                   "/enrol",
	"GET /platform":                "/platform",
	"GET /platform/orgs":           "/platform/orgs",
	"GET /platform/orgs/{slug}":    "/platform/orgs/" + fixtureOrg,
	"GET /platform/accounts":       "/platform/accounts",
	"GET /platform/audit":          "/platform/audit",
	"GET /platform/nodes":          "/platform/nodes",
	"GET /platform/hosts":          "/platform/hosts",
}

// moreReadPaths are further samples of routes in readRoutes that the sweep
// also reads: every settings group, since each shows different values.
var moreReadPaths = map[string][]string{
	"GET /apps/{app}/move":  {"/apps/galerie/move?to=nosuch&name=perline"},
	"GET /settings/{group}": {"/settings/general", "/settings/ingress", "/settings/backups", "/settings/telemetry", "/settings/sizes"},
}

// sseDeadline bounds the wait for a stream's first event once the stream
// answered. The answer itself is waited for up to testwait's ceiling.
const sseDeadline = 2 * time.Second

// secretsFixture is a UI over a service with settings and the real
// PostgreSQL driver, with galerie deployed and a secret of every kind
// stored.
type secretsFixture struct {
	*uiFixture
	secretValues map[string]string // what it is -> the value that must never be served
	node         *api.Client       // the registered node "box", as its agent
	nodeID       string
}

func newSecretsFixture(t *testing.T) *secretsFixture { return newSecretsFixtureUI(t, nil) }

// newSecretsFixtureUI is newSecretsFixture with uiOpt adjusting the UI's
// options.
func newSecretsFixtureUI(t *testing.T, uiOpt func(o *Options)) *secretsFixture {
	t.Helper()
	return newSecretsFixtureWith(t, uiOpt, nil, nil)
}

// newSecretsFixtureWith is newSecretsFixtureUI over the Cloudflare client
// cf (none when nil), with the settings pre saved before galerie deploys.
func newSecretsFixtureWith(t *testing.T, uiOpt func(o *Options), cf ingress.Cloudflare, pre map[string]any) *secretsFixture {
	t.Helper()
	return newSecretsFixtureSnap(t, uiOpt, cf, pre, nil)
}

// newSecretsFixtureSnap is newSecretsFixtureWith with snap adjusting the
// organisation's settings once the fixture is made: for a state a save
// would refuse in a test (the public entry on, which needs a public
// listener). A later save of a setting undoes it.
func newSecretsFixtureSnap(t *testing.T, uiOpt func(o *Options), cf ingress.Cloudflare, pre map[string]any, snap func(*settings.Snapshot)) *secretsFixture {
	t.Helper()
	ctx := context.Background()
	var vault *secrets.Vault
	var holder *settings.Holder
	f := newUIFixtureUI(t, func(o *api.Options) {
		vault = o.Vault
		ss := settings.NewStore(o.Vault, o.Audit)
		o.Settings = settings.NewHolder(fixtureOrg, settingsLoad(ss, o.Store))
		holder = o.Settings
		o.SettingsStore = ss
		o.Data = postgres.New(o.Vault.Orgs(func(org string) *store.Scoped { return allApps(o.Store, org) }), postgres.Options{})
		if cf != nil {
			o.Cloudflare = cf
		}
	}, uiOpt)
	a := api.OwnerActor(fixtureOrg, api.SourceUI)
	save := func(key string, v any) {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.SaveSettings(ctx, a, api.SettingsRequest{Values: map[string]json.RawMessage{key: b}}, false); err != nil {
			t.Fatalf("save %s: %v", key, err)
		}
	}

	// A node, and the settings a deploy needs.
	join, err := api.CreateJoinToken(ctx, f.st, f.log, fixtureOrg, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := api.NewClient(f.hs.URL, "").Register(ctx, join, api.NodeInfo{
		Name: "box", Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 4, MemoryMB: 8192,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	save("domain", "example.com")
	save("registry", "ghcr.io/example")
	save("ingress.node", "box")
	for _, k := range slices.Sorted(maps.Keys(pre)) {
		save(k, pre[k])
	}

	s := &secretsFixture{uiFixture: f, node: api.NewClient(f.hs.URL, reg.NodeToken), nodeID: reg.NodeID, secretValues: map[string]string{
		"app secret":      "app-s3cret-v4lue-0001",
		"backup password": "b4ckup-p4ssword-0002",
		"cloudflare":      "cf-t0ken-v4lue-0003",
		// A restic rest-server repository URL may carry its password; the
		// settings store keeps it, every page shows it masked.
		"backup repo url password": "r3po-url-p4ss-0004",
		"node token":               reg.NodeToken,
		"owner token":              f.owner,
	}}
	save("cloudflare.api_token", s.secretValues["cloudflare"])
	save("backup.targets", []config.TargetConf{
		{Name: "b2", Repo: "s3:https://s3.example.com/bucket", PasswordSecret: "B2_RESTIC_PASSWORD", Offbox: true},
		{Name: "rest", Repo: "rest:https://backup:" + s.secretValues["backup repo url password"] + "@rest.example.test/repo",
			PasswordSecret: "REST_RESTIC_PASSWORD", Offbox: true},
	})
	if err := f.svc.SetSecret(ctx, a, backup.PlatformApp, "B2_RESTIC_PASSWORD", s.secretValues["backup password"]); err != nil {
		t.Fatal(err)
	}
	if got, err := vault.Resolve(ctx, allApps(f.st, fixtureOrg), backup.PlatformApp, "CLOUDFLARE_API_TOKEN"); err != nil || got != s.secretValues["cloudflare"] {
		t.Fatalf("_platform/CLOUDFLARE_API_TOKEN was not seeded: %v", err)
	}
	if err := f.svc.SetSecret(ctx, a, "galerie", "SESSION_SECRET", s.secretValues["app secret"]); err != nil {
		t.Fatal(err)
	}

	// Deploy galerie: the PostgreSQL driver generates the db password.
	spec, err := os.ReadFile("../spec/testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	images := map[string]string{
		"api":   "ghcr.io/x/galerie-api@sha256:aaa",
		"web":   "ghcr.io/x/galerie-web@sha256:bbb",
		"caddy": "ghcr.io/x/galerie-caddy@sha256:ccc",
	}
	if _, err := f.svc.Deploy(ctx, a, "galerie", api.DeployRequest{Spec: string(spec), Images: images}); err != nil {
		t.Fatalf("deploy galerie: %v", err)
	}
	pw, err := f.svc.RevealSecret(ctx, a, "galerie", "DB_PASSWORD")
	if err != nil || pw == "" {
		t.Fatalf("the generated db password: %q, %v", pw, err)
	}
	s.secretValues["database password"] = pw
	// A finished run whose record names a secret, for the sweeps of the run page.
	now := time.Now()
	if err := allApps(f.st, fixtureOrg).InsertRun(ctx, store.Run{Org: fixtureOrg, ID: sweepRunID, App: "galerie", Service: "api", Trigger: store.TriggerManual,
		Actor: "owner", NodeID: "n1", Image: "img", Command: []string{"rake", "x"}, EnvNames: []string{"MODE"}, SecretNames: []string{"SESSION_SECRET"},
		Timeout: time.Hour, State: store.RunSucceeded, CreatedAt: now, FetchedAt: now, StartedAt: now, FinishedAt: now}); err != nil {
		t.Fatal(err)
	}
	f.signIn(t)
	// What the sign-in rests on is never served either.
	s.secretValues["account password"] = uiPassword
	s.secretValues["authenticator secret"] = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(f.dana.Secret)
	if snap != nil {
		cur, err := holder.For(ctx, fixtureOrg)
		if err != nil {
			t.Fatal(err)
		}
		c := *cur
		snap(&c)
		holder.Set(fixtureOrg, &c)
	}
	return s
}

// served is one response, as far as the sweep read it.
type served struct {
	status int
	header http.Header
	body   string
}

// fetch sends req and reads its body; an event stream is read to its first
// event only, within sseDeadline, so a stream that never sends one cannot
// hang the sweep.
func fetch(t *testing.T, c *http.Client, req *http.Request) served {
	t.Helper()
	ctx, cancel := context.WithTimeout(req.Context(), testwait.Ceiling)
	defer cancel()
	res, err := c.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
	}
	defer res.Body.Close()
	s := served{status: res.StatusCode, header: res.Header}
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		defer time.AfterFunc(sseDeadline, cancel).Stop()
		var sb strings.Builder
		sc := bufio.NewScanner(res.Body)
		for sc.Scan() {
			line := sc.Text()
			sb.WriteString(line + "\n")
			if line == "" && sb.Len() > 1 {
				break // the first event is complete
			}
		}
		s.body = sb.String()
		return s
	}
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("%s %s: reading the body: %v", req.Method, req.URL.Path, err)
	}
	s.body = string(b)
	return s
}

// leaks names the secrets (by kind, never value) that appear in s.
func (f *secretsFixture) leaks(s served) []string {
	var out []string
	check := func(kind, value string) {
		if value == "" {
			return
		}
		if strings.Contains(s.body, value) {
			out = append(out, kind+" in the body")
		}
		for k, vs := range s.header {
			for _, v := range vs {
				if strings.Contains(v, value) {
					out = append(out, kind+" in header "+k)
				}
			}
		}
	}
	for kind, v := range f.secretValues {
		check(kind, v)
		// A secret may reach a page URL-encoded or JSON-escaped.
		if e := url.QueryEscape(v); e != v {
			check(kind+" (URL-escaped)", e)
		}
		if e := html.EscapeString(v); e != v {
			check(kind+" (HTML-escaped)", e)
		}
		if b, err := json.Marshal(v); err == nil {
			if e := string(b[1 : len(b)-1]); e != v {
				check(kind+" (JSON-escaped)", e)
			}
		}
	}
	check("session cookie", f.cookie)
	return out
}

// No secret value ever appears in a page, fragment, header or event.
func TestNoSecretsInPages(t *testing.T) {
	f := newSecretsFixture(t)
	ciSweepState(t, f)

	// Every GET route has a sample, and every sample is a route.
	have := map[string]bool{}
	for _, r := range f.ui.Routes() {
		key := routeKey(r)
		have[key] = true
		if r.Method == http.MethodGet {
			_, exempt := readRouteExempt[key]
			if _, ok := readRoutes[key]; !ok && !exempt {
				t.Errorf("%s has no readRoutes entry, so the no-secrets sweep does not cover it", key)
			}
		}
	}
	for key := range readRoutes {
		if !have[key] {
			t.Errorf("readRoutes has %s, which is not a UI route", key)
		}
	}
	anon := newClient(t)
	sweep := func(label string) {
		type sample struct{ key, path string }
		var samples []sample
		for key, path := range readRoutes {
			samples = append(samples, sample{key, path})
			for _, p := range moreReadPaths[key] {
				samples = append(samples, sample{key, p})
			}
		}
		for _, sm := range samples {
			key, path := sm.key, sm.path
			for _, hx := range []bool{false, true} {
				for name, c := range map[string]*http.Client{"signed in": f.client, "signed out": anon} {
					req, err := http.NewRequest(http.MethodGet, f.hs.URL+path, nil)
					if err != nil {
						t.Fatal(err)
					}
					if hx {
						req.Header.Set("HX-Request", "true")
					}
					s := fetch(t, c, req)
					for _, l := range f.leaks(s) {
						t.Errorf("%s (%s, htmx %v, %s): %s", key, label, hx, name, l)
					}
				}
			}
		}
	}
	sweep("telemetry off")

	// Every parity route, with valid input and with input it refuses (a
	// secret typed in), each as a plain form post and as htmx sends it: the
	// htmx answers are the fragments (panels, notices) a plain post's 303
	// never shows.
	refusals := parityRefusals(f)
	for _, row := range parity {
		_, pattern, _ := strings.Cut(row.UIRoute, " ")
		for _, variant := range []string{"valid", "refused"} {
			path, form := samplePath(pattern), url.Values{}
			if variant == "valid" {
				for k, v := range parityForm[row.UIRoute] {
					form[k] = v
				}
			} else {
				r, ok := refusals[row.UIRoute]
				if !ok {
					t.Errorf("%s has no parityRefusals entry", row.UIRoute)
					continue
				}
				if r.none != "" {
					continue
				}
				if r.path != "" {
					path = r.path
				}
				for k, v := range r.form {
					form[k] = v
				}
			}
			for _, hx := range []bool{false, true} {
				var hdr map[string]string
				if hx {
					hdr = map[string]string{"HX-Request": "true", "X-CSRF-Token": f.csrf()}
				}
				sent := url.Values{"csrf": {f.csrf()}}
				for k, v := range form {
					sent[k] = v
				}
				if fn, ok := parityDynamic[row.UIRoute]; ok && variant == "valid" {
					for k, v := range fn(f) {
						sent[k] = v
					}
				}
				res := f.postForm(t, f.client, path, f.origin(), sent, hdr)
				s := served{status: res.StatusCode, header: res.Header}
				b, _ := io.ReadAll(res.Body)
				s.body = string(b)
				if what, ok := shownOnce[row.UIRoute]; ok && variant == "valid" {
					s = f.learnShownOnce(t, row.UIRoute, what, s)
				}
				if variant == "refused" && s.status < 400 {
					t.Errorf("%s (refused, htmx %v): status %d, want a refusal", row.UIRoute, hx, s.status)
				}
				for _, l := range f.leaks(s) {
					t.Errorf("%s (%s, htmx %v): %s", row.UIRoute, variant, hx, l)
				}
			}
		}
	}

	// With telemetry on the log and metrics routes answer real content.
	saveSettings(t, f, fakeTelemetry(t, []string{"started", "request served"}))
	sweep("telemetry on")
}

// The sweep sees a secret where one is: the checker is not blind.
func TestNoSecretsCheckerSeesLeaks(t *testing.T) {
	f := &secretsFixture{uiFixture: &uiFixture{cookie: "sess-cookie-value"}, secretValues: map[string]string{"app secret": "abc-secret-123"}}
	if got := f.leaks(served{body: "x abc-secret-123 y", header: http.Header{}}); len(got) != 1 {
		t.Errorf("leak in a body: %v", got)
	}
	if got := f.leaks(served{header: http.Header{"X-Y": {"sess-cookie-value"}}}); len(got) != 1 {
		t.Errorf("leak in a header: %v", got)
	}
	if got := f.leaks(served{body: "clean", header: http.Header{}}); len(got) != 0 {
		t.Errorf("clean page: %v", got)
	}
}

// refusal is a post a parity route refuses: path ("" for the route's
// sample path) and form; or none, why the route has no input to refuse.
type refusal struct {
	path string
	form url.Values
	none string
}

// parityRefusals are, per parity route, input the service refuses, with a
// secret value typed where a slip could put one; the refusal must not echo
// it. Every parity route has an entry.
func parityRefusals(f *secretsFixture) map[string]refusal {
	app := f.secretValues["app secret"]
	cf := f.secretValues["cloudflare"]
	return map[string]refusal{
		"POST /checklist/{item}/dismiss": {path: "/checklist/no-such-item/dismiss"},
		"POST /checklist/{item}/restore": {path: "/checklist/no-such-item/restore"},
		"POST /settings/{group}/preview": {path: "/settings/cloudflare/preview",
			form: url.Values{"v.cloudflare.api_token": {cf}, "v.cloudflare.account_id": {"not an id!"}}},
		"POST /settings/{group}": {path: "/settings/cloudflare",
			form: url.Values{"v.cloudflare.api_token": {cf}, "v.cloudflare.account_id": {"not an id!"}}},
		"POST /settings/updates":            {form: url.Values{"version": {"not-a-version"}}},
		"POST /apps/{app}/env":              {form: url.Values{"service": {"web"}, "name": {"bad name!"}, "value": {app}}},
		"POST /apps/{app}/env/reset":        {form: url.Values{"name": {"web.NO_SUCH_VAR"}}},
		"POST /apps/{app}/secrets":          {form: url.Values{"name": {"bad name!"}, "value": {app}}},
		"POST /secrets/{app}":               {form: url.Values{"name": {"bad name!"}, "value": {app}}},
		"POST /nodes/join-token":            {form: url.Values{"replace": {"no-such-node"}}},
		"POST /apps/{app}/backups/run":      {form: url.Values{"resource": {"nosuch"}}},
		"POST /apps/{app}/backups/check":    {form: url.Values{"resource": {"nosuch"}}},
		"POST /backups/run":                 {form: url.Values{"app": {"galerie"}, "resource": {"nosuch"}}},
		"POST /backups/check":               {form: url.Values{"app": {"galerie"}, "resource": {"nosuch"}}},
		"POST /backups/secrets":             {form: url.Values{"name": {"bad name!"}, "value": {app}}},
		"POST /apps/{app}/redeploy/preview": {form: url.Values{"deployment_id": {"no-such-deployment"}}},
		"POST /apps/{app}/redeploy":         {form: url.Values{"deployment_id": {"no-such-deployment"}}},
		"POST /dns/delete":                  {form: url.Values{"zone": {"no-such-zone"}, "id": {cf}, "confirm": {"yes"}}},
		// A host is not a secret, so none is typed in: an unknown service.
		"POST /apps/{app}/domains/preview": {form: url.Values{"service": {"nosuch"}, "host": {"x.example.com"}}},
		"POST /apps/{app}/domains":         {form: url.Values{"service": {"nosuch"}, "host": {"x.example.com"}, "confirm": {"yes"}}},
		"POST /apps/{app}/domains/reset":   {form: url.Values{"service": {"nosuch"}, "confirm": {"yes"}}},
		"POST /apps/{app}/jobs/{job}/run":  {path: "/apps/galerie/jobs/nosuch/run", form: url.Values{"confirm": {"yes"}}},
		"POST /apps/{app}/runs/{id}/stop":  {path: "/apps/galerie/runs/rn-0000000000000000/stop", form: url.Values{"confirm": {"yes"}}},
		// A confirmed deploy the service refuses (a spec of another app; a
		// name that is no app name).
		"POST /apps/{app}/deploy": {form: deployConfirmed(f, "/apps/galerie/deploy",
			"name: galerie\nservices:\n  web:\n    image: nginx:1.27\n    size: enormous\n", "")}, // no such size
		"POST /deploy": {form: deployConfirmed(f, "/deploy", "name: Not A Name!\nservices:\n  web:\n    image: nginx:1.27\n", "")},
		// A secret typed as an environment value: an unknown service is
		// refused, and the value is not echoed.
		"POST /apps/{app}/runs": {form: url.Values{"service": {"nosuch"}, "command": {"true"}, "env": {"TOKEN=" + app}}},
		"POST /apps/{app}/resources/{resource}/import": {path: "/apps/galerie/resources/nosuch/import",
			form: url.Values{"source": {"backup"}, "from_backup": {"local"}, "confirm": {"yes"}}},
		"POST /apps/{app}/volumes/{volume}/copy": {path: "/apps/galerie/volumes/media/copy", form: url.Values{"path": {"../etc"}}},
		// An app's name is not a secret (a refusal may quote it), so none is
		// typed in: a name that is no app name, an unknown organisation.
		"POST /apps/{app}/rename":               {form: url.Values{"name": {"Not A Name!"}}},
		"POST /apps/{app}/move":                 {form: url.Values{"to": {"nosuch"}, "plan": {"sha256:x"}, "understand": {"yes"}}},
		"POST /recovery-key/confirm":            {none: "it takes no input, and confirming again succeeds"},
		"POST /members/{account}/access":        {form: url.Values{"role": {"emperor"}}},
		"POST /members/{account}/access/remove": {form: url.Values{"confirm": {"yes"}, "app": {"nosuch"}}},
		"POST /members/{account}/remove":        {form: url.Values{"confirm": {"yes"}}},
		"POST /members/invite":                  {form: url.Values{"role": {"emperor"}}},
		"POST /org/leave":                       {form: url.Values{}},
		"POST /tokens":                          {form: url.Values{"name": {""}, "scope": {"read"}, "expires": {"2592000"}}},
		"POST /tokens/{id}/revoke":              {path: "/tokens/no-such-id/revoke", form: url.Values{"confirm": {"yes"}}},
		"POST /grants/{id}/revoke":              {path: "/grants/no-such-id/revoke", form: url.Values{"confirm": {"yes"}}},
		// A secret typed as the password and as the code: neither is echoed.
		"POST /account/totp/rotate":         {form: url.Values{"password": {app}, "code": {"not a code"}}},
		"POST /account/totp/rotate/confirm": {form: url.Values{"code": {app}}},
		"POST /invite":                      {form: url.Values{"code": {"no-such-invite"}, "name": {"newbie"}, "password": {"a long enough password"}}},
		// The code is put back in the form, as POST /invite does: no secret.
		"POST /invite/join": {form: url.Values{"code": {"no-such-invite"}}},
		// A bad slug; the secret typed as the name is not echoed.
		"POST /orgs": {form: url.Values{"slug": {"Not A Slug!"}, "name": {app}}},
		// A bad slug; a secret typed as the name, and as the slug that
		// confirms a delete, is not echoed.
		"POST /org/rename": {form: url.Values{"slug": {"Not A Slug!"}, "name": {app}}},
		"POST /org/delete": {form: url.Values{"confirm": {app}}},
		// No reason: refused before anything acts. The reason is not a secret,
		// so a typed-in secret goes where a slip could put one.
		"POST /platform/invites":                       {form: url.Values{"reason": {""}, "confirm": {"yes"}}},
		"POST /platform/accounts/{account}/operator":   {form: url.Values{"reason": {app}, "on": {"true"}, "confirm": {"yes"}}},
		"POST /platform/accounts/{account}/unlock":     {form: url.Values{"reason": {""}, "confirm": {"yes"}}},
		"POST /platform/accounts/{account}/reset-totp": {form: url.Values{"reason": {""}, "confirm": {"yes"}}},
		// Unknown nodes, organisations and hosts; a secret typed where a
		// slip could put one (the organisation). A host is not a secret (a
		// refusal quotes it): one that is no hostname.
		"POST /platform/nodes/{node}/grant":    {path: "/platform/nodes/no-such-node/grant", form: url.Values{"org": {app}}},
		"POST /platform/nodes/{node}/revoke":   {path: "/platform/nodes/no-such-node/revoke", form: url.Values{"org": {app}, "confirm": {"yes"}}},
		"POST /platform/hosts":                 {form: url.Values{"host": {"Not A Host!"}, "org": {app}}},
		"POST /platform/hosts/{host}/unassign": {path: "/platform/hosts/no-such.example.com/unassign", form: url.Values{"confirm": {"yes"}}},
		// A bad name: the value typed is not echoed.
		"POST /platform/secrets": {form: url.Values{"name": {"bad name!"}, "value": {app}}},
		// A secret typed as the authenticator code, with a field the service
		// refuses first (no wrong code is counted against the account's
		// lock): the re-rendered dialog does not put the code back.
		"POST /ci/rules": {form: url.Values{"name": {"sweep-refused"}, "repository": {"acme/shop"}, "repository_id": {"101"}, "owner_id": {"201"},
			"refs": {"refs/pull/1/merge"}, "workflow": {".github/workflows/sheerglass.yml"}, "events": {"push"}, "all_apps": {"yes"}, "code": {app}}},
		"POST /ci/rules/{id}": {path: "/ci/rules/" + sweepRuleID, form: url.Values{"name": {"sweep-shop"}, "repository": {"acme/shop"},
			"refs": {"refs/pull/1/merge"}, "workflow": {".github/workflows/sheerglass.yml"}, "events": {"push"}, "all_apps": {"yes"}, "code": {app}}},
		// Not confirmed: refused before the code is looked at.
		"POST /ci/rules/{id}/delete": {path: "/ci/rules/" + sweepRuleID + "/delete", form: url.Values{"code": {app}}},
	}
}

// shownOnce are the routes whose POST response may carry a secret it just
// made, shown once (preflight ruling 4): the join token, an API token, an
// invite link. The sweep takes the secret out of that response and learns
// it, so any later response that carries it fails.
var shownOnce = map[string]string{
	mintRoute:                   "minted join token",
	"POST /tokens":              "created API token",
	"POST /members/invite":      "invite link and code",
	"POST /platform/invites":    "operator invite link and code",
	"POST /account/totp/rotate": "new authenticator: setup key and URI",
}

// parityDynamic builds the valid form of a route whose input is good once:
// a current authenticator code of the signed-in account.
var parityDynamic = map[string]func(f *secretsFixture) url.Values{
	"POST /ci/rules":             ciCode,
	"POST /ci/rules/{id}":        ciCode,
	"POST /ci/rules/{id}/delete": ciCode,
	"POST /account/totp/rotate": func(f *secretsFixture) url.Values {
		return url.Values{"password": {uiPassword}, "code": {totpAt(f.dana.Secret, f.clock.next())}}
	},
}

// ciCode is a rule write's current authenticator code.
func ciCode(f *secretsFixture) url.Values {
	return url.Values{"code": {totpAt(f.dana.Secret, f.clock.next())}}
}

// mintRoute is the join token's.
const mintRoute = "POST /nodes/join-token"

// learnShownOnce is the narrow, named exemption of the sweep: it takes what
// the route's POST response shows once (the copy boxes' values) out of its
// body, checks that the response is no-store and that none of it is in a
// header, adds it to the leak list, and returns the response without it
// for the usual check.
func (f *secretsFixture) learnShownOnce(t *testing.T, route, what string, s served) served {
	t.Helper()
	ms := tokenRE.FindAllStringSubmatch(s.body, -1)
	if len(ms) == 0 {
		t.Fatalf("%s: nothing shown in the answer: %s", route, s.body)
	}
	if s.header.Get("Cache-Control") != "no-store" {
		t.Errorf("%s: Cache-Control %q, want no-store", route, s.header.Get("Cache-Control"))
	}
	for i, m := range ms {
		f.secretValues[fmt.Sprintf("%s %d", what, i)] = m[1]
		s.body = strings.ReplaceAll(s.body, m[1], "")
	}
	return s
}

// deployConfirmed is a deploy form with the confirmation its preview
// (posted to path) offers; without one when the preview offers none.
func deployConfirmed(f *secretsFixture, path, spec, images string) url.Values {
	form := url.Values{"spec": {spec}, "images": {images}}
	sent := url.Values{"csrf": {f.csrf()}, "spec": {spec}, "images": {images}}
	req, err := http.NewRequest(http.MethodPost, f.hs.URL+path, strings.NewReader(sent.Encode()))
	if err != nil {
		return form
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", f.origin())
	res, err := f.client.Do(req)
	if err != nil {
		return form
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if m := deployConfirmRe.FindStringSubmatch(string(b)); m != nil {
		form.Set("confirm", m[1])
	}
	return form
}

// deployConfirmRe finds the Deploy button's confirmation in a preview.
var deployConfirmRe = regexp.MustCompile(`name="confirm" value="(sha256:[0-9a-f]+)"`)
