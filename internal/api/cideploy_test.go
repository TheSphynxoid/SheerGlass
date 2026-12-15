package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ciauth"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The recorded token's commit, run and actor (claims-push.json).
const (
	ciSHA       = "3f9a1c7e5b2d8f0a4c6e9b1d3f5a7c9e2b4d6f80"
	ciRunID     = "9100000001"
	ciActorName = "octo-dev"
)

// wantCIRefused checks a is the one pre-match refusal: 403 ci_refused,
// no trust rule allows this deploy, with a request id.
var ciRefusedText = regexp.MustCompile(`^no trust rule allows this deploy \(request [0-9a-f]{12}\)$`)

func wantCIRefused(t *testing.T, what string, a ciAnswer) {
	t.Helper()
	e := a.errorBody(t)
	if a.status != http.StatusForbidden || e.Code != CodeCIRefused || !ciRefusedText.MatchString(e.Error) {
		t.Errorf("%s: answered %d %s, want 403 ci_refused, no trust rule allows this deploy (request <id>)", what, a.status, a.body)
	}
}

// lastRefusal is the check named by the organisation's newest
// ci.deploy.refused entry, and how many there are.
func (c *ciFixture) lastRefusal(t *testing.T, orgID string) (string, int) {
	t.Helper()
	es := c.entries(t, orgID, "ci.deploy.refused")
	if len(es) == 0 {
		return "", 0
	}
	check, _ := es[len(es)-1].Data["check"].(string)
	return check, len(es)
}

// otherOrg is a second organisation, beta, with an app shop of its own
// (stored with the fixture's spec), and its handle on every app.
func (c *ciFixture) otherOrg(t *testing.T) (string, *store.Scoped, string) {
	t.Helper()
	ctx := context.Background()
	o, err := c.f.st.CreateOrg(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	sc := allApps(c.f.st, o.ID)
	if _, err := sc.PutSpec(ctx, "shop", []byte(ciShopSpec), "d1"); err != nil {
		t.Fatal(err)
	}
	id, err := sc.AppIDByName(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	return o.ID, sc, id
}

func TestCIDeployAccepted(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.rule(t, "deploy-shop", nil)
	got := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	if got.State != store.CIQueued || !strings.HasPrefix(got.Follow, "sgf_") || got.ID == "" {
		t.Fatalf("answer %+v, want queued with an sgf_ handle", got)
	}
	row, err := c.sc.CIDeploy(ctx, got.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.State != store.CIQueued || row.AppID != c.shopID || row.App != "shop" || row.RuleID != "cr-deploy-shop" ||
		row.RuleName != "deploy-shop" || row.FollowHash != hashToken(got.Follow) {
		t.Errorf("row %+v", row)
	}
	if !row.FollowUntil.Equal(c.clock.Now().Add(30 * time.Minute)) {
		t.Errorf("follow until %v, want 30 minutes on", row.FollowUntil)
	}
	var prov ciauth.Provenance
	if err := json.Unmarshal(row.Provenance, &prov); err != nil {
		t.Fatal(err)
	}
	if prov.Repository != "acme/shop" || prov.RepositoryID != ciRepoID || prov.SHA != ciSHA || prov.RunID != ciRunID ||
		prov.RunAttempt != "1" || prov.Actor != ciActorName || prov.Rule != "deploy-shop" || prov.EventName != "push" {
		t.Errorf("provenance %+v", prov)
	}
	var req ciRequest
	if err := json.Unmarshal(row.Request, &req); err != nil {
		t.Fatal(err)
	}
	if req.Spec != "" || req.Images["web"] != ciShopImage("v2") || len(req.Images) != 1 {
		t.Errorf("request %+v", req)
	}
	es := c.entries(t, org, "ci.deploy.accepted")
	if len(es) != 1 {
		t.Fatalf("ci.deploy.accepted entries: %+v", es)
	}
	e := es[0]
	if e.Source != audit.SourceCI || e.Actor != "ci:deploy-shop" || e.Target != "shop" || e.AppID != c.shopID ||
		e.Data["sha"] != ciSHA || e.Data["repository"] != "acme/shop" || e.Data["run_id"] != ciRunID || e.Data["id"] != got.ID {
		t.Errorf("entry %+v", e)
	}
	r, err := c.sc.CIRule(ctx, "cr-deploy-shop")
	if err != nil {
		t.Fatal(err)
	}
	if !r.LastUsedAt.Equal(c.clock.Now()) {
		t.Errorf("rule last used %v, want %v", r.LastUsedAt, c.clock.Now())
	}
	select {
	case <-c.wake:
	default:
		t.Error("the acceptance did not wake the queue")
	}
	// A second deploy of the app supersedes the queued one.
	next := c.post(t, c.mintCI(t, nil), shopReq("v3")).accepted(t)
	if first, _ := c.sc.CIDeploy(ctx, got.ID); first.State != store.CISuperseded {
		t.Errorf("the first deploy is %s after the second, want superseded", first.State)
	}
	if es := c.entries(t, org, "ci.deploy.superseded"); len(es) != 1 || es[0].Data["id"] != got.ID || es[0].Data["by"] != next.ID {
		t.Errorf("ci.deploy.superseded entries: %+v", es)
	}
}

func TestCIReplayRefused(t *testing.T) {
	c := newCIFixture(t, nil)
	c.rule(t, "deploy-shop", nil)
	tok := c.mintCI(t, nil)
	c.post(t, tok, shopReq("v2")).accepted(t)
	again := c.post(t, tok, shopReq("v2"))
	if e := again.errorBody(t); again.status != http.StatusConflict || e.Code != CodeConflict ||
		e.Error != "this token was already used; each run step gets a fresh token" {
		t.Errorf("a replay answered %d %s, want 409 conflict", again.status, again.body)
	}
	if check, _ := c.lastRefusal(t, org); check != "replay" {
		t.Errorf("the replay's refusal names check %q, want replay", check)
	}
	if n := len(c.entries(t, org, "ci.deploy.accepted")); n != 1 {
		t.Errorf("%d deploys accepted, want 1", n)
	}
	// Another organisation that trusts the repository too: the token's
	// id is spent box-wide.
	other, sc, shop := c.otherOrg(t)
	// beta has no registry setting: its rule allows any image.
	c.ruleIn(t, sc, "deploy-shop", []string{shop}, func(r *store.CIRule) { r.ImageSources = []string{"*"} })
	req := shopReq("v2")
	req.Org = other
	there := c.post(t, tok, req)
	if there.status != http.StatusConflict || there.errorBody(t).Code != CodeConflict {
		t.Errorf("the token in another organisation answered %d %s, want 409", there.status, there.body)
	}
	if check, _ := c.lastRefusal(t, other); check != "replay" {
		t.Errorf("the other organisation's refusal names check %q, want replay", check)
	}
}

func TestCIAudienceExact(t *testing.T) {
	c := newCIFixture(t, nil)
	c.rule(t, "deploy-shop", nil)
	for _, aud := range []any{"https://other.example.net/ci", []string{ciBoxAudience}} {
		wantCIRefused(t, "audience", c.post(t, c.mintCI(t, map[string]any{"aud": aud}), shopReq("v2")))
		if check, _ := c.lastRefusal(t, org); check != "audience" {
			t.Errorf("audience %v: refusal names check %q, want audience", aud, check)
		}
	}
	off := newCIFixture(t, map[string]any{"public.mode": "off"})
	off.rule(t, "deploy-shop", nil)
	wantCIRefused(t, "public entry off", off.post(t, off.mintCI(t, nil), shopReq("v2")))
	if check, _ := off.lastRefusal(t, org); check != "audience" {
		t.Errorf("public entry off: refusal names check %q, want audience", check)
	}
}

func TestCIRefusalsTellNothing(t *testing.T) {
	c := newCIFixture(t, nil)
	c.rule(t, "deploy-shop", nil)
	beta, _, _ := c.otherOrg(t) // no rule
	inBeta := shopReq("v2")
	inBeta.Org = beta
	unknownOrg := shopReq("v2")
	unknownOrg.Org = "o-nope"
	blog := shopReq("v2")
	blog.App = "blog"
	nope := shopReq("v2")
	nope.App = "nope"
	otherRepo := map[string]any{"repository": "acme/other", "repository_id": "51000999",
		"workflow_ref": "acme/other/.github/workflows/deploy.yml@refs/heads/main"}
	cases := []struct {
		name  string
		tok   string
		req   CIDeployRequest
		org   string // "" writes no entry
		check string
	}{
		{"unknown organisation", c.mintCI(t, nil), unknownOrg, "", ""},
		{"organisation with no rule", c.mintCI(t, nil), inBeta, beta, "rule"},
		{"rule for another repo", c.mintCI(t, otherRepo), shopReq("v2"), org, "repository"},
		{"app outside the rule", c.mintCI(t, nil), blog, org, "app"},
		{"unknown app", c.mintCI(t, nil), nope, org, "app"},
		{"bad signature", c.mintWith(t, ciOtherKey, map[string]any{"alg": "RS256", "typ": "JWT", "kid": ciKid}, nil), shopReq("v2"), org, "signature"},
		{"unknown issuer", c.mintCI(t, map[string]any{"iss": "https://issuer.example.net"}), shopReq("v2"), org, "issuer"},
	}
	id := regexp.MustCompile(`request [0-9a-f]+`)
	var first []byte
	before := map[string]int{}
	for _, o := range []string{org, beta} {
		_, before[o] = c.lastRefusal(t, o)
	}
	for _, tc := range cases {
		a := c.post(t, tc.tok, tc.req)
		wantCIRefused(t, tc.name, a)
		body := id.ReplaceAll(a.body, []byte("request X"))
		if first == nil {
			first = body
		} else if !bytes.Equal(body, first) {
			t.Errorf("%s: body %s, want %s", tc.name, body, first)
		}
		for _, o := range []string{org, beta} {
			check, n := c.lastRefusal(t, o)
			switch {
			case o == tc.org && (n != before[o]+1 || check != tc.check):
				t.Errorf("%s: %s's newest refusal names %q (%d entries, %d before), want one more naming %q", tc.name, o, check, n, before[o], tc.check)
			case o != tc.org && n != before[o]:
				t.Errorf("%s: %s got a refusal entry", tc.name, o)
			}
			before[o] = n
		}
	}
	if es := c.entries(t, org, "ci.deploy.refused"); len(es) > 0 {
		if req, _ := es[0].Data["request"].(string); !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(req) {
			t.Errorf("refusal entry %+v: want the request id", es[0])
		}
	}
}

func TestCIPullRequestEventsRefused(t *testing.T) {
	c := newCIFixture(t, nil)
	c.rule(t, "deploy-shop", func(r *store.CIRule) { r.Events = []string{"push", "workflow_dispatch", "release"} })
	for _, ev := range []string{"pull_request", "pull_request_target"} {
		wantCIRefused(t, ev, c.post(t, c.mintCI(t, map[string]any{"event_name": ev}), shopReq("v2")))
		if check, _ := c.lastRefusal(t, org); check != "event" {
			t.Errorf("%s: refusal names check %q, want event", ev, check)
		}
	}
}

func TestCIImagesOnlyFromAllowedSources(t *testing.T) {
	c := newCIFixture(t, nil)
	c.rule(t, "deploy-shop", nil)
	elsewhere := map[string]string{"web": "ghcr.io/acme/other-web@" + ciDigest("x")}
	for name, images := range map[string]map[string]string{
		"another source": elsewhere,
		"a tag":          {"web": "ghcr.io/example/shop-web:latest"},
	} {
		a := c.post(t, c.mintCI(t, nil), CIDeployRequest{Org: org, App: "shop", Images: images})
		if e := a.errorBody(t); a.status != http.StatusBadRequest || !strings.Contains(e.Error, "web") {
			t.Errorf("%s: answered %d %s, want 400 naming the service", name, a.status, a.body)
		}
	}
	c.rule(t, "deploy-shop", func(r *store.CIRule) { r.ImageSources = []string{"*"} })
	c.post(t, c.mintCI(t, nil), CIDeployRequest{Org: org, App: "shop", Images: elsewhere}).accepted(t)
	// A service that is not a build service of the app.
	a := c.post(t, c.mintCI(t, nil), CIDeployRequest{Org: org, App: "shop", Images: map[string]string{"db": ciShopImage("x")}})
	if e := a.errorBody(t); a.status != http.StatusBadRequest || !strings.Contains(e.Error, "db") {
		t.Errorf("an unknown service answered %d %s, want 400 naming it", a.status, a.body)
	}
}

func TestCIImagesModeSpecMustMatch(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.rule(t, "deploy-shop", nil)
	reformatted := "services:\n    web:\n        env: {MODE: \"live\"}\n        build: {context: \".\"}\nname: shop\n"
	req := shopReq("v2")
	req.Spec = reformatted
	c.post(t, c.mintCI(t, nil), req).accepted(t)

	req.Spec = strings.Replace(ciShopSpec, "MODE: live", "MODE: debug", 1)
	a := c.post(t, c.mintCI(t, nil), req)
	if e := a.errorBody(t); a.status != http.StatusBadRequest ||
		e.Error != "mode images: the spec sent differs from the app's; this rule may change images only" {
		t.Errorf("another env value answered %d %s", a.status, a.body)
	}

	empty, err := c.sc.EnsureApp(ctx, "empty")
	if err != nil {
		t.Fatal(err)
	}
	c.rule(t, "deploy-empty", func(r *store.CIRule) { r.AppIDs = []string{empty.ID} })
	a = c.post(t, c.mintCI(t, nil), CIDeployRequest{Org: org, App: "empty", Images: map[string]string{"web": ciShopImage("v2")}})
	if e := a.errorBody(t); a.status != http.StatusBadRequest || e.Error != "mode images deploys only an app that exists" {
		t.Errorf("an app with no spec answered %d %s", a.status, a.body)
	}
}

func TestReRegisteredNameRefused(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.rule(t, "deploy-shop", func(r *store.CIRule) { r.RepositoryID, r.OwnerID = "", "" })
	c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	r, err := c.sc.CIRule(ctx, "cr-deploy-shop")
	if err != nil {
		t.Fatal(err)
	}
	if r.RepositoryID != ciRepoID || r.OwnerID != ciOwnerID {
		t.Fatalf("the first token left the rule %+v, want it pinned", r)
	}
	if es := c.entries(t, org, "ci.rule.pinned"); len(es) != 1 || es[0].Data["repository_id"] != ciRepoID || es[0].Data["owner_id"] != ciOwnerID {
		t.Errorf("ci.rule.pinned entries: %+v", es)
	}
	// The name re-registered: same names, other ids.
	wantCIRefused(t, "re-registered", c.post(t, c.mintCI(t, map[string]any{"repository_id": "51000777", "repository_owner_id": "41000777"}), shopReq("v3")))
	if check, _ := c.lastRefusal(t, org); check != "repository" {
		t.Errorf("refusal names check %q, want repository", check)
	}
}

// TestCITransferRenamesOnce: a pinned rule's repository transferred (its
// id kept, its name and owner id changed) keeps deploying; the first
// deploy after it records the new name and owner id, audited once.
func TestCITransferRenamesOnce(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.rule(t, "deploy-shop", nil)
	moved := map[string]any{"repository": "beta/shop", "repository_owner": "beta", "repository_owner_id": "41000002",
		"workflow_ref":     "beta/shop/.github/workflows/deploy.yml@refs/heads/main",
		"job_workflow_ref": "beta/shop/.github/workflows/deploy.yml@refs/heads/main"}
	c.post(t, c.mintCI(t, moved), shopReq("v2")).accepted(t)
	c.post(t, c.mintCI(t, moved), shopReq("v3")).accepted(t)
	es := c.entries(t, org, "ci.rule.renamed")
	if len(es) != 1 {
		t.Fatalf("ci.rule.renamed entries: %+v, want one", es)
	}
	d := es[0].Data
	if d["repository_before"] != "acme/shop" || d["repository"] != "beta/shop" || d["owner_id_before"] != ciOwnerID || d["owner_id"] != "41000002" {
		t.Errorf("rename entry data %+v", d)
	}
	r, err := c.sc.CIRule(ctx, "cr-deploy-shop")
	if err != nil {
		t.Fatal(err)
	}
	if r.Repository != "beta/shop" || r.OwnerID != "41000002" || r.RepositoryID != ciRepoID {
		t.Errorf("rule after the transfer: %+v", r)
	}
}

func TestCIRuleRatePerHour(t *testing.T) {
	c := newCIFixture(t, nil)
	// The rate is the rule's, over every app it names.
	c.rule(t, "deploy-shop", func(r *store.CIRule) { r.MaxPerHour, r.AppIDs = 2, []string{c.shopID, c.blogID} })
	c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	c.post(t, c.mintCI(t, nil), CIDeployRequest{Org: org, App: "blog"}).accepted(t)
	a := c.post(t, c.mintCI(t, nil), shopReq("v4"))
	if e := a.errorBody(t); a.status != http.StatusTooManyRequests || e.Code != CodeRateLimited ||
		e.Error != "rule deploy-shop allows 2 deploys an hour" {
		t.Errorf("the third deploy answered %d %s, want 429 naming the rule", a.status, a.body)
	}
	c.clock.Add(61 * time.Minute)
	c.post(t, c.mintCI(t, nil), shopReq("v4")).accepted(t)
}

func TestCIRefusalRateLimited(t *testing.T) {
	c := newCIFixture(t, nil)
	c.rule(t, "deploy-shop", nil)
	bad := map[string]any{"alg": "RS256", "typ": "JWT", "kid": ciKid}
	for i := range 30 {
		a := c.post(t, c.mintWith(t, ciOtherKey, bad, nil), shopReq("v2"))
		if a.status != http.StatusForbidden {
			t.Fatalf("refusal %d answered %d %s, want 403", i+1, a.status, a.body)
		}
	}
	// The 31st, a well-signed token of a kid the box has not seen, a
	// minute and more after the last fetch: verifying it would fetch.
	c.clock.Add(2 * time.Minute)
	hits := c.iss.jwksHits.Load()
	a := c.post(t, c.mintWith(t, ciKey, map[string]any{"alg": "RS256", "typ": "JWT", "kid": "ci-key-new"}, nil), shopReq("v2"))
	if a.status != http.StatusTooManyRequests || a.errorBody(t).Code != CodeRateLimited || a.header.Get("Retry-After") != "3600" {
		t.Errorf("the 31st answered %d %s (Retry-After %q), want 429 rate_limited, Retry-After 3600", a.status, a.body, a.header.Get("Retry-After"))
	}
	if got := c.iss.jwksHits.Load(); got != hits {
		t.Errorf("the limited request fetched the keys (%d fetches, %d before)", got, hits)
	}
}

func TestCIDeployNeverLogsSecrets(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.rule(t, "deploy-shop", nil)
	tok := c.mintCI(t, nil)
	first := c.post(t, tok, shopReq("v2"))
	handle := first.accepted(t).Follow
	answers := [][]byte{
		c.post(t, tok, shopReq("v2")).body, // a replay
		c.post(t, c.mintCI(t, map[string]any{"aud": "https://other.example.net/ci"}), shopReq("v2")).body,
		c.post(t, c.mintCI(t, nil), CIDeployRequest{Org: org, App: "shop", Images: map[string]string{"web": "ghcr.io/x/y:1"}}).body,
	}
	var entries []string
	for _, e := range auditEntriesAll(t, c.f, org) {
		b, _ := json.Marshal(e)
		entries = append(entries, string(b))
	}
	rows, err := c.sc.QueuedCIDeploys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var stored []string
	for _, r := range rows {
		stored = append(stored, string(r.Request), string(r.Provenance), r.FollowHash)
	}
	secrets := append(strings.Split(tok, "."), tok, handle, strings.TrimPrefix(handle, "sgf_"))
	places := map[string]string{"log": logs.String(), "audit": strings.Join(entries, "\n"), "rows": strings.Join(stored, "\n")}
	for i, a := range answers {
		places["answer "+string(rune('1'+i))] = string(a)
	}
	for where, text := range places {
		for _, s := range secrets {
			if len(s) >= 8 && strings.Contains(text, s) {
				t.Errorf("%s carries a part of the token or the handle", where)
			}
		}
	}
	// The acceptance shows the handle, and nothing of the token.
	for _, part := range append(strings.Split(tok, "."), tok) {
		if strings.Contains(string(first.body), part) {
			t.Error("the acceptance answer carries a part of the token")
		}
	}
}

// ciShopCacheSpec is shop with a second service, cache, on an image line
// people deployed (redis:7).
const ciShopCacheSpec = ciShopSpec + `  cache:
    image: redis:7
`

// specRule stores deploy-shop in mode spec, as edit leaves it.
func (c *ciFixture) specRule(t *testing.T, edit func(*store.CIRule)) {
	t.Helper()
	c.rule(t, "deploy-shop", func(r *store.CIRule) {
		r.Mode = store.CIModeSpec
		if edit != nil {
			edit(r)
		}
	})
}

// TestCISpecModeImageLines: a rule in mode spec may send the app's spec.
// Each image: line it changes passes the image check (an unchanged one
// stays as people deployed it); the spec names the app; it adds no secret
// reference, which the CI actor may not read.
func TestCISpecModeImageLines(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	if _, err := c.f.owner.Deploy(ctx, "shop", ciShopCacheSpec, map[string]string{"web": ciShopImage("v1")}); err != nil {
		t.Fatal(err)
	}
	c.specRule(t, nil)
	withSpec := func(sp string) CIDeployRequest {
		req := shopReq("v2")
		req.Spec = sp
		return req
	}

	// A changed image: line is checked as the images are.
	a := c.post(t, c.mintCI(t, nil), withSpec(strings.Replace(ciShopCacheSpec, "redis:7", "redis:8", 1)))
	if e := a.errorBody(t); a.status != http.StatusBadRequest || !strings.Contains(e.Error, "service cache") {
		t.Errorf("a changed image line answered %d %s, want 400 naming the service cache", a.status, a.body)
	}
	if check, _ := c.lastRefusal(t, org); check != "request" {
		t.Errorf("the changed image line's refusal names check %q, want request", check)
	}

	// An unchanged one stays as people deployed it.
	got := c.post(t, c.mintCI(t, nil), withSpec(ciShopCacheSpec)).accepted(t)
	row, err := c.sc.CIDeploy(ctx, got.ID)
	if err != nil {
		t.Fatal(err)
	}
	var stored ciRequest
	if err := json.Unmarshal(row.Request, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Spec != ciShopCacheSpec || stored.Images["web"] != ciShopImage("v2") {
		t.Errorf("stored request %+v, want the spec sent and web's image", stored)
	}

	// A changed one under a source the rule allows.
	c.specRule(t, func(r *store.CIRule) { r.ImageSources = []string{"registry.example.net/mirror/"} })
	mirrored := strings.Replace(ciShopCacheSpec, "redis:7", "registry.example.net/mirror/redis@"+ciDigest("redis"), 1)
	c.post(t, c.mintCI(t, nil), withSpec(mirrored)).accepted(t)

	// A spec of another app.
	a = c.post(t, c.mintCI(t, nil), withSpec(strings.Replace(ciShopCacheSpec, "name: shop", "name: shop2", 1)))
	if e := a.errorBody(t); a.status != http.StatusBadRequest || e.Error != `spec name "shop2" does not match app "shop"` {
		t.Errorf("a spec of another app answered %d %s, want 400 naming both", a.status, a.body)
	}

	// A spec that adds a secret reference.
	secret := strings.Replace(ciShopCacheSpec, "      MODE: live\n", "      MODE: live\n    secrets: [STRIPE_KEY]\n", 1)
	a = c.post(t, c.mintCI(t, nil), withSpec(secret))
	if e := a.errorBody(t); a.status != http.StatusForbidden || !strings.Contains(e.Error, "STRIPE_KEY") ||
		!strings.Contains(e.Error, "secrets.read") {
		t.Errorf("an added secret reference answered %d %s, want 403 naming the secret and secrets.read", a.status, a.body)
	}
	if n := len(c.entries(t, org, "ci.deploy.accepted")); n != 2 {
		t.Errorf("%d deploys accepted, want 2", n)
	}
}

// TestCISpecModeNoSpecNoApp: a rule in mode spec that sends no spec for an
// app with none stored is told what its mode needs.
func TestCISpecModeNoSpecNoApp(t *testing.T) {
	c := newCIFixture(t, nil)
	empty, err := c.sc.EnsureApp(context.Background(), "empty")
	if err != nil {
		t.Fatal(err)
	}
	c.rule(t, "deploy-empty", func(r *store.CIRule) { r.Mode, r.AppIDs = store.CIModeSpec, []string{empty.ID} })
	a := c.post(t, c.mintCI(t, nil), CIDeployRequest{Org: org, App: "empty", Images: map[string]string{"web": ciShopImage("v2")}})
	if e := a.errorBody(t); a.status != http.StatusBadRequest || e.Error != "mode spec: send the app's spec, or deploy the app once first" {
		t.Errorf("mode spec with no spec and no stored one answered %d %s", a.status, a.body)
	}
}

// TestCIRefusalLimitPerRepository: 30 refusals after the signature of one
// repository's tokens, from 30 addresses, make the 31st a 429 from any
// address (Ruling 13); another repository's tokens from those addresses
// are counted per address only.
func TestCIRefusalLimitPerRepository(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	c.rule(t, "deploy-shop", nil)
	blog := CIDeployRequest{Org: org, App: "blog"} // outside the rule
	addr := func(i int) string { return fmt.Sprintf("192.0.2.%d", i+1) }
	for i := range 30 {
		_, err := c.svc.DeployFromCI(ctx, c.mintCI(t, nil), addr(i), "", blog)
		var se *ServiceError
		if !errors.As(err, &se) || se.Code != CodeCIRefused {
			t.Fatalf("refusal %d from %s: %v, want ci_refused", i+1, addr(i), err)
		}
	}
	if check, n := c.lastRefusal(t, org); check != "app" || n != 30 {
		t.Fatalf("refusals audited: %d, the last naming %q; want 30 naming app", n, check)
	}
	// The 31st, from yet another address and otherwise good.
	a := c.post(t, c.mintCI(t, nil), shopReq("v2"))
	if a.status != http.StatusTooManyRequests || a.errorBody(t).Code != CodeRateLimited || a.header.Get("Retry-After") != "3600" {
		t.Errorf("the repository's 31st answered %d %s (Retry-After %q), want 429, Retry-After 3600", a.status, a.body, a.header.Get("Retry-After"))
	}
	// Another repository's token, from each of those addresses.
	otherRepo := map[string]any{"repository": "acme/other", "repository_id": "51000999",
		"workflow_ref": "acme/other/.github/workflows/deploy.yml@refs/heads/main"}
	for i := range 30 {
		_, err := c.svc.DeployFromCI(ctx, c.mintCI(t, otherRepo), addr(i), "", shopReq("v2"))
		var se *ServiceError
		if !errors.As(err, &se) || se.Code != CodeCIRefused {
			t.Errorf("another repository's token from %s: %v, want ci_refused (not limited)", addr(i), err)
		}
	}
}

// TestCIRuleNarrowedBeforeAcceptance: a rule changed between the first
// match and the acceptance's transaction has the request checked again
// against it.
func TestCIRuleNarrowedBeforeAcceptance(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	wide := func(r *store.CIRule) { r.ImageSources = []string{"*"} }
	c.rule(t, "deploy-shop", wide)
	svc := c.svc
	elsewhere := CIDeployRequest{Org: org, App: "shop", Images: map[string]string{"web": "ghcr.io/acme/other-web@" + ciDigest("x")}}
	hook := func() {}
	svc.beforeCIAcceptTx.Store(&hook)
	t.Cleanup(func() { svc.beforeCIAcceptTx.Store(nil) })

	// A change that still allows the image: accepted.
	hook = func() { c.rule(t, "deploy-shop", func(r *store.CIRule) { wide(r); r.MaxPerHour = 20 }) }
	if _, err := svc.DeployFromCI(ctx, c.mintCI(t, nil), "192.0.2.1", "", elsewhere); err != nil {
		t.Fatalf("a rule changed but still allowing the image: %v", err)
	}
	// Narrowed to the default source: refused, naming the service.
	hook = func() { c.rule(t, "deploy-shop", nil) }
	_, err := svc.DeployFromCI(ctx, c.mintCI(t, nil), "192.0.2.1", "", elsewhere)
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindInvalid || !strings.Contains(se.Message, "service web") {
		t.Errorf("a rule narrowed before the acceptance: %v, want invalid naming the service web", err)
	}
	if check, _ := c.lastRefusal(t, org); check != "request" {
		t.Errorf("the refusal names check %q, want request", check)
	}
	if n := len(c.entries(t, org, "ci.deploy.accepted")); n != 1 {
		t.Errorf("%d deploys accepted, want 1", n)
	}
}

// TestCIReplayAnsweredFirst: a spent token is answered 409 before any
// other check after the match, so its refusal is the only entry it
// writes.
func TestCIReplayAnsweredFirst(t *testing.T) {
	c := newCIFixture(t, nil)
	c.rule(t, "deploy-shop", func(r *store.CIRule) { r.MaxPerHour = 2 })
	tok := c.mintCI(t, nil)
	c.post(t, tok, shopReq("v2")).accepted(t)
	badImage := CIDeployRequest{Org: org, App: "shop", Images: map[string]string{"web": "ghcr.io/example/shop-web:latest"}}
	replay := func(what string, req CIDeployRequest) {
		t.Helper()
		before := auditEntriesAll(t, c.f, org)
		a := c.post(t, tok, req)
		if a.status != http.StatusConflict || a.errorBody(t).Code != CodeConflict {
			t.Errorf("%s: answered %d %s, want 409", what, a.status, a.body)
		}
		after := auditEntriesAll(t, c.f, org)
		if len(after) != len(before)+1 {
			t.Fatalf("%s: wrote %d entries, want one", what, len(after)-len(before))
		}
		var added audit.Entry
		for _, e := range after {
			if !slices.ContainsFunc(before, func(b audit.Entry) bool { return b.Seq == e.Seq }) {
				added = e
			}
		}
		if added.Action != "ci.deploy.refused" || added.Data["check"] != "replay" {
			t.Errorf("%s: wrote %s %v, want ci.deploy.refused naming replay", what, added.Action, added.Data)
		}
	}
	replay("a replay with a refused image", badImage)
	c.post(t, c.mintCI(t, nil), shopReq("v3")).accepted(t) // the rule's rate is full now
	replay("a replay past the rule's rate", shopReq("v2"))
}

// TestCIRuleRateRetryAfter: a refusal at the rule's rate says when the
// oldest deploy it counts leaves the hour, and is not counted against the
// caller's refusal limits.
func TestCIRuleRateRetryAfter(t *testing.T) {
	c := newCIFixture(t, nil)
	c.rule(t, "deploy-shop", func(r *store.CIRule) { r.MaxPerHour = 2 })
	c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	c.clock.Add(10 * time.Minute)
	c.post(t, c.mintCI(t, nil), shopReq("v3")).accepted(t)
	c.clock.Add(5*time.Minute + 500*time.Millisecond)
	// The oldest leaves the hour 44 minutes 59.5 seconds on: 2700 s, rounded up.
	for i := range ciRefusalLimit + 5 {
		a := c.post(t, c.mintCI(t, nil), shopReq("v4"))
		if e := a.errorBody(t); a.status != http.StatusTooManyRequests || e.Error != "rule deploy-shop allows 2 deploys an hour" ||
			a.header.Get("Retry-After") != "2700" {
			t.Fatalf("rate refusal %d answered %d %s (Retry-After %q), want 429 naming the rule, Retry-After 2700",
				i+1, a.status, a.body, a.header.Get("Retry-After"))
		}
	}
	// A refusal before the match from the same address is not limited.
	wantCIRefused(t, "after the rate refusals", c.post(t, c.mintWith(t, ciOtherKey, map[string]any{"alg": "RS256", "typ": "JWT", "kid": ciKid}, nil), shopReq("v4")))
}

// TestCIRuleRateInsideAcceptance: a deploy that reaches the rule's rate
// between the first count and the acceptance's transaction is refused
// there alike: 429 naming the rule, with the seconds until the oldest
// deploy it counts leaves the hour, and not counted against the caller.
func TestCIRuleRateInsideAcceptance(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	svc := c.svc
	n := 0
	hook := func() {
		// Another deploy of the rule lands first.
		n++
		at := c.clock.Now()
		if err := c.sc.PutCIDeploy(ctx, store.CIDeploy{ID: fmt.Sprintf("cd-race-%d", n), OrgID: org, AppID: c.shopID, App: "shop",
			RuleID: "cr-deploy-shop", RuleName: "deploy-shop", State: store.CIQueued, Request: []byte(`{}`), Provenance: []byte(`{}`),
			FollowHash: fmt.Sprintf("fh-race-%d", n), FollowUntil: at.Add(ciFollowTTL), CreatedAt: at, UpdatedAt: at}); err != nil {
			t.Error(err)
		}
	}
	svc.beforeCIAcceptTx.Store(&hook)
	t.Cleanup(func() { svc.beforeCIAcceptTx.Store(nil) })
	for i := range ciRefusalLimit + 5 {
		// The rule allows one more than it has counted, so the first count
		// passes; the deploy that lands first fills it.
		c.rule(t, "deploy-shop", func(r *store.CIRule) { r.MaxPerHour = i + 1 })
		a := c.post(t, c.mintCI(t, nil), shopReq("v2"))
		want := strconv.Itoa(3600 - i) // the first raced deploy, i seconds ago
		if e := a.errorBody(t); a.status != http.StatusTooManyRequests || e.Error != fmt.Sprintf("rule deploy-shop allows %d deploys an hour", i+1) ||
			a.header.Get("Retry-After") != want {
			t.Fatalf("raced rate refusal %d answered %d %s (Retry-After %q), want 429 naming the rule, Retry-After %s",
				i+1, a.status, a.body, a.header.Get("Retry-After"), want)
		}
		if check, _ := c.lastRefusal(t, org); check != "rate" {
			t.Fatalf("raced rate refusal %d names check %q, want rate", i+1, check)
		}
		c.clock.Add(time.Second)
	}
	if n := len(c.entries(t, org, "ci.deploy.accepted")); n != 0 {
		t.Errorf("%d deploys accepted, want none", n)
	}
	svc.beforeCIAcceptTx.Store(nil)
	wantCIRefused(t, "after the raced rate refusals", c.post(t, c.mintWith(t, ciOtherKey, map[string]any{"alg": "RS256", "typ": "JWT", "kid": ciKid}, nil), shopReq("v2")))
}
