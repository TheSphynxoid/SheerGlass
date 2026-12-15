package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"regexp"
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
