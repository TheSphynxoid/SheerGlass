package ciauth

import (
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

var matchNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

const (
	testSHA    = "3f9a1c7e5b2d8f0a4c6e9b1d3f5a7c9e2b4d6f80"
	testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

// pinnedRule matches matchingClaims for app "app-shop".
func pinnedRule() store.CIRule {
	return store.CIRule{
		ID: "rule-1", Name: "deploy-shop", Version: 1,
		Issuer: GitHubIssuer, Repository: "acme/shop", RepositoryID: "51000001", OwnerID: "41000001",
		Refs:     []string{"refs/heads/main", "refs/tags/v*"},
		Workflow: ".github/workflows/deploy.yml", Environment: "production",
		JobWorkflowRef: "acme/shop/.github/workflows/deploy.yml@refs/heads/main", JobWorkflowSHA: testSHA,
		Events: store.CIDefaultEvents(), AppIDs: []string{"app-shop"}, Mode: store.CIModeImages,
		MaxPerHour: 30, ExpiresAt: matchNow.Add(24 * time.Hour), Enabled: true,
	}
}

func matchingClaims() Claims {
	return Claims{
		Issuer: GitHubIssuer, Subject: "repo:acme/shop:environment:production", Audience: testAudience,
		JTI: "6f1c2a7e-3b9d-4c51-8e2f-0a7d5b3c9e14", IssuedAt: matchNow, Expiry: matchNow.Add(5 * time.Minute),
		Ref: "refs/heads/main", RefType: "branch", SHA: testSHA,
		Repository: "acme/shop", RepositoryID: "51000001", RepositoryOwner: "acme", RepositoryOwnerID: "41000001",
		WorkflowRef:    "acme/shop/.github/workflows/deploy.yml@refs/heads/main",
		JobWorkflowRef: "acme/shop/.github/workflows/deploy.yml@refs/heads/main", JobWorkflowSHA: testSHA,
		Environment: "production", EventName: "push", RunID: "9100000001", RunAttempt: "1",
		RunnerEnvironment: "github-hosted", Actor: "octo-dev", ActorID: "61000001",
	}
}

func TestValidateRule(t *testing.T) {
	if err := ValidateRule(pinnedRule()); err != nil {
		t.Fatalf("the base rule: %v", err)
	}
	refused := []struct {
		name   string
		change func(r *store.CIRule)
		want   string // the start of the message: the field it names
	}{
		{"a pull ref", func(r *store.CIRule) { r.Refs = []string{"refs/pull/1/merge"} }, "refs: refs/pull/ never deploys"},
		{"a branch pattern", func(r *store.CIRule) { r.Refs = []string{"refs/heads/ma*"} }, "refs:"},
		{"a tag rule with no environment", func(r *store.CIRule) { r.Environment = "" }, "environment:"},
		{"pull_request in events", func(r *store.CIRule) { r.Events = []string{"push", "pull_request"} }, "events:"},
		{"pull_request_target in events", func(r *store.CIRule) { r.Events = []string{"pull_request_target"} }, "events:"},
		{"dynamic in events", func(r *store.CIRule) { r.Events = []string{"dynamic"} }, "events:"},
		{"an event beyond the defaults", func(r *store.CIRule) { r.Events = []string{"issue_comment"} }, "events:"},
		{"no events", func(r *store.CIRule) { r.Events = nil }, "events:"},
		{"a workflow outside .github/workflows/", func(r *store.CIRule) { r.Workflow = "deploy.yml" }, "workflow:"},
		{"a workflow in a subdirectory", func(r *store.CIRule) { r.Workflow = ".github/workflows/x/deploy.yml" }, "workflow:"},
		{"a workflow not yaml", func(r *store.CIRule) { r.Workflow = ".github/workflows/deploy.sh" }, "workflow:"},
		{"an image source without a trailing /", func(r *store.CIRule) { r.ImageSources = []string{"ghcr.io/acme"} }, "image_sources:"},
		{"* beside a prefix", func(r *store.CIRule) { r.ImageSources = []string{"*", "ghcr.io/acme/"} }, "image_sources:"},
		{"max_per_hour 0", func(r *store.CIRule) { r.MaxPerHour = 0 }, "max_per_hour:"},
		{"max_per_hour 1001", func(r *store.CIRule) { r.MaxPerHour = 1001 }, "max_per_hour:"},
		{"neither all_apps nor apps", func(r *store.CIRule) { r.AppIDs = nil }, "apps:"},
		{"all_apps and apps", func(r *store.CIRule) { r.AllApps = true }, "apps:"},
		{"a name with capitals", func(r *store.CIRule) { r.Name = "Deploy-Shop" }, "name:"},
		{"a name too long", func(r *store.CIRule) { r.Name = strings.Repeat("a", 64) }, "name:"},
		{"another issuer", func(r *store.CIRule) { r.Issuer = "https://evil.example.net" }, "issuer:"},
		{"a repository with no owner", func(r *store.CIRule) { r.Repository = "shop" }, "repository:"},
		{"half a pin", func(r *store.CIRule) { r.OwnerID = "" }, "repository:"},
		{"a pin not a number", func(r *store.CIRule) { r.RepositoryID = "abc" }, "repository:"},
		{"no refs", func(r *store.CIRule) { r.Refs = nil }, "refs:"},
		{"a ref outside heads and tags", func(r *store.CIRule) { r.Refs = []string{"refs/remotes/main"} }, "refs:"},
		{"two stars in a tag", func(r *store.CIRule) { r.Refs = []string{"refs/tags/v*.*"} }, "refs:"},
		{"a / after the star", func(r *store.CIRule) { r.Refs = []string{"refs/tags/v*/x"} }, "refs:"},
		{"a job workflow sha not a sha", func(r *store.CIRule) { r.JobWorkflowSHA = "main" }, "job_workflow_sha:"},
		{"an unknown mode", func(r *store.CIRule) { r.Mode = "everything" }, "mode:"},
	}
	for _, row := range refused {
		t.Run(row.name, func(t *testing.T) {
			r := pinnedRule()
			row.change(&r)
			err := ValidateRule(r)
			if err == nil || !strings.HasPrefix(err.Error(), row.want) {
				t.Errorf("err = %v, want one starting %q", err, row.want)
			}
		})
	}

	accepted := []struct {
		name   string
		change func(r *store.CIRule)
	}{
		{"a tag pattern with an environment", func(r *store.CIRule) { r.Refs = []string{"refs/tags/v*"}; r.Environment = "production" }},
		{"a branch rule with no environment", func(r *store.CIRule) { r.Refs = []string{"refs/heads/release/1.x"}; r.Environment = "" }},
		{"an unpinned rule", func(r *store.CIRule) { r.RepositoryID, r.OwnerID = "", "" }},
		{"every app", func(r *store.CIRule) { r.AppIDs, r.AllApps = nil, true }},
		{"any image source", func(r *store.CIRule) { r.ImageSources = []string{"*"} }},
		{"image source prefixes", func(r *store.CIRule) { r.ImageSources = []string{"ghcr.io/acme/", "registry.example.net:5000/team/"} }},
		{"fewer events", func(r *store.CIRule) { r.Events = []string{"workflow_dispatch"} }},
		{"a .yaml workflow, self-hosted, spec mode", func(r *store.CIRule) {
			r.Workflow, r.SelfHosted, r.Mode = ".github/workflows/ship.yaml", true, store.CIModeSpec
		}},
		{"max_per_hour 1000", func(r *store.CIRule) { r.MaxPerHour = 1000 }},
	}
	for _, row := range accepted {
		t.Run(row.name, func(t *testing.T) {
			r := pinnedRule()
			row.change(&r)
			if err := ValidateRule(r); err != nil {
				t.Errorf("refused: %v", err)
			}
		})
	}
}

func TestWithDefaults(t *testing.T) {
	r := WithDefaults(store.CIRule{Name: "x"})
	if r.Issuer != store.CIDefaultIssuer || r.MaxPerHour != store.CIDefaultMaxPerHour || r.Mode != store.CIModeImages ||
		strings.Join(r.Events, ",") != strings.Join(store.CIDefaultEvents(), ",") {
		t.Errorf("WithDefaults = %+v", r)
	}
	kept := WithDefaults(store.CIRule{Events: []string{"push"}, MaxPerHour: 5, Mode: store.CIModeSpec})
	if strings.Join(kept.Events, ",") != "push" || kept.MaxPerHour != 5 || kept.Mode != store.CIModeSpec {
		t.Errorf("WithDefaults replaced given fields: %+v", kept)
	}
}

func TestMatchFieldByField(t *testing.T) {
	if res := Match(pinnedRule(), matchingClaims(), "app-shop", matchNow); !res.OK || res.Pin || res.Renamed {
		t.Fatalf("the base pair: %+v, want OK alone", res)
	}
	rows := []struct {
		name     string
		claims   func(c *Claims)
		rule     func(r *store.CIRule)
		app      string
		now      time.Time
		mismatch string // "" for a change that must not matter
	}{
		{name: "issuer", claims: func(c *Claims) { c.Issuer = "https://evil.example.net" }, mismatch: "issuer"},
		{name: "repository id", claims: func(c *Claims) { c.RepositoryID = "51000002" }, mismatch: "repository"},
		{name: "no owner id", claims: func(c *Claims) { c.RepositoryOwnerID = "" }, mismatch: "repository"},
		{name: "ref", claims: func(c *Claims) { c.Ref = "refs/heads/dev" }, mismatch: "ref"},
		{name: "workflow ref", claims: func(c *Claims) { c.WorkflowRef = "acme/shop/.github/workflows/other.yml@refs/heads/main" }, mismatch: "workflow"},
		{name: "workflow from another ref", claims: func(c *Claims) { c.WorkflowRef = "acme/shop/.github/workflows/deploy.yml@refs/heads/dev" }, mismatch: "workflow"},
		{name: "environment", claims: func(c *Claims) { c.Environment = "staging" }, mismatch: "environment"},
		{name: "no environment", claims: func(c *Claims) { c.Environment = "" }, mismatch: "environment"},
		{name: "job workflow ref", claims: func(c *Claims) { c.JobWorkflowRef = "acme/tools/.github/workflows/ship.yml@refs/heads/main" }, mismatch: "job_workflow"},
		{name: "job workflow sha", claims: func(c *Claims) { c.JobWorkflowSHA = strings.Repeat("a", 40) }, mismatch: "job_workflow"},
		{name: "event", claims: func(c *Claims) { c.EventName = "schedule" }, mismatch: "event"},
		{name: "runner", claims: func(c *Claims) { c.RunnerEnvironment = "self-hosted" }, mismatch: "runner"},
		{name: "app", app: "app-other", mismatch: "app"},
		{name: "no app", app: "-", mismatch: "app"},
		{name: "expired", now: matchNow.Add(24 * time.Hour), mismatch: "expired"},
		{name: "disabled", rule: func(r *store.CIRule) { r.Enabled = false }, mismatch: "disabled"},

		// None of these is matched.
		{name: "sha", claims: func(c *Claims) { c.SHA = strings.Repeat("b", 40) }},
		{name: "run id and attempt", claims: func(c *Claims) { c.RunID, c.RunAttempt = "9100000002", "3" }},
		{name: "actor", claims: func(c *Claims) { c.Actor, c.ActorID = "someone-else", "61000002" }},
		{name: "jti, sub and aud", claims: func(c *Claims) { c.JTI, c.Subject, c.Audience = "x", "repo:acme/shop:ref:refs/heads/main", "y" }},
		{name: "ref type", claims: func(c *Claims) { c.RefType = "tag" }},
		{name: "owner name", claims: func(c *Claims) { c.RepositoryOwner = "acme-renamed" }},
		{name: "owner id (a transfer)", claims: func(c *Claims) { c.RepositoryOwnerID = "41000002" }},
		{name: "times", claims: func(c *Claims) { c.IssuedAt, c.Expiry = time.Time{}, time.Time{} }},
		{name: "another allowed event", claims: func(c *Claims) { c.EventName = "workflow_dispatch" }},
		{name: "self-hosted allowed", claims: func(c *Claims) { c.RunnerEnvironment = "self-hosted" }, rule: func(r *store.CIRule) { r.SelfHosted = true }},
		{name: "every app", app: "app-other", rule: func(r *store.CIRule) { r.AllApps, r.AppIDs = true, nil }},
		{name: "never expires", now: matchNow.Add(100 * 24 * time.Hour), rule: func(r *store.CIRule) { r.ExpiresAt = time.Time{} }},
		{name: "any environment", claims: func(c *Claims) { c.Environment = "staging" }, rule: func(r *store.CIRule) { r.Environment = "" }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r, c, app, now := pinnedRule(), matchingClaims(), "app-shop", matchNow
			if row.rule != nil {
				row.rule(&r)
			}
			if row.claims != nil {
				row.claims(&c)
			}
			switch row.app {
			case "":
			case "-":
				app = ""
			default:
				app = row.app
			}
			if !row.now.IsZero() {
				now = row.now
			}
			res := Match(r, c, app, now)
			if row.mismatch == "" {
				if !res.OK || res.Mismatch != "" {
					t.Errorf("Match = %+v, want OK", res)
				}
				return
			}
			if res.OK || res.Mismatch != row.mismatch || res.Pin || res.Renamed {
				t.Errorf("Match = %+v, want mismatch %q", res, row.mismatch)
			}
		})
	}
}

func TestTagPatternMatch(t *testing.T) {
	r := pinnedRule()
	r.Refs = []string{"refs/tags/v*", "refs/tags/release-*-final"}
	r.JobWorkflowRef, r.JobWorkflowSHA = "", ""
	for ref, want := range map[string]bool{
		"refs/tags/v1.2.3":              true,
		"refs/tags/v":                   false, // * is one or more characters
		"refs/tags/v1/2":                false, // never across a /
		"refs/tags/x1":                  false,
		"refs/tags/release-7-final":     true,
		"refs/tags/release--final":      false,
		"refs/tags/release-7-final-fix": false,
		"refs/heads/v1":                 false,
	} {
		c := matchingClaims()
		c.Ref, c.RefType = ref, "tag"
		c.WorkflowRef = "acme/shop/.github/workflows/deploy.yml@" + ref
		if got := Match(r, c, "app-shop", matchNow); got.OK != want {
			t.Errorf("%s: Match = %+v, want OK %v", ref, got, want)
		}
	}
	// A tag never matches a rule with no environment, whatever was stored.
	r.Environment = ""
	c := matchingClaims()
	c.Ref, c.WorkflowRef = "refs/tags/v1", "acme/shop/.github/workflows/deploy.yml@refs/tags/v1"
	if got := Match(r, c, "app-shop", matchNow); got.OK || got.Mismatch != "environment" {
		t.Errorf("a tag on a rule with no environment: %+v, want mismatch environment", got)
	}
}

func TestRenamedRepoMatchesByID(t *testing.T) {
	r := pinnedRule()
	r.JobWorkflowRef, r.JobWorkflowSHA = "", ""

	c := matchingClaims()
	c.Repository = "acme/shop-renamed"
	c.WorkflowRef = "acme/shop-renamed/.github/workflows/deploy.yml@refs/heads/main"
	c.JobWorkflowRef = c.WorkflowRef
	if got := Match(r, c, "app-shop", matchNow); !got.OK || !got.Renamed || got.Pin {
		t.Errorf("same IDs, new name: %+v, want OK and Renamed", got)
	}

	// Transferred to another owner: GitHub keeps the repository's id and
	// gives it the new owner's id. The repository id alone decides.
	c.Repository, c.RepositoryOwner, c.RepositoryOwnerID = "globex/shop", "globex", "42000001"
	c.WorkflowRef = "globex/shop/.github/workflows/deploy.yml@refs/heads/main"
	if got := Match(r, c, "app-shop", matchNow); !got.OK || !got.Renamed || got.Pin {
		t.Errorf("transferred: %+v, want OK and Renamed", got)
	}

	// Transferred to an owner of the same login (an owner deleted and
	// re-created): only the owner id differs, and the rule records it.
	c = matchingClaims()
	c.RepositoryOwnerID = "41000999"
	if got := Match(r, c, "app-shop", matchNow); !got.OK || !got.Renamed || got.Pin {
		t.Errorf("same name, another owner id: %+v, want OK and Renamed", got)
	}

	// The old name, taken by another repository (re-registered): its id
	// differs, whatever its owner's.
	c = matchingClaims()
	c.RepositoryID = "51000999"
	if got := Match(r, c, "app-shop", matchNow); got.OK || got.Mismatch != "repository" {
		t.Errorf("the old name with another id: %+v, want mismatch repository", got)
	}
	c.RepositoryOwnerID = "41000999"
	if got := Match(r, c, "app-shop", matchNow); got.OK || got.Mismatch != "repository" {
		t.Errorf("the old name with another id and owner id: %+v, want mismatch repository", got)
	}
}

func TestUnpinnedMatchesByNameAndPins(t *testing.T) {
	r := pinnedRule()
	r.RepositoryID, r.OwnerID = "", ""
	if got := Match(r, matchingClaims(), "app-shop", matchNow); !got.OK || !got.Pin || got.Renamed {
		t.Errorf("unpinned, matching names: %+v, want OK and Pin", got)
	}
	// GitHub names are case-insensitive: the rule's spelling need not be the token's.
	r.Repository = "Acme/Shop"
	if got := Match(r, matchingClaims(), "app-shop", matchNow); !got.OK || !got.Pin {
		t.Errorf("unpinned, other case: %+v, want OK and Pin", got)
	}
	r.Repository = "acme/shop"
	c := matchingClaims()
	c.Repository = "acme/shop-other"
	c.WorkflowRef = "acme/shop-other/.github/workflows/deploy.yml@refs/heads/main"
	if got := Match(r, c, "app-shop", matchNow); got.OK || got.Mismatch != "repository" {
		t.Errorf("unpinned, another name: %+v, want mismatch repository", got)
	}
	// A token without IDs cannot pin, so it never matches.
	c = matchingClaims()
	c.RepositoryID = ""
	if got := Match(r, c, "app-shop", matchNow); got.OK || got.Mismatch != "repository" {
		t.Errorf("unpinned, a token with no repository id: %+v, want mismatch repository", got)
	}
	// Half a pin (never stored) matches nothing.
	r.RepositoryID = "51000001"
	if got := Match(r, matchingClaims(), "app-shop", matchNow); got.OK || got.Mismatch != "repository" {
		t.Errorf("half a pin: %+v, want mismatch repository", got)
	}
}

func TestPullRequestNeverMatches(t *testing.T) {
	// A hand-built rule, past ValidateRule, that names them all.
	r := pinnedRule()
	r.JobWorkflowRef, r.JobWorkflowSHA = "", ""
	r.Events = append(store.CIDefaultEvents(), NeverEvents...)
	r.Refs = append(r.Refs, "refs/pull/3/merge")

	for _, ev := range NeverEvents {
		c := matchingClaims()
		c.EventName = ev
		if got := Match(r, c, "app-shop", matchNow); got.OK || got.Mismatch != "event" {
			t.Errorf("event %s: %+v, want mismatch event", ev, got)
		}
	}
	c := matchingClaims()
	c.Ref, c.WorkflowRef = "refs/pull/3/merge", "acme/shop/.github/workflows/deploy.yml@refs/pull/3/merge"
	if got := Match(r, c, "app-shop", matchNow); got.OK || got.Mismatch != "ref" {
		t.Errorf("ref refs/pull/3/merge: %+v, want mismatch ref", got)
	}

	// A rule with no events (never stored so) allows none.
	r = pinnedRule()
	r.Events = nil
	if got := Match(r, matchingClaims(), "app-shop", matchNow); got.OK || got.Mismatch != "event" {
		t.Errorf("a rule with no events: %+v, want mismatch event", got)
	}
}

func TestFirstMatchInNameOrder(t *testing.T) {
	a, b, c := pinnedRule(), pinnedRule(), pinnedRule()
	a.ID, a.Name = "rule-a", "a-shop"
	b.ID, b.Name = "rule-b", "b-shop"
	c.ID, c.Name, c.AppIDs = "rule-c", "0-other", []string{"app-other"}
	rules := []store.CIRule{b, c, a}

	got, res, ok := FirstMatch(rules, matchingClaims(), "app-shop", matchNow)
	if !ok || got.ID != "rule-a" || !res.OK {
		t.Errorf("FirstMatch = %s %+v %v, want rule-a", got.ID, res, ok)
	}
	if rules[0].ID != "rule-b" {
		t.Error("FirstMatch reordered its argument")
	}

	cl := matchingClaims()
	cl.EventName = "schedule"
	if got, res, ok := FirstMatch(rules, cl, "app-shop", matchNow); ok || res.OK || got.ID != "" || res.Mismatch == "" {
		t.Errorf("no match: %s %+v %v, want none, with a mismatch named", got.ID, res, ok)
	}
	if _, res, ok := FirstMatch(nil, matchingClaims(), "app-shop", matchNow); ok || res.OK {
		t.Errorf("no rules: %+v %v", res, ok)
	}
}

func TestCheckImage(t *testing.T) {
	digest := "@" + testDigest
	rows := []struct {
		ref, service string
		sources      []string
		ok           bool
	}{
		{"ghcr.io/acme/shop-web" + digest, "web", nil, true},
		{"ghcr.io/acme/shop-api" + digest, "web", nil, false},
		{"ghcr.io/acme/shop-web:latest", "web", nil, false},
		{"ghcr.io/acme/shop-web@" + strings.ToUpper(testDigest[:7]) + strings.ToUpper(testDigest[7:]), "web", nil, false},
		{"ghcr.io/acme/shop-web@sha256:" + strings.Repeat("A", 64), "web", nil, false},
		{"ghcr.io/acme/shop-web@sha256:" + strings.Repeat("a", 63), "web", nil, false},
		{"ghcr.io/acme/shop-web@sha512:" + strings.Repeat("a", 64), "web", nil, false},
		{"ghcr.io/acme/shop-web:v1" + digest, "web", nil, false},
		{"docker.io/library/redis" + digest, "web", nil, false},
		{"docker.io/library/redis" + digest, "web", []string{"docker.io/library/"}, true},
		{"docker.io/library/redis" + digest, "web", []string{"*"}, true},
		{"ghcr.io/acme/shop-web" + digest, "web", []string{"docker.io/library/"}, true},   // the default stays
		{"docker.io/library/redis" + digest, "web", []string{"docker.io/library"}, false}, // a prefix needs its /
		{"docker.io/libraryx/redis" + digest, "web", []string{"docker.io/library/"}, false},
		{"docker.io/library/" + digest, "web", []string{"docker.io/library/"}, false},
		{"docker.io/library/../evil/redis" + digest, "web", []string{"docker.io/library/"}, false},
		{"Docker.io/library/redis" + digest, "web", []string{"docker.io/library/"}, false},
		{"", "web", []string{"*"}, false},
		{"ghcr.io/acme/shop-web" + digest + " ", "web", []string{"*"}, false},
	}
	for _, row := range rows {
		err := CheckImage(row.ref, "ghcr.io/acme", "shop", row.service, row.sources)
		if (err == nil) != row.ok {
			t.Errorf("CheckImage(%q, %s, %v) = %v, want ok %v", row.ref, row.service, row.sources, err, row.ok)
		}
	}
	// No registry setting: no default image, only the sources.
	if err := CheckImage("shop-web"+digest, "", "shop", "web", nil); err == nil {
		t.Error("with no registry, the bare default passed")
	}
	if err := CheckImage("ghcr.io/acme/shop-web"+digest, "ghcr.io/acme/", "shop", "web", nil); err != nil {
		t.Errorf("a registry setting with a trailing /: %v", err)
	}
}
