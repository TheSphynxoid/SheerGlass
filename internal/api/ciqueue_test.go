package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// The CI queue (Ruling 5): CIQueueTick starts each app's queued CI deploy
// once the app has no running deployment, a newer acceptance supersedes a
// waiting one, a deploy equal to the live one makes no deployment, and a
// row queued for 30 minutes expires. A deploy the queue starts goes through
// Service.deploy as the rule's CI actor, and records its source.

// tick runs one pass of the queue, as sheerglassd's loop does.
func (c *ciFixture) tick(t *testing.T) {
	t.Helper()
	if err := c.svc.CIQueueTick(context.Background()); err != nil {
		t.Fatalf("CIQueueTick: %v", err)
	}
}

// row is the CI deploy id as stored.
func (c *ciFixture) row(t *testing.T, id string) store.CIDeploy {
	t.Helper()
	d, err := c.sc.CIDeploy(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// wantState fails unless the CI deploy id is in state.
func (c *ciFixture) wantState(t *testing.T, id, state string) store.CIDeploy {
	t.Helper()
	d := c.row(t, id)
	if d.State != state {
		t.Fatalf("CI deploy %s is %s (error %q), want %s", id, d.State, d.Error, state)
	}
	return d
}

// deployments are shop's deployments, newest first.
func (c *ciFixture) deployments(t *testing.T) []store.Deployment {
	t.Helper()
	ds, err := c.sc.Deployments(context.Background(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// generation is the fixture node's assignment generation.
func (c *ciFixture) generation(t *testing.T) int64 {
	t.Helper()
	a, err := c.f.node.Assignment(context.Background(), c.f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		return 0
	}
	return a.Generation
}

// get sends GET path with tok as the bearer (none when "").
func (c *ciFixture) get(t *testing.T, tok, path string) (int, []byte) {
	t.Helper()
	return c.send(t, tok, http.MethodGet, path, "")
}

func (c *ciFixture) send(t *testing.T, tok, method, path, body string) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r, err := http.NewRequest(method, c.f.http.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	cl := &http.Client{Transport: &http.Transport{}}
	defer cl.CloseIdleConnections()
	resp, err := cl.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

// follow reads GET /v1/ci/follow with handle.
func (c *ciFixture) follow(t *testing.T, handle string) CIFollowView {
	t.Helper()
	code, body := c.get(t, handle, "/v1/ci/follow")
	if code != http.StatusOK {
		t.Fatalf("follow = %d %s, want 200", code, body)
	}
	var v CIFollowView
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestCIQueueSerialisesPerApp(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	markDone(t, c.f, "shop")
	c.rule(t, "deploy-shop", nil)

	// The server's loop: a pass at each wake (an acceptance) and at each
	// kick (the interval, which the test stands in for).
	kick := make(chan struct{})
	var passes atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.wake:
			case <-kick:
			}
			if err := c.svc.CIQueueTick(ctx); err != nil && ctx.Err() == nil {
				t.Errorf("CIQueueTick: %v", err)
			}
			passes.Add(1)
		}
	}()
	defer func() { cancel(); <-done }()
	pass := func() {
		t.Helper()
		n := passes.Load()
		kick <- struct{}{}
		testwait.For(t, "a pass of the queue", func() bool { return passes.Load() > n })
	}
	state := func(id string) string { return c.row(t, id).State }

	r1 := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	testwait.For(t, "the first deploy to start", func() bool { return state(r1.ID) == store.CIStarted })
	d1 := c.row(t, r1.ID).DeploymentID
	if d1 == "" {
		t.Fatal("a started CI deploy without its deployment")
	}
	if ds := c.deployments(t); ds[0].ID != d1 || ds[0].State != DeployRunning || ds[0].Images["web"] != ciShopImage("v2") {
		t.Fatalf("latest deployment = %+v, want %s running with v2", ds[0], d1)
	}

	r2 := c.post(t, c.mintCI(t, nil), shopReq("v3")).accepted(t)
	pass()
	if s := state(r2.ID); s != store.CIQueued {
		t.Fatalf("the second deploy is %s while the first runs, want queued", s)
	}

	r3 := c.post(t, c.mintCI(t, nil), shopReq("v4")).accepted(t)
	pass()
	if s := state(r2.ID); s != store.CISuperseded {
		t.Fatalf("the second deploy is %s after a third, want superseded", s)
	}
	if s := state(r3.ID); s != store.CIQueued {
		t.Fatalf("the third deploy is %s while the first runs, want queued", s)
	}
	sup := c.entries(t, org, "ci.deploy.superseded")
	if len(sup) != 1 || sup[0].Data["id"] != r2.ID || sup[0].Data["by"] != r3.ID {
		t.Fatalf("ci.deploy.superseded = %+v, want one of %s by %s", sup, r2.ID, r3.ID)
	}

	markDone(t, c.f, "shop") // the node reports the first deployment done
	pass()
	testwait.For(t, "the third deploy to start", func() bool { return state(r3.ID) == store.CIStarted })
	d3 := c.row(t, r3.ID).DeploymentID
	ds := c.deployments(t)
	if ds[0].ID != d3 || ds[0].Images["web"] != ciShopImage("v4") {
		t.Fatalf("latest deployment = %+v, want %s with v4", ds[0], d3)
	}
	for _, d := range ds {
		if d.Images["web"] == ciShopImage("v3") {
			t.Fatalf("the superseded deploy made deployment %s", d.ID)
		}
	}
	if s := state(r2.ID); s != store.CISuperseded {
		t.Fatalf("the second deploy is %s, want superseded still", s)
	}
}

func TestCIUnchangedRecreatesNothing(t *testing.T) {
	c := newCIFixture(t, nil)
	markDone(t, c.f, "shop")
	c.rule(t, "deploy-shop", nil)
	before, gen := c.deployments(t), c.generation(t)

	got := c.post(t, c.mintCI(t, nil), shopReq("v1")).accepted(t) // the live image
	c.tick(t)
	c.wantState(t, got.ID, store.CIUnchanged)
	if after := c.deployments(t); len(after) != len(before) {
		t.Fatalf("an unchanged deploy made a deployment: %d, then %d", len(before), len(after))
	}
	if g := c.generation(t); g != gen {
		t.Fatalf("an unchanged deploy changed the node's assignment: generation %d, then %d", gen, g)
	}
	es := c.entries(t, org, "ci.deploy.unchanged")
	if len(es) != 1 || es[0].Data["id"] != got.ID || es[0].Data["deployment"] != before[0].ID || es[0].Actor != "ci:deploy-shop" {
		t.Fatalf("ci.deploy.unchanged = %+v, want one of %s naming %s", es, got.ID, before[0].ID)
	}
	if v := c.follow(t, got.Follow); v.State != store.CIUnchanged || v.Deployment != nil {
		t.Fatalf("follow = %+v, want unchanged with no deployment", v)
	}

	// A changed image is no longer unchanged.
	next := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	c.tick(t)
	c.wantState(t, next.ID, store.CIStarted)
}

func TestCIQueueExpires(t *testing.T) {
	c := newCIFixture(t, nil) // shop's deployment stays running: stuck
	c.rule(t, "deploy-shop", nil)
	got := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	c.clock.Add(29 * time.Minute)
	c.tick(t)
	c.wantState(t, got.ID, store.CIQueued)
	c.clock.Add(2 * time.Minute)
	c.tick(t)
	c.wantState(t, got.ID, store.CIExpired)
	if es := c.entries(t, org, "ci.deploy.expired"); len(es) != 1 || es[0].Data["id"] != got.ID {
		t.Fatalf("ci.deploy.expired = %+v, want one of %s", es, got.ID)
	}
	// The stuck deployment ends; the expired deploy never starts.
	markDone(t, c.f, "shop")
	n := len(c.deployments(t))
	c.tick(t)
	if len(c.deployments(t)) != n {
		t.Fatal("an expired CI deploy started")
	}
}

func TestQueuedAfterTokenExpiryStillStarts(t *testing.T) {
	c := newCIFixture(t, nil)
	markDone(t, c.f, "shop")
	c.rule(t, "deploy-shop", nil)
	now := c.clock.Now().Unix()
	got := c.post(t, c.mintCI(t, map[string]any{"exp": now + 2}), shopReq("v2")).accepted(t)
	c.clock.Add(10 * time.Second)
	c.tick(t)
	c.wantState(t, got.ID, store.CIStarted)
}

func TestCIDeploymentRecordsSource(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	markDone(t, c.f, "shop")
	c.rule(t, "deploy-shop", nil)
	got := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	c.tick(t)
	row := c.wantState(t, got.ID, store.CIStarted)

	d, err := c.sc.Deployment(ctx, row.DeploymentID)
	if err != nil {
		t.Fatal(err)
	}
	if d.Source != "ci" || d.Commit != ciSHA || d.Actor != "ci:deploy-shop" {
		t.Fatalf("deployment = source %q commit %q actor %q, want ci, %s, ci:deploy-shop", d.Source, d.Commit, d.Actor, ciSHA)
	}
	runURL := "https://github.com/acme/shop/actions/runs/" + ciRunID + "/attempts/1"
	list, err := c.f.owner.Deployments(ctx, "shop", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) < 2 {
		t.Fatalf("deployments = %+v, want the person's and the CI's", list)
	}
	ci, person := list[0], list[len(list)-1]
	if ci.ID != d.ID || ci.Source != "ci" || ci.CI == nil || ci.CI.RunURL != runURL || ci.CI.Rule != "deploy-shop" ||
		ci.CI.SHA != ciSHA || ci.CI.Repository != "acme/shop" || ci.CI.RunAttempt != 1 {
		t.Fatalf("the CI deployment = %+v (CI %+v), want source ci, run %s", ci, ci.CI, runURL)
	}
	if person.Source != "cli" || person.CI != nil {
		t.Fatalf("the person's deployment = source %q, CI %+v, want cli and none", person.Source, person.CI)
	}
	st, err := c.f.owner.Deployment(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st.Source != "ci" || st.CI == nil || st.CI.RunURL != runURL {
		t.Fatalf("GET /v1/deployments/%s = %+v, want source ci and the run", d.ID, st)
	}
	es := c.entries(t, org, "deploy.start")
	start := es[len(es)-1]
	ciData, _ := start.Data["ci"].(map[string]any)
	if start.Data["deployment"] != d.ID || start.Data["source"] != "ci" || start.Actor != "ci:deploy-shop" || start.Source != "ci" ||
		ciData == nil || ciData["sha"] != ciSHA || ciData["rule"] != "deploy-shop" {
		t.Fatalf("deploy.start = %+v, want source ci and the run's provenance", start)
	}
	if _, ok := start.Data["rerun"]; ok {
		t.Fatalf("a first attempt is labelled a rerun: %+v", start.Data)
	}
}

func TestCIRerunLabelled(t *testing.T) {
	c := newCIFixture(t, nil)
	markDone(t, c.f, "shop")
	c.rule(t, "deploy-shop", nil)
	got := c.post(t, c.mintCI(t, map[string]any{"run_attempt": "2"}), shopReq("v2")).accepted(t)
	c.tick(t)
	row := c.wantState(t, got.ID, store.CIStarted)
	es := c.entries(t, org, "deploy.start")
	start := es[len(es)-1]
	if start.Data["deployment"] != row.DeploymentID || start.Data["rerun"] != "attempt 2" {
		t.Fatalf("deploy.start = %+v, want rerun: attempt 2", start.Data)
	}
}

func TestCIRuleChangedBeforeStart(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	markDone(t, c.f, "shop")
	const want = "the trust rule changed before this deploy started"
	cases := []struct {
		name   string
		change func()
	}{
		{"deleted", func() {
			if err := c.sc.DeleteCIRule(ctx, "cr-deploy-shop"); err != nil {
				t.Fatal(err)
			}
		}},
		{"disabled", func() { c.rule(t, "deploy-shop", func(r *store.CIRule) { r.Enabled = false }) }},
		{"another app", func() { c.rule(t, "deploy-shop", func(r *store.CIRule) { r.AppIDs = []string{c.blogID} }) }},
	}
	for _, tc := range cases {
		c.rule(t, "deploy-shop", nil)
		n := len(c.deployments(t))
		got := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
		tc.change()
		c.tick(t)
		if d := c.wantState(t, got.ID, store.CIFailed); d.Error != want || d.DeploymentID != "" {
			t.Fatalf("%s: the CI deploy = %+v, want failed: %s", tc.name, d, want)
		}
		if len(c.deployments(t)) != n {
			t.Fatalf("%s: a deploy of a changed rule started", tc.name)
		}
		if v := c.follow(t, got.Follow); v.State != store.CIFailed || v.Error != want {
			t.Fatalf("%s: follow = %+v, want failed: %s", tc.name, v, want)
		}
	}
	es := c.entries(t, org, "ci.deploy.failed")
	if len(es) != len(cases) || es[0].Data["error"] != want {
		t.Fatalf("ci.deploy.failed = %+v, want %d naming the rule's change", es, len(cases))
	}
}

func TestFollowCIReadsOnlyItsRow(t *testing.T) {
	c := newCIFixture(t, nil)
	markDone(t, c.f, "shop")
	c.rule(t, "deploy-shop", nil)
	c.rule(t, "deploy-blog", func(r *store.CIRule) { r.AppIDs = []string{c.blogID} })

	first := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	if v := c.follow(t, first.Follow); v.ID != first.ID || v.App != "shop" || v.State != store.CIQueued || v.Deployment != nil {
		t.Fatalf("follow before the queue = %+v, want %s queued", v, first.ID)
	}
	c.tick(t)
	row := c.wantState(t, first.ID, store.CIStarted)
	v := c.follow(t, first.Follow)
	if v.ID != first.ID || v.State != store.CIStarted || v.Deployment == nil || v.Deployment.ID != row.DeploymentID ||
		v.Deployment.State != DeployRunning || v.Deployment.Source != "ci" || v.Deployment.CI == nil || v.Deployment.CI.SHA != ciSHA {
		t.Fatalf("follow = %+v (deployment %+v), want %s started with %s", v, v.Deployment, first.ID, row.DeploymentID)
	}

	// Another deploy's handle reads that one only; this one still reads its own.
	other := c.post(t, c.mintCI(t, nil), CIDeployRequest{Org: org, App: "blog", Spec: blogSpec}).accepted(t)
	if v := c.follow(t, other.Follow); v.ID != other.ID || v.App != "blog" {
		t.Fatalf("the other handle reads %+v, want %s", v, other.ID)
	}
	if v := c.follow(t, first.Follow); v.ID != first.ID {
		t.Fatalf("the first handle reads %+v, want %s", v, first.ID)
	}

	// The handle is no token anywhere else.
	for _, path := range []string{"/v1/deployments/" + row.DeploymentID, "/v1/apps", "/v1/apps/shop/deployments"} {
		if code, body := c.get(t, first.Follow, path); code != http.StatusUnauthorized {
			t.Fatalf("GET %s with a follow handle = %d %s, want 401", path, code, body)
		}
	}
	// Nor is anything else a handle.
	for name, tok := range map[string]string{"none": "", "unknown": "sgf_" + strings.Repeat("a", 43),
		"the owner's token": c.f.owner.Token, "the token": c.mintCI(t, nil)} {
		code, body := c.get(t, tok, "/v1/ci/follow")
		if code != http.StatusUnauthorized || !strings.Contains(string(body), `"unauthenticated"`) {
			t.Fatalf("follow with %s = %d %s, want 401 unauthenticated", name, code, body)
		}
	}

	c.clock.Add(31 * time.Minute)
	if code, body := c.get(t, first.Follow, "/v1/ci/follow"); code != http.StatusUnauthorized {
		t.Fatalf("follow after 31 minutes = %d %s, want 401", code, body)
	}
	for _, e := range c.f.auditActions(t) {
		if s := e.Action + e.Target + toJSON(t, e.Data); strings.Contains(s, first.Follow) || strings.Contains(s, other.Follow) {
			t.Fatalf("a follow handle in audit entry %+v", e)
		}
	}
}

func TestCIReachesOnlyItsRoutes(t *testing.T) {
	c := newCIFixture(t, nil)
	c.rule(t, "deploy-shop", nil)
	accepted := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	creds := map[string]string{"an OIDC token": c.mintCI(t, nil), "a follow handle": accepted.Follow}
	n := 0
	for _, rt := range routeTable {
		if slices.Contains(ciRoutes, rt.pattern) || rt.access.kind == byNobody {
			continue // the CI routes read their own credential; the others read none
		}
		n++
		method, path := concretePath(rt.pattern)
		body := ""
		if method != http.MethodGet && method != http.MethodDelete {
			body = "{}"
		}
		for name, tok := range creds {
			if code, out := c.send(t, tok, method, path, body); code != http.StatusUnauthorized {
				t.Errorf("%s with %s = %d %s, want 401", rt.pattern, name, code, out)
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d routes checked", n)
	}
	for _, p := range ciRoutes {
		if !slices.ContainsFunc(routeTable, func(rt route) bool { return rt.pattern == p && rt.access == anyone }) {
			t.Errorf("CI route %s is not an anyone route of the table", p)
		}
	}
}

// A deploy accepted while the queue starts an older one of the app
// supersedes it: the older one's deploy finds it no longer queued in its
// transaction, deploys nothing and leaves it superseded; the newer one
// starts at the next pass.
func TestCISupersededWhileStarting(t *testing.T) {
	c := newCIFixture(t, nil)
	markDone(t, c.f, "shop")
	c.rule(t, "deploy-shop", nil)
	old := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	var newer CIDeployResponse
	hook := func() {
		c.svc.beforeDeployTx.Store(nil)
		newer = c.post(t, c.mintCI(t, nil), shopReq("v3")).accepted(t)
	}
	c.svc.beforeDeployTx.Store(&hook)
	defer c.svc.beforeDeployTx.Store(nil)
	n := len(c.deployments(t))
	c.tick(t)
	if d := c.wantState(t, old.ID, store.CISuperseded); d.DeploymentID != "" {
		t.Fatalf("the superseded deploy = %+v, want no deployment", d)
	}
	if len(c.deployments(t)) != n {
		t.Fatal("a superseded CI deploy made a deployment")
	}
	if es := c.entries(t, org, "deploy.failed"); len(es) != 0 {
		t.Fatalf("deploy.failed = %+v, want none: nothing failed", es)
	}
	c.tick(t)
	row := c.wantState(t, newer.ID, store.CIStarted)
	if ds := c.deployments(t); ds[0].ID != row.DeploymentID || ds[0].Images["web"] != ciShopImage("v3") {
		t.Fatalf("latest deployment = %+v, want the newer deploy's", ds[0])
	}
}

// A person's deploy begun after the queue saw the app idle, before the CI
// deploy's transaction, is not superseded by it: the CI deploy finds the
// person's deployment running in its transaction, deploys nothing and
// stays queued, and starts once the person's deployment is done.
func TestCIWaitsForADeployBegunWhileStarting(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	markDone(t, c.f, "shop")
	c.rule(t, "deploy-shop", nil)
	got := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	var person string
	hook := func() {
		c.svc.beforeDeployTx.Store(nil)
		var err error
		if person, err = c.f.owner.Deploy(ctx, "shop", ciShopSpec, map[string]string{"web": ciShopImage("v5")}); err != nil {
			t.Error(err)
		}
	}
	c.svc.beforeDeployTx.Store(&hook)
	defer c.svc.beforeDeployTx.Store(nil)
	c.tick(t)
	if d := c.wantState(t, got.ID, store.CIQueued); d.DeploymentID != "" {
		t.Fatalf("the waiting CI deploy = %+v, want no deployment", d)
	}
	ds := c.deployments(t)
	if ds[0].ID != person || ds[0].State != DeployRunning || ds[0].Images["web"] != ciShopImage("v5") {
		t.Fatalf("latest deployment = %+v, want the person's %s running", ds[0], person)
	}
	if es := c.entries(t, org, "deploy.failed"); len(es) != 0 {
		t.Fatalf("deploy.failed = %+v, want none: the CI deploy waits", es)
	}
	c.tick(t) // the person's deployment still runs
	c.wantState(t, got.ID, store.CIQueued)

	markDone(t, c.f, "shop")
	c.tick(t)
	row := c.wantState(t, got.ID, store.CIStarted)
	if ds := c.deployments(t); ds[0].ID != row.DeploymentID || ds[0].Images["web"] != ciShopImage("v2") {
		t.Fatalf("latest deployment = %+v, want the CI deploy's", ds[0])
	}
	if d, err := c.sc.Deployment(ctx, person); err != nil || d.State != DeployDone {
		t.Fatalf("the person's deployment = %+v %v, want done", d, err)
	}
}

// A deploy refused for a change mid-way (the retry code) leaves the CI
// deploy queued for the next pass, which starts it.
func TestCIRetryStaysQueued(t *testing.T) {
	c := newCIFixture(t, nil)
	markDone(t, c.f, "shop")
	c.rule(t, "deploy-shop", nil)
	snap, err := c.svc.snapshot(context.Background(), org)
	if err != nil {
		t.Fatal(err)
	}
	was := snap.Ingress.Node
	got := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	hook := func() {
		c.svc.beforeDeployTx.Store(nil)
		mustSaveSettings(t, c.f, map[string]any{"ingress.node": "edge"}, false)
	}
	c.svc.beforeDeployTx.Store(&hook)
	defer c.svc.beforeDeployTx.Store(nil)
	n := len(c.deployments(t))
	c.tick(t)
	if d := c.wantState(t, got.ID, store.CIQueued); d.Error != "" {
		t.Fatalf("the retried CI deploy = %+v, want queued with no error", d)
	}
	if len(c.deployments(t)) != n {
		t.Fatal("a retried CI deploy made a deployment")
	}
	if es := c.entries(t, org, "ci.deploy.failed"); len(es) != 0 {
		t.Fatalf("ci.deploy.failed = %+v, want none", es)
	}
	mustSaveSettings(t, c.f, map[string]any{"ingress.node": was}, false)
	c.tick(t)
	c.wantState(t, got.ID, store.CIStarted)
}

// A row whose stored request cannot be read fails, as an internal error
// logged with its id, rather than failing every pass.
func TestCIUnreadableRowFails(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	markDone(t, c.f, "shop")
	c.rule(t, "deploy-shop", nil)
	got := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	row := c.row(t, got.ID)
	row.Request = []byte("[]")
	if err := c.sc.PutCIDeploy(ctx, row); err != nil {
		t.Fatal(err)
	}
	n := len(c.deployments(t))
	c.tick(t) // no error: the row is failed, not tried again
	d := c.wantState(t, got.ID, store.CIFailed)
	if !regexp.MustCompile(`^internal error \([^)]+\)$`).MatchString(d.Error) {
		t.Fatalf("error = %q, want internal error (<id>)", d.Error)
	}
	if len(c.deployments(t)) != n {
		t.Fatal("an unreadable CI deploy made a deployment")
	}
	if es := c.entries(t, org, "ci.deploy.failed"); len(es) != 1 || es[0].Data["error"] != d.Error {
		t.Fatalf("ci.deploy.failed = %+v, want one with %q", es, d.Error)
	}
}

// A row's ci.deploy.* entry names the rule and the app as they are now,
// as deploy.start does, after both were renamed since the acceptance.
func TestCIFinishAuditsCurrentNames(t *testing.T) {
	c := newCIFixture(t, nil)
	ctx := context.Background()
	markDone(t, c.f, "shop")
	c.rule(t, "deploy-shop", nil)
	got := c.post(t, c.mintCI(t, nil), shopReq("v2")).accepted(t)
	if _, err := c.f.owner.RenameApp(ctx, "shop", "store"); err != nil {
		t.Fatal(err)
	}
	c.rule(t, "deploy-shop", func(r *store.CIRule) { r.Name, r.Enabled = "deploy-store", false })
	c.tick(t)
	c.wantState(t, got.ID, store.CIFailed)
	es := c.entries(t, org, "ci.deploy.failed")
	if len(es) != 1 || es[0].Actor != "ci:deploy-store" || es[0].Target != "store" || es[0].AppID != c.shopID {
		t.Fatalf("ci.deploy.failed = %+v, want one as ci:deploy-store about store", es)
	}
}
