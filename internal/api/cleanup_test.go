package api

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// cleanupState is node's pending requests and the number of cleanup runs
// on the box.
func cleanupState(t *testing.T, f *fixture, nodeID string) ([]string, int) {
	t.Helper()
	ctx := context.Background()
	pending, err := f.st.PendingCleanupRequests(ctx, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	var runs int
	if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM cleanup_runs`).Scan(&runs); err != nil {
		t.Fatal(err)
	}
	return pending, runs
}

// platformAudit is the platform log's entries of action.
func platformAudit(t *testing.T, f *fixture, action string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, platformOrg), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// Two requests for one node are both pending, oldest first, through the
// node's orders; a result naming the first finishes only it.
func TestCleanupRequestsQueue(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	first, err := svc.RequestCleanup(ctx, grantOp(), "box")
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.RequestCleanup(ctx, grantOp(), "box")
	if err != nil {
		t.Fatal(err)
	}
	orders, err := f.node.CleanupOrders(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(orders.Requests, []string{first, second}) {
		t.Fatalf("requests = %v, want [%s %s]", orders.Requests, first, second)
	}
	if orders.Policy != (model.CleanupPolicy{Time: "04:00", Threshold: 80, Keep: 3}) {
		t.Errorf("policy = %+v, want the defaults", orders.Policy)
	}
	if err := f.node.ReportCleanup(ctx, f.nodeID, model.CleanupResult{RunID: "run-1", RequestID: first, OK: true}); err != nil {
		t.Fatal(err)
	}
	if orders, err = f.node.CleanupOrders(ctx, f.nodeID); err != nil || !slices.Equal(orders.Requests, []string{second}) {
		t.Errorf("requests after the first run = %v %v, want [%s]", orders.Requests, err, second)
	}
	// A retried report changes nothing and audits nothing again.
	if err := f.node.ReportCleanup(ctx, f.nodeID, model.CleanupResult{RunID: "run-1", RequestID: first, OK: true}); err != nil {
		t.Errorf("a retried report: %v", err)
	}
	if es := platformAudit(t, f, "cleanup.run"); len(es) != 1 {
		t.Errorf("cleanup.run entries = %d, want 1", len(es))
	}
	if es := platformAudit(t, f, "cleanup.request"); len(es) != 2 || es[0].Target != f.nodeID {
		t.Errorf("cleanup.request entries = %+v", es)
	}

	// The status shows the node's pending request and its run.
	views, err := svc.CleanupStatus(ctx, grantOp())
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 || views[0].Node != "box" || views[0].Pending != 1 || len(views[0].Runs) != 1 || views[0].Runs[0].RunID != "run-1" {
		t.Errorf("status = %+v", views)
	}
	// A new setting reaches the orders at once.
	if _, err := svc.SaveSettings(ctx, grantOp(), settingsRequest(t, map[string]any{
		"cleanup.time": "02:15", "cleanup.threshold": 90, "cleanup.keep": 5}), false); err != nil {
		t.Fatal(err)
	}
	if orders, err = f.node.CleanupOrders(ctx, f.nodeID); err != nil || orders.Policy != (model.CleanupPolicy{Time: "02:15", Threshold: 90, Keep: 5}) {
		t.Errorf("policy after a save = %+v %v", orders.Policy, err)
	}
}

// Only an operator asks for or reads cleanups; a node that does not exist
// is not found.
func TestCleanupNeedsOperator(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	if _, err := svc.RequestCleanup(ctx, adminOf(org), "box"); kindOf(err) != KindForbidden {
		t.Errorf("RequestCleanup by an admin = %v, want forbidden", err)
	}
	if _, err := svc.CleanupStatus(ctx, adminOf(org)); kindOf(err) != KindForbidden {
		t.Errorf("CleanupStatus by an admin = %v, want forbidden", err)
	}
	if _, err := svc.RequestCleanup(ctx, grantOp(), "nowhere"); kindOf(err) != KindNotFound {
		t.Errorf("RequestCleanup of no node = %v, want not found", err)
	}
	if pending, runs := cleanupState(t, f, f.nodeID); len(pending) != 0 || runs != 0 {
		t.Errorf("state = %v, %d", pending, runs)
	}
	// The fixture's owner holds the operator flag: over HTTP it asks.
	if id, err := f.owner.RequestCleanup(ctx, "box"); err != nil || !strings.HasPrefix(id, "cr-") {
		t.Errorf("the operator's request over HTTP = %q %v", id, err)
	}
}

// Node B posting a result for node A's request is not found and changes
// nothing; node A's own result still finishes it.
func TestCleanupResultOtherNodeRefused(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	b, bID := registerNodeNamed(t, f, "box2")
	id, err := f.srv.Service().RequestCleanup(ctx, grantOp(), "box")
	if err != nil {
		t.Fatal(err)
	}
	res := model.CleanupResult{RunID: "run-b", RequestID: id, OK: true,
		Removed: []model.RemovedImage{{Ref: "nginx:1.26", ID: "sha256:aa", SizeBytes: 10}}, FreedBytes: 10}
	err = b.ReportCleanup(ctx, bID, res)
	if e, ok := err.(*Error); !ok || e.Status != http.StatusNotFound {
		t.Fatalf("node B's result for node A's request = %v, want 404", err)
	}
	if pending, runs := cleanupState(t, f, f.nodeID); !slices.Equal(pending, []string{id}) || runs != 0 {
		t.Errorf("after node B's result: pending %v, runs %d", pending, runs)
	}
	if es := platformAudit(t, f, "cleanup.run"); len(es) != 0 {
		t.Errorf("node B's refused result was audited: %+v", es)
	}
	if err := b.ReportCleanup(ctx, f.nodeID, res); kindOfHTTP(err) != http.StatusForbidden {
		t.Errorf("node B under node A's id = %v, want 403", err)
	}
	// A run of node A's id, posted by node B, is not found either.
	if err := f.node.ReportCleanup(ctx, f.nodeID, model.CleanupResult{RunID: "run-a", OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := b.ReportCleanup(ctx, bID, model.CleanupResult{RunID: "run-a", OK: false, Error: "forged"}); kindOfHTTP(err) != http.StatusNotFound {
		t.Errorf("node B reusing node A's run id = %v, want 404", err)
	}
	runs, err := f.st.CleanupRuns(ctx, f.nodeID, 10)
	if err != nil || len(runs) != 1 || !runs[0].OK {
		t.Errorf("node A's runs = %+v %v", runs, err)
	}
	if err := f.node.ReportCleanup(ctx, f.nodeID, res); err != nil {
		t.Fatalf("node A's own result: %v", err)
	}
	if pending, _ := cleanupState(t, f, f.nodeID); len(pending) != 0 {
		t.Errorf("after node A's result: pending %v", pending)
	}
}

// markDoneAt marks orgID's app's latest deployment done, started at at.
func markDoneAt(t *testing.T, f *fixture, orgID, app string, at time.Time) {
	t.Helper()
	ctx := context.Background()
	deps, err := allApps(f.st, orgID).Deployments(ctx, app)
	if err != nil || len(deps) == 0 {
		t.Fatalf("deployments: %v %v", deps, err)
	}
	d := deps[0]
	d.State, d.StartedAt, d.FinishedAt = DeployDone, at, at
	if err := allApps(f.st, orgID).PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
}

const shopV1 = "name: shop\nservices:\n  web:\n    image: nginx:1.27\n"
const shopV2 = "name: shop\nservices:\n  web:\n    image: nginx:1.28\n"

// The history for a node holds the apps of the organisations granted it,
// never another node's app, with each service's refs newest first: a
// build's image as given, a spec image, and a postgres resource's image
// under resource:<name>. A failed deployment is not listed.
func TestCleanupImagesOnlyGrantedOrgs(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	joinTok, err := CreateJoinToken(ctx, f.st, f.log, acme.ID, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, joinTok, NodeInfo{
		Name: "far", Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 2, MemoryMB: 4096,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	far := testClient(t, f.http.URL, reg.NodeToken)
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	markDoneAt(t, f, org, "galerie", t0)
	deployAs(t, f, org, "shop", shopV1, nil)
	markDoneAt(t, f, org, "shop", t0.Add(time.Hour))
	deployAs(t, f, org, "shop", shopV2, nil)
	markDoneAt(t, f, org, "shop", t0.Add(2*time.Hour))
	// A failed deployment names an image no rollback goes back to.
	deployAs(t, f, org, "shop", "name: shop\nservices:\n  web:\n    image: nginx:broken\n", nil)
	deps, err := allApps(f.st, org).Deployments(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	deps[0].State, deps[0].StartedAt = DeployFailed, t0.Add(3*time.Hour)
	if err := allApps(f.st, org).PutDeployment(ctx, deps[0]); err != nil {
		t.Fatal(err)
	}
	// A running one's image is listed apart: it takes no done one's place.
	deployAs(t, f, org, "shop", "name: shop\nservices:\n  web:\n    image: nginx:next\n", nil)
	deployAs(t, f, acme.ID, "shop", "name: shop\nservices:\n  web:\n    image: registry.example.net/acme/shop:7\n", nil)
	markDoneAt(t, f, acme.ID, "shop", t0)

	got, err := f.node.CleanupImages(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.ImageHistory{
		{Org: org, App: "galerie", Service: "api", Refs: []string{galerieImages["api"]}},
		{Org: org, App: "galerie", Service: "caddy", Refs: []string{galerieImages["caddy"]}},
		{Org: org, App: "galerie", Service: "resource:db", Refs: []string{"postgres:17-alpine"}},
		{Org: org, App: "galerie", Service: "web", Refs: []string{galerieImages["web"]}},
		{Org: org, App: "shop", Service: "web", Refs: []string{"nginx:1.28", "nginx:1.27"}, Running: []string{"nginx:next"}},
	}
	if !reflect.DeepEqual(got.History, want) {
		t.Errorf("box's history =\n%+v\nwant\n%+v", got.History, want)
	}
	gotFar, err := far.CleanupImages(ctx, reg.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	wantFar := []model.ImageHistory{{Org: acme.ID, App: "shop", Service: "web", Refs: []string{"registry.example.net/acme/shop:7"}}}
	if !reflect.DeepEqual(gotFar.History, wantFar) {
		t.Errorf("far's history = %+v, want %+v", gotFar.History, wantFar)
	}
	// Neither node reads the other's history under the other's id.
	if _, err := far.CleanupImages(ctx, f.nodeID); kindOfHTTP(err) != http.StatusForbidden {
		t.Errorf("far reading box's history = %v, want 403", err)
	}
}

// A failed run raises cleanup.failed, a box event of the node carrying
// the agent's error, to the operators; a run that succeeded raises
// nothing.
func TestCleanupFailedRaised(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if err := f.node.ReportCleanup(ctx, f.nodeID, model.CleanupResult{RunID: "run-ok", OK: true}); err != nil {
		t.Fatal(err)
	}
	if es := ofKind(outbox(t, f, org, true), "cleanup.failed"); len(es) != 0 {
		t.Fatalf("a good run raised %+v", es)
	}
	if err := f.node.ReportCleanup(ctx, f.nodeID, model.CleanupResult{RunID: "run-bad", OK: false,
		Error: "untag nginx:1.26: conflict: image is in use"}); err != nil {
		t.Fatal(err)
	}
	es := ofKind(outbox(t, f, org, true), "cleanup.failed")
	if len(es) != 1 || !es[0].Box || es[0].AppID != "" || es[0].NodeID != f.nodeID ||
		es[0].Body != "untag nginx:1.26: conflict: image is in use" || es[0].Title != "node box: image cleanup failed" {
		t.Fatalf("cleanup.failed = %+v", es)
	}
	if app := ofKind(outbox(t, f, org, false), "cleanup.failed"); len(app) != 0 {
		t.Errorf("cleanup.failed as an organisation's event: %+v", app)
	}
}

// cleanup.run lists the refs and sizes a run removed, its freed bytes, and
// on a failure the agent's error; it is the platform log's, never an
// organisation's.
func TestCleanupAudit(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	res := model.CleanupResult{RunID: "run-1", OK: true, FreedBytes: 300, Kept: map[string]int{"in_use": 4},
		Removed: []model.RemovedImage{
			{Ref: "registry.example.net/shop/web:v1", ID: "sha256:aa", SizeBytes: 100},
			{Ref: "registry.example.net/shop/web@sha256:bb", ID: "sha256:bb", SizeBytes: 200},
		}}
	if err := f.node.ReportCleanup(ctx, f.nodeID, res); err != nil {
		t.Fatal(err)
	}
	es := platformAudit(t, f, "cleanup.run")
	if len(es) != 1 {
		t.Fatalf("cleanup.run entries = %+v", es)
	}
	e := es[0]
	data := toJSON(t, e.Data)
	for _, want := range []string{`"ref":"registry.example.net/shop/web:v1"`, `"size_bytes":100`,
		`"ref":"registry.example.net/shop/web@sha256:bb"`, `"size_bytes":200`, `"freed_bytes":300`, `"node":"box"`, `"ok":true`, `"kept":{"in_use":4}`} {
		if !strings.Contains(data, want) {
			t.Errorf("cleanup.run data %s lacks %s", data, want)
		}
	}
	if e.Target != f.nodeID || e.Actor != "node:box" {
		t.Errorf("entry = %+v", e)
	}
	for _, a := range f.auditActions(t) {
		if strings.HasPrefix(a.Action, "cleanup.") {
			t.Errorf("the default organisation's log holds %s", a.Action)
		}
	}
	if err := f.node.ReportCleanup(ctx, f.nodeID, model.CleanupResult{RunID: "run-2", Error: "engine unreachable"}); err != nil {
		t.Fatal(err)
	}
	es = platformAudit(t, f, "cleanup.run")
	if len(es) != 2 || !strings.Contains(toJSON(t, es[1].Data), `"error":"engine unreachable"`) {
		t.Errorf("the failed run's entry = %+v", es)
	}
}

// A report no run makes is refused before anything is stored.
func TestCleanupResultChecked(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	for name, r := range map[string]model.CleanupResult{
		"no run id":      {OK: true},
		"bad run id":     {RunID: "a b", OK: true},
		"bad request id": {RunID: "r", RequestID: "../x", OK: true},
		"bad reason":     {RunID: "r", OK: true, Kept: map[string]int{"a <b>": 1}},
		"negative kept":  {RunID: "r", OK: true, Kept: map[string]int{"in_use": -1}},
		"negative bytes": {RunID: "r", OK: true, FreedBytes: -1},
		"empty ref":      {RunID: "r", OK: true, Removed: []model.RemovedImage{{ID: "sha256:aa"}}},
	} {
		if err := f.node.ReportCleanup(ctx, f.nodeID, r); kindOfHTTP(err) != http.StatusBadRequest {
			t.Errorf("%s: %v, want 400", name, err)
		}
	}
	if _, runs := cleanupState(t, f, f.nodeID); runs != 0 {
		t.Errorf("%d runs stored", runs)
	}
	long := model.CleanupResult{RunID: "r-long", Error: strings.Repeat("é", cleanupMaxErrorLen)}
	if err := f.node.ReportCleanup(ctx, f.nodeID, long); err != nil {
		t.Fatal(err)
	}
	runs, err := f.st.CleanupRuns(ctx, f.nodeID, 1)
	if err != nil || len(runs) != 1 || len(runs[0].Error) > cleanupMaxErrorLen || !strings.HasPrefix(long.Error, runs[0].Error) {
		t.Errorf("a long error was kept as %d bytes: %v", len(runs[0].Error), err)
	}
}

// historyRefs is one service's refs in the history f's node reads.
func historyRefs(t *testing.T, f *fixture, orgID, app, service string) []string {
	t.Helper()
	in, err := f.node.CleanupImages(context.Background(), f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Incomplete) != 0 {
		t.Errorf("incomplete = %+v", in.Incomplete)
	}
	for _, h := range in.History {
		if h.Org == orgID && h.App == app && h.Service == service {
			return h.Refs
		}
	}
	return nil
}

// The deployments made before a rename or a move stay in the history,
// under the app's name and organisation now, and none under the old ones.
func TestCleanupHistoryFollowsRenameAndMove(t *testing.T) {
	newer := map[string]string{"api": "ghcr.io/x/galerie-api@sha256:ddd", "web": galerieImages["web"], "caddy": galerieImages["caddy"]}
	var want []string // newest first, the first from setup's second deploy
	setup := func(t *testing.T, f *fixture) {
		t.Helper()
		markDoneAt(t, f, org, "galerie", time.Now().Add(-2*time.Hour))
		first := historyRefs(t, f, org, "galerie", "api")
		if len(first) != 1 || first[0] == newer["api"] {
			t.Fatalf("the first deployment's refs = %v", first)
		}
		want = []string{newer["api"], first[0]}
		if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), newer); err != nil {
			t.Fatal(err)
		}
		markDoneAt(t, f, org, "galerie", time.Now().Add(-time.Hour))
		if got := historyRefs(t, f, org, "galerie", "api"); !slices.Equal(got, want) {
			t.Fatalf("before: %v, want %v", got, want)
		}
	}
	check := func(t *testing.T, f *fixture, orgID string) {
		t.Helper()
		if got := historyRefs(t, f, orgID, "perline", "api"); !slices.Equal(got, want) {
			t.Errorf("after, as perline: %v, want %v", got, want)
		}
		if got := historyRefs(t, f, orgID, "perline", "resource:db"); len(got) != 2 {
			t.Errorf("after, perline's db: %v, want both deployments'", got)
		}
		if got := historyRefs(t, f, org, "galerie", "api"); got != nil {
			t.Errorf("after, as galerie: %v, want none", got)
		}
	}
	t.Run("rename", func(t *testing.T) {
		f := galerieToRename(t, false, nil)
		setup(t, f)
		if _, err := f.owner.RenameApp(context.Background(), "galerie", "perline"); err != nil {
			t.Fatal(err)
		}
		check(t, f, org)
	})
	t.Run("move", func(t *testing.T) {
		r := newMoveRig(t, nil)
		setup(t, r.fixture)
		r.move(t, "perline")
		check(t, r.fixture, r.acme.ID)
	})
}

// An app with a stored spec that cannot be read is sent as incomplete (the
// node then keeps all its images), is logged once without the spec's text,
// and leaves the other apps' history as it was.
func TestCleanupHistoryIncomplete(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	deployAs(t, f, org, "shop", shopV1, nil)
	markDoneAt(t, f, org, "shop", time.Now().Add(-time.Hour))
	deployAs(t, f, org, "blog", blogSpec, nil)
	markDoneAt(t, f, org, "blog", time.Now())
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE specs SET raw=? WHERE app='shop'`, []byte("typed-c4nary: [")); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)
	for range 2 {
		in, err := f.node.CleanupImages(ctx, f.nodeID)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(in.Incomplete, []model.AppRef{{Org: org, App: "shop"}}) {
			t.Errorf("incomplete = %+v, want shop", in.Incomplete)
		}
		if len(in.History) != 1 || in.History[0].App != "blog" {
			t.Errorf("history = %+v, want blog's", in.History)
		}
	}
	log.SetOutput(prev)
	if out := buf.String(); strings.Count(out, "cannot be read") != 1 || strings.Contains(out, "typed-c4nary") {
		t.Errorf("log = %q, want one line without the spec", out)
	}
}
