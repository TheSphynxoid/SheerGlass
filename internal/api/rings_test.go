package api

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// The privileged ring: every /v1/platform/ route is operator-only and
// private, and the operator routes outside it are exactly the ones R2 moves.
func TestPlatformRoutesNeedOperator(t *testing.T) {
	// Operator routes outside /v1/platform/ until R2 moves them. A new entry
	// here is a decision, not a convenience: it fails this test.
	r2 := []string{"POST /v1/upgrades", "POST /v1/update", "POST /v1/update/check", "POST /v1/join-tokens"}
	for _, rt := range routeTable {
		_, path, _ := strings.Cut(rt.pattern, " ")
		if strings.HasPrefix(path, "/v1/platform/") {
			if rt.access != operatorOnly {
				t.Errorf("%s: access %+v, want operatorOnly", rt.pattern, rt.access)
			}
			if rt.class != ClassPrivate {
				t.Errorf("%s: class %v, want ClassPrivate", rt.pattern, rt.class)
			}
			continue
		}
		if rt.access.operator() && !slices.Contains(r2, rt.pattern) {
			t.Errorf("%s needs the operator flag but is outside /v1/platform/ and not in the R2 list", rt.pattern)
		}
	}
	for _, p := range r2 {
		i := slices.IndexFunc(routeTable, func(rt route) bool { return rt.pattern == p })
		if i < 0 || !routeTable[i].access.operator() {
			t.Errorf("R2 list entry %s is not an operator route", p)
		}
	}
}

// nodeSelf lists the nodeOnly routes that take no id but the node's own:
// the node reads or reports only what is its own by construction.
var nodeSelf = []string{
	"GET /v1/nodes/{id}/assignment",
	"GET /v1/nodes/{id}/registry-login",
	"POST /v1/nodes/{id}/report",
	"GET /v1/nodes/{id}/backup-requests",
	"GET /v1/nodes/{id}/runs",
	"GET /v1/nodes/{id}/cleanup",
	"GET /v1/nodes/{id}/cleanup/images",
	// Names organisations, never another node's work: TestNodeSeesOnlyGrantedLogs.
	"POST /v1/nodes/{id}/audit-witness",
}

// nodeCall sends one request as token and returns the status.
func nodeCall(t *testing.T, f *fixture, method, path, token, body string, header map[string]string) int {
	t.Helper()
	req, err := http.NewRequest(method, f.http.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// The node ring: work handed to node A is not reachable from node B of the
// same organisation, nor from a node of another organisation.
func TestNodeRoutesActOnlyOnOwnWork(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	b, bID := registerNodeNamed(t, f, "box2")
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	joinTok, err := CreateJoinToken(ctx, f.st, f.log, "acme", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, joinTok, NodeInfo{
		Name: "far", Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 2, MemoryMB: 4096,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	cID, cTok := reg.NodeID, reg.NodeToken

	// Work for node A: a run, a copy and a log read handed to it, an import
	// asked of it and a backup job it holds.
	run, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	if nr, err := f.node.NodeRuns(ctx, f.nodeID, 8); err != nil || len(nr.Runs) != 1 || nr.Runs[0].ID != run.ID {
		t.Fatalf("node A's runs %+v %v", nr, err)
	}
	copyCh := startCopy(ctx, f, "media", "a.txt", 0)
	cp := nextCopy(t, f.node, f.nodeID)
	logsCh := startLogs(ctx, f, "", f.nodeID)
	lg := nextLogs(t, f.node, f.nodeID)
	imp, err := f.owner.Import(ctx, "galerie", "db", pgImportReq)
	if err != nil {
		t.Fatal(err)
	}
	importBody := toJSON(t, ImportResult{RequestID: imp, App: "galerie", Resource: "db", Kind: backup.ImportPostgres, OK: true})
	backupBody := toJSON(t, BackupResult{App: "galerie", Resource: "db", Target: "local", Kind: backup.KindBackup, OK: true, At: time.Now().UTC()})
	if err := f.st.PutCleanupRequest(ctx, "cr-a", f.nodeID, "op", time.Now()); err != nil {
		t.Fatal(err)
	}
	cleanupRes := model.CleanupResult{RunID: "run-a", RequestID: "cr-a", OK: true}
	cleanupBody := toJSON(t, cleanupRes)

	repl := strings.NewReplacer("{run}", run.ID, "{copy}", cp.ID, "{req}", lg.ID)
	file := map[string]string{HeaderCopyKind: CopyFile}
	type nodeCase struct {
		pattern, body string
		header        map[string]string
	}
	cases := []nodeCase{
		{"POST /v1/nodes/{id}/runs/{run}/started", "", nil},
		{"POST /v1/nodes/{id}/runs/{run}/output?offset=0", "x", nil},
		{"POST /v1/nodes/{id}/runs/{run}/finish", `{"state":"failed"}`, nil},
		{"POST /v1/nodes/{id}/copies/{copy}", "forged", file},
		{"POST /v1/nodes/{id}/logs/{req}", "forged\n", nil},
		{"POST /v1/nodes/{id}/imports", importBody, nil},
		{"POST /v1/nodes/{id}/backups", backupBody, nil},
		{"POST /v1/nodes/{id}/cleanup", cleanupBody, nil},
	}

	// Every nodeOnly route is either in the table or acts on the node alone.
	covered := func(pattern string) bool {
		return slices.ContainsFunc(cases, func(c nodeCase) bool {
			base, _, _ := strings.Cut(c.pattern, "?")
			return base == pattern
		})
	}
	for _, rt := range routeTable {
		if rt.access != nodeOnly || slices.Contains(nodeSelf, rt.pattern) {
			continue
		}
		if !covered(rt.pattern) {
			t.Errorf("%s is a nodeOnly route in neither the table nor nodeSelf: add it to one", rt.pattern)
		}
	}
	for _, p := range nodeSelf {
		if !slices.ContainsFunc(routeTable, func(rt route) bool { return rt.pattern == p && rt.access == nodeOnly }) {
			t.Errorf("nodeSelf entry %s is not a nodeOnly route", p)
		}
	}

	cleanupState := func() string {
		t.Helper()
		pending, err := f.st.PendingCleanupRequests(ctx, f.nodeID)
		if err != nil {
			t.Fatal(err)
		}
		var runs int
		if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM cleanup_runs`).Scan(&runs); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("pending %v, runs %d", pending, runs)
	}
	cleanup0 := cleanupState()
	if cleanup0 != "pending [cr-a], runs 0" {
		t.Fatalf("setup: cleanup %s", cleanup0)
	}
	snapshot := func() (store.Run, int, int, ImportStatus, int) {
		row, err := allApps(f.st, org).Run(ctx, run.ID)
		if err != nil {
			t.Fatal(err)
		}
		st, err := f.owner.ImportStatus(ctx, imp)
		if err != nil {
			t.Fatal(err)
		}
		var runs int
		if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_runs`).Scan(&runs); err != nil {
			t.Fatal(err)
		}
		return row, pendingCopies(f), pendingLogReads(f), *st, runs
	}
	row0, copies0, logs0, imp0, runs0 := snapshot()
	if copies0 != 1 || logs0 != 1 || imp0.State != ImportPending {
		t.Fatalf("setup: %d copies, %d log reads, import %s", copies0, logs0, imp0.State)
	}

	callers := []struct{ name, id, token string }{
		{"node of the same organisation", bID, b.Token},
		{"node of another organisation", cID, cTok},
	}
	for _, c := range cases {
		method, tmpl, _ := strings.Cut(c.pattern, " ")
		tmpl = repl.Replace(tmpl)
		for _, who := range callers {
			// Under its own id the work is not its own.
			own := strings.Replace(tmpl, "{id}", who.id, 1)
			if got := nodeCall(t, f, method, own, who.token, c.body, c.header); got < 400 || got >= 500 {
				t.Errorf("%s as the %s under its own id: %d, want a refusal", c.pattern, who.name, got)
			}
			// Under node A's id it is not the node of the token.
			theirs := strings.Replace(tmpl, "{id}", f.nodeID, 1)
			if got := nodeCall(t, f, method, theirs, who.token, c.body, c.header); got != http.StatusForbidden {
				t.Errorf("%s as the %s under node A's id: %d, want 403", c.pattern, who.name, got)
			}
		}
	}

	row1, copies1, logs1, imp1, runs1 := snapshot()
	if !reflect.DeepEqual(row0, row1) {
		t.Errorf("the run changed:\nbefore %+v\nafter  %+v", row0, row1)
	}
	if copies1 != copies0 || logs1 != logs0 || imp1.State != ImportPending || runs1 != runs0 {
		t.Errorf("state changed: copies %d->%d, log reads %d->%d, import %s, backup runs %d->%d",
			copies0, copies1, logs0, logs1, imp1.State, runs0, runs1)
	}

	if got := cleanupState(); got != cleanup0 {
		t.Errorf("cleanup changed: %s -> %s", cleanup0, got)
	}

	// Node A itself can still do all of it: the refusals were about the
	// caller, not the requests.
	if err := f.node.ReportCleanup(ctx, f.nodeID, cleanupRes); err != nil {
		t.Errorf("node A's cleanup result: %v", err)
	}
	if got := cleanupState(); got != "pending [], runs 1" {
		t.Errorf("after node A's cleanup result: %s", got)
	}
	if err := f.node.RunStarted(ctx, f.nodeID, run.ID); err != nil {
		t.Errorf("node A starting its run: %v", err)
	}
	if n, err := f.node.AppendRunOutput(ctx, f.nodeID, run.ID, 0, []byte("x")); err != nil || n != 1 {
		t.Errorf("node A's output: %d %v", n, err)
	}
	if err := f.node.FinishRun(ctx, f.nodeID, run.ID, RunFinish{State: store.RunFailed}); err != nil {
		t.Errorf("node A finishing its run: %v", err)
	}
	if err := f.node.AnswerCopy(ctx, f.nodeID, cp.ID, CopyFile, strings.NewReader(copyContent)); err != nil {
		t.Errorf("node A's copy answer: %v", err)
	}
	if r := result(t, copyCh); r.err != nil || string(r.body) != copyContent {
		t.Errorf("owner's copy got %q %v", r.body, r.err)
	}
	ans := answerAsync(f.node, f.nodeID, lg.ID, strings.NewReader("2026-12-07T10:00:00Z web line\n"))
	if err := <-ans; err != nil {
		t.Errorf("node A's log answer: %v", err)
	}
	if r := logsDone(t, logsCh); r.err != nil {
		t.Errorf("owner's logs read: %v", r.err)
	}
	if err := f.node.ReportImport(ctx, f.nodeID, ImportResult{RequestID: imp, App: "galerie", Resource: "db", Kind: backup.ImportPostgres, OK: true}); err != nil {
		t.Errorf("node A's import result: %v", err)
	}
	if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local", Kind: backup.KindBackup, OK: true, At: time.Now().UTC()}); err != nil {
		t.Errorf("node A's backup result: %v", err)
	}

	// The node's own reads (nodeSelf) go through its node handle: new work
	// for node A (a queued run, a backup request, an import) is in no other
	// node's fetch, of the same organisation or another, and is in A's.
	run2, err := f.owner.StartRun(ctx, "galerie", migrateReq())
	if err != nil {
		t.Fatal(err)
	}
	bkp, err := f.owner.RunBackup(ctx, "galerie", "db")
	if err != nil {
		t.Fatal(err)
	}
	imp2, err := f.owner.Import(ctx, "galerie", "db", pgImportReq)
	if err != nil {
		t.Fatal(err)
	}
	for _, who := range callers {
		c := testClient(t, f.http.URL, who.token)
		nr, err := c.NodeRuns(ctx, who.id, 8)
		if err != nil || len(nr.Runs) != 0 || len(nr.Stops) != 0 {
			t.Errorf("the %s's run fetch: %+v %v, want nothing of node A's", who.name, nr, err)
		}
		reqs, err := c.BackupRequests(ctx, who.id)
		if err != nil || len(reqs) != 0 {
			t.Errorf("the %s's requests: %+v %v, want nothing of node A's", who.name, reqs, err)
		}
	}
	if nr, err := f.node.NodeRuns(ctx, f.nodeID, 8); err != nil || len(nr.Runs) != 1 || nr.Runs[0].ID != run2.ID {
		t.Errorf("node A's run fetch: %+v %v, want %s", nr, err, run2.ID)
	}
	reqs, err := f.node.BackupRequests(ctx, f.nodeID)
	var ids []string
	for _, q := range reqs {
		ids = append(ids, q.ID)
	}
	if err != nil || !slices.Equal(ids, []string{bkp, imp2}) {
		t.Errorf("node A's requests: %v %v, want %s then %s", ids, err, bkp, imp2)
	}

	sharedNodeWork(t, f, acme.ID, []nodeCaller{{"node sharing both organisations", bID, b.Token}, {"node of acme alone", cID, cTok}})
}

// nodeCaller is a node token and its node's id.
type nodeCaller struct{ name, id, token string }

// acmeGalerieSpec is acme's galerie, an app of the default organisation's
// app's name, placed on box (node A) with a database.
const acmeGalerieSpec = `name: galerie
services:
  api:
    image: nginx:1.27
    env:
      DATABASE_URL: ${resources.db.url}
    placement:
      node: box
resources:
  db:
    postgres: "17"
`

// sharedNodeWork is TestNodeRoutesActOnlyOnOwnWork on a node several
// organisations share: node A (f's) and the callers' nodes are granted to
// acme too, and acme's galerie runs on A. acme's run, import, restore from
// a backup and backup result there are A's to answer, each recorded in
// acme's organisation; no caller, of either organisation, reaches them.
func sharedNodeWork(t *testing.T, f *fixture, acme string, callers []nodeCaller) {
	t.Helper()
	ctx := context.Background()
	for _, c := range append([]nodeCaller{{"A", f.nodeID, ""}}, callers...) {
		if err := f.st.GrantNode(ctx, c.id, acme, "test", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.srv.Service().SaveSettings(ctx, OwnerActor(acme, SourceCLI), settingsRequest(t, map[string]any{
		"domain": "acme.test", "registry": "ghcr.io/acme"}), false); err != nil {
		t.Fatal(err)
	}
	deployAs(t, f, acme, "galerie", acmeGalerieSpec, nil)
	markDoneIn(t, f, acme, "galerie")
	svc, owner := f.srv.Service(), OwnerActor(acme, SourceCLI)
	run, err := svc.StartRun(ctx, owner, "galerie", RunRequest{Service: "api", Command: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	if nr, err := f.node.NodeRuns(ctx, f.nodeID, 8); err != nil || len(nr.Runs) != 1 || nr.Runs[0].ID != run.ID {
		t.Fatalf("node A's runs %+v %v, want acme's %s", nr, err, run.ID)
	}
	bkp, err := svc.RunBackup(ctx, owner, BackupRunRequest{App: "galerie", Resource: "db"})
	if err != nil {
		t.Fatal(err)
	}
	imp, err := svc.Import(ctx, owner, "galerie", "db", pgImportReq)
	if err != nil {
		t.Fatal(err)
	}
	// A's requests: acme's, each naming acme, beside the default
	// organisation's of the same app, resource and kind.
	ofAcme := func() []BackupRequest {
		t.Helper()
		reqs, err := f.node.BackupRequests(ctx, f.nodeID)
		if err != nil {
			t.Fatal(err)
		}
		var out []BackupRequest
		for _, q := range reqs {
			switch {
			case q.Org == acme:
				out = append(out, q)
			case q.Org != org:
				t.Errorf("request %s names %q", q.ID, q.Org)
			}
		}
		return out
	}
	if reqs := ofAcme(); len(reqs) != 2 || reqs[0].ID != bkp.RequestID || reqs[1].ID != imp.RequestID {
		t.Fatalf("node A's requests of acme %+v, want its backup and import", reqs)
	}
	for _, c := range callers {
		cl := testClient(t, f.http.URL, c.token)
		if nr, err := cl.NodeRuns(ctx, c.id, 8); err != nil || len(nr.Runs) != 0 {
			t.Errorf("the %s's run fetch: %+v %v, want nothing of node A's", c.name, nr, err)
		}
		if rs, err := cl.BackupRequests(ctx, c.id); err != nil || len(rs) != 0 {
			t.Errorf("the %s's requests: %+v %v, want nothing of node A's", c.name, rs, err)
		}
	}

	result := BackupResult{Org: acme, RequestID: bkp.RequestID, App: "galerie", Resource: "db", Target: "local", Kind: backup.KindBackup, OK: true, At: time.Now().UTC()}
	importRes := ImportResult{RequestID: imp.RequestID, App: "galerie", Resource: "db", Kind: backup.ImportPostgres, OK: true}
	refused := func(what string, cases map[string]string) {
		t.Helper()
		for pattern, body := range cases {
			method, tmpl, _ := strings.Cut(pattern, " ")
			for _, c := range callers {
				own := strings.Replace(tmpl, "{id}", c.id, 1)
				if got := nodeCall(t, f, method, own, c.token, body, nil); got < 400 || got >= 500 {
					t.Errorf("%s: %s as the %s under its own id: %d, want a refusal", what, pattern, c.name, got)
				}
				theirs := strings.Replace(tmpl, "{id}", f.nodeID, 1)
				if got := nodeCall(t, f, method, theirs, c.token, body, nil); got != http.StatusForbidden {
					t.Errorf("%s: %s as the %s under node A's id: %d, want 403", what, pattern, c.name, got)
				}
			}
		}
	}
	refused("acme's work", map[string]string{
		"POST /v1/nodes/{id}/runs/" + run.ID + "/started":         "",
		"POST /v1/nodes/{id}/runs/" + run.ID + "/output?offset=0": "x",
		"POST /v1/nodes/{id}/runs/" + run.ID + "/finish":          `{"state":"failed"}`,
		"POST /v1/nodes/{id}/imports":                             toJSON(t, importRes),
		"POST /v1/nodes/{id}/backups":                             toJSON(t, result),
	})
	backupRuns := func(orgID string) int {
		var n int
		if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_runs WHERE org_id=?`, orgID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	defaultRuns := backupRuns(org)
	if n := backupRuns(acme); n != 0 {
		t.Fatalf("acme has %d backup runs after the refusals", n)
	}
	if row, err := allApps(f.st, acme).Run(ctx, run.ID); err != nil || row.State != store.RunQueued || row.OutputLen != 0 {
		t.Fatalf("acme's run after the refusals: %+v %v", row, err)
	}

	// Node A answers each, as acme's.
	if err := f.node.RunStarted(ctx, f.nodeID, run.ID); err != nil {
		t.Errorf("node A starting acme's run: %v", err)
	}
	if err := f.node.FinishRun(ctx, f.nodeID, run.ID, RunFinish{State: store.RunFailed}); err != nil {
		t.Errorf("node A finishing acme's run: %v", err)
	}
	if err := f.node.ReportImport(ctx, f.nodeID, importRes); err != nil {
		t.Errorf("node A's import result for acme: %v", err)
	}
	if err := f.node.BackupResult(ctx, f.nodeID, result); err != nil {
		t.Errorf("node A's backup result for acme: %v", err)
	}
	if row, err := allApps(f.st, acme).Run(ctx, run.ID); err != nil || row.State != store.RunFailed {
		t.Errorf("acme's run: %+v %v, want failed", row, err)
	}
	if n := backupRuns(acme); n != 1 {
		t.Errorf("acme's backup runs: %d, want 1", n)
	}
	if n := backupRuns(org); n != defaultRuns {
		t.Errorf("the default organisation's backup runs: %d, want %d", n, defaultRuns)
	}
	// The default organisation's result of the same app and resource, from
	// the same node, is the default organisation's.
	own := result
	own.Org, own.RequestID = org, ""
	if err := f.node.BackupResult(ctx, f.nodeID, own); err != nil {
		t.Errorf("node A's backup result for the default organisation: %v", err)
	}
	if n, m := backupRuns(org), backupRuns(acme); n != defaultRuns+1 || m != 1 {
		t.Errorf("backup runs: %d of the default organisation, %d of acme; want %d, 1", n, m, defaultRuns+1)
	}
	if reqs := ofAcme(); len(reqs) != 0 {
		t.Errorf("node A's requests of acme after its answers: %+v, want none", reqs)
	}

	// A restore from a backup on the shared node: queued naming acme, and
	// reported by A alone.
	rest, err := svc.Import(ctx, owner, "galerie", "db", ImportRequest{FromBackup: backup.LocalTarget, Replace: true})
	if err != nil {
		t.Fatal(err)
	}
	if reqs := ofAcme(); len(reqs) != 1 || reqs[0].ID != rest.RequestID || reqs[0].Import == nil || reqs[0].Import.FromBackup != backup.LocalTarget {
		t.Fatalf("node A's restore request of acme %+v", reqs)
	}
	restRes := ImportResult{RequestID: rest.RequestID, App: "galerie", Resource: "db", Kind: backup.ImportPostgres, OK: true, Snapshot: strings.Repeat("ab", 32)}
	refused("acme's restore", map[string]string{"POST /v1/nodes/{id}/imports": toJSON(t, restRes)})
	if st, err := svc.ImportStatus(ctx, owner, rest.RequestID); err != nil || st.State != ImportPending {
		t.Fatalf("acme's restore after the refusals: %+v %v", st, err)
	}
	if err := f.node.ReportImport(ctx, f.nodeID, restRes); err != nil {
		t.Errorf("node A's restore result for acme: %v", err)
	}
	if st, err := svc.ImportStatus(ctx, owner, rest.RequestID); err != nil || st.State != ImportDone {
		t.Errorf("acme's restore: %+v %v, want done", st, err)
	}

	// Each answer is audited in acme's log, none in the default
	// organisation's.
	actions := func(orgID string) []string {
		es, err := f.log.List(ctx, allApps(f.st, orgID), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range es {
			if strings.HasPrefix(e.Actor, "node:") {
				out = append(out, e.Action+" "+e.Target)
			}
		}
		return out
	}
	acmeGot := actions(acme)
	for _, want := range []string{"run.finished galerie/api", "import.postgres galerie/db", "backup.ok galerie/db"} {
		if !slices.Contains(acmeGot, want) {
			t.Errorf("acme's log %v has no %q", acmeGot, want)
		}
	}
	if n := slices.Index(acmeGot, "import.postgres galerie/db"); n < 0 || slices.Index(acmeGot[n+1:], "import.postgres galerie/db") < 0 {
		t.Errorf("acme's log %v: want the import and the restore", acmeGot)
	}
	for _, e := range actions(org) {
		if strings.HasPrefix(e, "run.finished") && strings.Contains(e, run.ID) {
			t.Errorf("acme's run audited in the default organisation's log: %s", e)
		}
	}
}

// markDoneIn is markDone for app of orgID.
func markDoneIn(t *testing.T, f *fixture, orgID, app string) {
	t.Helper()
	ctx := context.Background()
	deps, err := allApps(f.st, orgID).Deployments(ctx, app)
	if err != nil || len(deps) == 0 {
		t.Fatalf("deployments: %v %v", deps, err)
	}
	d := deps[0]
	d.State, d.FinishedAt = DeployDone, time.Now()
	if err := allApps(f.st, orgID).PutDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
}

// A person's on-demand work for a node (a backup request, an import) is
// written through the caller's handle: a deployer on x alone queues
// nothing for y, and neither the busy check nor the writes reach another
// organisation's rows of the same app names.
func TestNodeQueuesStayInScope(t *testing.T) {
	r := newScopedReads(t)
	ctx := context.Background()
	f, svc := r.f, r.svc
	db := store.Unscoped(f.st, "test")
	shopOrg := strings.TrimSpace(dumpRows(t, db, `SELECT id FROM orgs WHERE slug='shop'`))
	now := time.Now().UnixNano()
	if err := storetest.Exec(context.Background(), f.st, `INSERT INTO imports(org_id, id, node_id, app, resource, spec, actor, created_at)
		VALUES(?, 'im-shop-x', ?, 'x', 'db', '{}', 'shop', ?)`, shopOrg, f.nodeID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), `INSERT INTO backup_requests(org_id, id, node_id, app, resource, kind, actor, created_at)
		VALUES(?, 'br-shop-x', ?, 'x', 'db', 'backup', 'shop', ?)`, shopOrg, f.nodeID, now); err != nil {
		t.Fatal(err)
	}
	shopRows := func() string {
		return dumpRows(t, db, `SELECT 'i', id, app, done_at FROM imports WHERE org_id=?1
			UNION ALL SELECT 'b', id, app, done_at FROM backup_requests WHERE org_id=?1 ORDER BY 1, 2`, shopOrg)
	}
	shopBefore := shopRows()
	requests := func(app string) int {
		var n int
		if err := db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM backup_requests WHERE org_id=? AND app=?`, org, app).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// The busy check reads the caller's organisation alone: shop's pending
	// x/db import does not hold back the default organisation's.
	if _, err := svc.Import(ctx, r.owner, "x", "db", pgImportReq); err != nil {
		t.Errorf("owner's import into x/db: %v (shop's pending import is not ours)", err)
	}
	// y's own pending import does.
	if _, err := svc.Import(ctx, r.owner, "y", "db", pgImportReq); err == nil {
		t.Error("a second import into y/db: no error, want the pending one to hold it back")
	}

	if _, err := svc.RunBackup(ctx, r.dee, BackupRunRequest{App: "y", Resource: "db"}); err == nil {
		t.Error("deployer on x queued a backup of y: no error, want a refusal")
	}
	if n := requests("y"); n != 0 {
		t.Errorf("y's backup requests after the deployer on x asked: %d, want 0", n)
	}
	if _, err := svc.RunBackup(ctx, r.dee, BackupRunRequest{App: "x", Resource: "db"}); err != nil {
		t.Errorf("deployer on x queuing x's backup: %v", err)
	}
	if n := requests("x"); n != 1 {
		t.Errorf("x's backup requests: %d, want 1", n)
	}
	if got := shopRows(); got != shopBefore {
		t.Errorf("shop's rows changed:\nbefore %s\nafter  %s", shopBefore, got)
	}
}
