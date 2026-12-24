package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// dumpRows is the rows of query as text, one line per row and its columns
// joined by |, for comparing a table's rows before and after.
func dumpRows(t *testing.T, db store.Querier, query string, args ...any) string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		for i, v := range vals {
			if i > 0 {
				b.WriteByte('|')
			}
			if bs, ok := v.([]byte); ok {
				v = string(bs)
			}
			fmt.Fprint(&b, v)
		}
		b.WriteByte('\n')
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// containersOf is the containers of a whose name starts with prefix, as
// what composes them: name, image, labels and config hash (of plaintext;
// a sealed value is sealed afresh on each compose).
func containersOf(t *testing.T, a *model.Assignment, prefix string) string {
	t.Helper()
	var b strings.Builder
	for _, c := range a.Containers {
		if strings.HasPrefix(c.Name, prefix) {
			fmt.Fprintf(&b, "%s %s %s %v\n", c.Name, c.Image, c.ConfigHash, c.Labels)
		}
	}
	return b.String()
}

// The deploy path runs on the deployed app's handle: a deployer bound on x
// alone deploys x. The node's composed assignment still carries y's
// containers unchanged (composition reads every app), and the deploy's
// audit entries, fragment rows and tracking name x alone; nothing of y's or
// of another organisation's changes, though shop shares the node.
func TestDeployPathStaysInScope(t *testing.T) {
	r := newScopedReads(t)
	ctx := context.Background()
	f := r.f
	yFrags := `SELECT node_id, fragment, deployment, generation, settled FROM app_fragments WHERE org_id=? AND app='y' ORDER BY node_id`
	yDeps := `SELECT id, state, error, finished_at FROM deployments WHERE org_id=? AND app='y' ORDER BY id`
	elsewhere := []string{
		// Not settled: the node's report settles shop's fragments there
		// (their deployments are done), as it does every granted
		// organisation's.
		`SELECT org_id, app, node_id, fragment, deployment, generation FROM app_fragments WHERE org_id<>? ORDER BY 1, 2, 3`,
		`SELECT org_id, id, app, state, error FROM deployments WHERE org_id<>? ORDER BY 1, 2`,
		`SELECT org_id, seq, hash FROM audit WHERE org_id<>? ORDER BY 1, 2`,
		`SELECT org_id, app, version FROM specs WHERE org_id<>? ORDER BY 1, 2, 3`,
	}
	snapshot := func() []string {
		out := []string{dumpRows(t, storetest.Read(t, f.st), yFrags, org), dumpRows(t, storetest.Read(t, f.st), yDeps, org)}
		for _, q := range elsewhere {
			out = append(out, dumpRows(t, storetest.Read(t, f.st), q, org))
		}
		return out
	}
	before := snapshot()
	if before[0] == "" || before[2] == "" {
		t.Fatalf("the fixture has no y fragment or no other organisation's: %q", before)
	}
	asg, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	yBefore := containersOf(t, asg, r.yPre)
	if yBefore == "" {
		t.Fatal("the node runs none of y's containers")
	}
	var lastSeq int64
	if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT MAX(seq) FROM audit WHERE org_id=?`, org).Scan(&lastSeq); err != nil {
		t.Fatal(err)
	}

	sp := strings.Replace(scopedSpec("x", "x.example.net"), "nginx:1.27", "nginx:1.28", 1)
	res, err := r.svc.Deploy(ctx, r.dee, "x", DeployRequest{Spec: sp})
	if err != nil {
		t.Fatalf("dee deploys x: %v", err)
	}

	after, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if after.Generation <= asg.Generation {
		t.Fatalf("generation %d after the deploy, %d before", after.Generation, asg.Generation)
	}
	if got := containersOf(t, after, r.yPre); got != yBefore {
		t.Errorf("y's containers changed with x's deploy:\nbefore\n%s\nafter\n%s", yBefore, got)
	}
	if !strings.Contains(containersOf(t, after, r.xPre+"web"), "nginx:1.28") {
		t.Errorf("x's web is not the deployed image: %s", containersOf(t, after, r.xPre))
	}
	if got := dumpRows(t, storetest.Read(t, f.st), `SELECT DISTINCT app FROM app_fragments WHERE deployment=?`, res.DeploymentID); got != "x\n" {
		t.Errorf("the deploy's fragment rows are of %q, want x alone", got)
	}
	xID := appIDOf(t, f.st, org, "x")
	entries := dumpRows(t, storetest.Read(t, f.st), `SELECT action, target, app_id FROM audit WHERE org_id=? AND seq>? ORDER BY seq`, org, lastSeq)
	if !strings.Contains(entries, "deploy.start|x|"+xID+"\n") {
		t.Errorf("no deploy.start of x among the deploy's entries:\n%s", entries)
	}
	for _, line := range strings.Split(strings.TrimSpace(entries), "\n") {
		if p := strings.Split(line, "|"); len(p) != 3 || p[1] != "x" || p[2] != xID {
			t.Errorf("the deploy wrote an entry not of x: %q", line)
		}
	}

	// The node reports every container running: x's deployment is done,
	// and y's rows and deployment are as they were.
	var cs []ContainerState
	for _, c := range after.Containers {
		cs = append(cs, ContainerState{Name: c.Name, State: StateRunning, Health: HealthOK})
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: after.Generation, Containers: cs}); err != nil {
		t.Fatal(err)
	}
	d, err := r.svc.Deployment(ctx, r.dee, res.DeploymentID)
	if err != nil || d.State != DeployDone {
		t.Errorf("x's deployment after the report = %+v, %v; want done", d, err)
	}
	if got := dumpRows(t, storetest.Read(t, f.st), `SELECT COUNT(*) FROM app_fragments WHERE org_id=? AND app='x' AND settled=0`, org); got != "0\n" {
		t.Errorf("x's fragments left unsettled: %s", got)
	}
	tracked := dumpRows(t, storetest.Read(t, f.st), `SELECT action, target, app_id FROM audit WHERE org_id=? AND seq>? AND action LIKE 'deploy.%' ORDER BY seq`, org, lastSeq)
	if !strings.Contains(tracked, "deploy.done|x|"+xID+"\n") {
		t.Errorf("no deploy.done of x:\n%s", tracked)
	}
	for i, got := range snapshot() {
		if got != before[i] {
			t.Errorf("rows outside x changed with x's deploy and its report:\nbefore\n%s\nafter\n%s", before[i], got)
		}
	}
}

// Every statement the deploy path and composition moved onto a handle,
// against two organisations of two apps each: the default organisation's x
// and y on the fixture's node, and shop's x and y with rows on the same
// node id. Through dee's handle (x alone) nothing of y's is read or
// written; through a handle on every app of the default organisation
// nothing of shop's is.
func TestDeployStatementsStayInScope(t *testing.T) {
	r := newScopedReads(t)
	ctx := context.Background()
	f, svc := r.f, r.svc
	st := f.st
	node := f.nodeID
	dee, err := svc.scope(ctx, r.dee, authz.Deploy)
	if err != nil {
		t.Fatal(err)
	}
	all := allApps(st, org)
	shopOrg := dumpRows(t, storetest.Read(t, f.st), `SELECT id FROM orgs WHERE slug='shop'`)
	shopOrg = strings.TrimSpace(shopOrg)

	// shop's x runs a sg-x-web of its own on shopnet that names SHOPENV
	// secret; shop's y fragment is one stored before sealing.
	for app, frag := range map[string]string{
		"x": `{"containers":[{"name":"sg-x-web","image":"shop","env":{"SHOPENV":"v"},"networks":["shopnet"],"secret_env":["SHOPENV"]}],"volumes":[{"name":"sg-x-media"}]}`,
		"y": `{"containers":[{"name":"sg-y-web","image":"shop","env":{"A":"b"},"networks":["shopnet"]}],"volumes":[{"name":"sg-y-media"}]}`,
	} {
		if err := storetest.Exec(context.Background(), f.st, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app=?`, frag, shopOrg, app); err != nil {
			t.Fatal(err)
		}
	}
	shopRows := func() string {
		return dumpRows(t, storetest.Read(t, f.st), `SELECT app, node_id, fragment, deployment, generation, settled FROM app_fragments WHERE org_id=? ORDER BY app`, shopOrg)
	}
	shopBefore := shopRows()
	yRows := func() string {
		return dumpRows(t, storetest.Read(t, f.st), `SELECT node_id, fragment, deployment, generation, settled FROM app_fragments WHERE org_id=? AND app='y'`, org)
	}
	yBefore := yRows()

	// appFragments and nodeFragments.
	if fs, err := appFragments(ctx, dee, "y"); err != nil || len(fs) != 0 {
		t.Errorf("appFragments(dee, y) = %+v, %v; want none", fs, err)
	}
	if fs, err := appFragments(ctx, dee, "x"); err != nil || len(fs) != 1 || strings.Contains(fs[0].fragment, "shop") {
		t.Errorf("appFragments(dee, x) = %+v, %v; want the default organisation's one", fs, err)
	}
	nodeApps := func(sc *store.Scoped) string {
		fs, err := nodeFragments(ctx, sc, node)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, f := range fs {
			if strings.Contains(f.fragment, "shop") {
				t.Errorf("nodeFragments read shop's fragment of %s", f.app)
			}
			b.WriteString(f.app + " ")
		}
		return b.String()
	}
	if got := nodeApps(all); got != "x y " {
		t.Errorf("nodeFragments(all) = %q, want x and y", got)
	}
	if got := nodeApps(dee); got != "x " {
		t.Errorf("nodeFragments(dee) = %q, want x", got)
	}

	// compose: every app of every organisation the node is granted to,
	// each read through its own handle on every app. With shop's grant
	// gone, shop's rows on the node's id are of no grant: compose refuses
	// the node rather than leave shop's out (which would remove its
	// containers). Without them (rolled back), it takes the default
	// organisation's x and y once each.
	if err := st.RevokeNodeGrant(ctx, node, shopOrg); err != nil {
		t.Fatal(err)
	}
	if gs, err := st.NodeGrants(ctx, node); err != nil || !slices.Equal(gs, []string{org}) {
		t.Fatalf("the node's grants = %v, %v; want the default organisation alone", gs, err)
	}
	in, err := svc.nodeInputs(ctx, []string{node}, nil)
	if err != nil {
		t.Fatal(err)
	}
	in.box = nil
	err = st.Tx(ctx, func(tx *store.Store) error {
		_, _, err := svc.compose(ctx, tx, node, in)
		return err
	})
	if !errors.Is(err, errUngrantedFragments) || strings.Contains(err.Error(), "shop") {
		t.Errorf("compose with shop's ungranted fragments on the node = %v; want errUngrantedFragments, naming no organisation", err)
	}
	var a *model.Assignment
	if err := st.Tx(ctx, func(tx *store.Store) error {
		if _, err := store.Unscoped(tx, "test").ExecContext(ctx, `DELETE FROM app_fragments WHERE org_id=? AND node_id=?`, shopOrg, node); err != nil {
			return err
		}
		var err error
		if a, _, err = svc.compose(ctx, tx, node, in); err != nil {
			return err
		}
		return errDryRun
	}); !errors.Is(err, errDryRun) {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, c := range a.Containers {
		n[c.Name]++
		if c.Image == "shop" {
			t.Errorf("compose took shop's %s", c.Name)
		}
	}
	for _, v := range a.Volumes {
		n[v.Name]++
	}
	if n[r.xPre+"web"] != 1 || n[r.yPre+"web"] != 1 || n[r.xPre+"media"] != 1 || n[r.yPre+"media"] != 1 || n["sg-x-web"] != 0 {
		t.Errorf("compose: %v, want x's and y's once each", n)
	}

	// nodeRoutes and sealedBehind need every app too: a handle on fewer
	// would miss another app's host (a clash let through) or secret name
	// (values served in the clear).
	if _, err := nodeRoutes(ctx, f.st, dee, node, ""); err == nil {
		t.Error("nodeRoutes on a handle on x alone: no error, want a refusal")
	}
	if _, err := svc.sealedBehind(ctx, dee, node, &model.Assignment{SealedTo: "k"}); err == nil {
		t.Error("sealedBehind on a handle on x alone: no error, want a refusal")
	}

	// nodeRoutes: the routes of the organisation's apps on the node.
	routes, err := nodeRoutes(ctx, f.st, all, node, "")
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, h := range routes {
		if h.network == "shopnet" {
			t.Errorf("nodeRoutes took shop's network for %s", h.app)
		}
		hosts = append(hosts, h.route.Domain)
	}
	if strings.Join(hosts, " ") != "x.example.net y.example.net" {
		t.Errorf("nodeRoutes = %v, want x's and y's hosts", hosts)
	}

	// writeFragments: dee writes x's fragments alone.
	xFrag, err := appFragments(ctx, dee, "x")
	if err != nil {
		t.Fatal(err)
	}
	var fx model.Assignment
	if err := json.Unmarshal([]byte(xFrag[0].fragment), &fx); err != nil {
		t.Fatal(err)
	}
	err = dee.Tx(ctx, func(tx *store.Scoped) error {
		_, err := writeFragments(ctx, tx, "y", "dep-dee", map[string]*model.Assignment{node: &fx})
		return err
	})
	if !errors.Is(err, store.ErrOutOfScope) {
		t.Errorf("dee writes y's fragments: %v, want ErrOutOfScope", err)
	}
	var affected []string
	err = dee.Tx(ctx, func(tx *store.Scoped) error {
		var err error
		affected, err = writeFragments(ctx, tx, "x", "dep-dee", map[string]*model.Assignment{node: &fx})
		return err
	})
	if err != nil || !slices.Equal(affected, []string{node}) {
		t.Errorf("dee writes x's fragments: %v, %v; want [%s]", affected, err, node)
	}
	if got := dumpRows(t, storetest.Read(t, f.st), `SELECT COUNT(*) FROM app_fragments WHERE org_id=? AND app='x' AND deployment='dep-dee'`, org); got != "1\n" {
		t.Errorf("x's fragment rows of dep-dee: %s, want 1", got)
	}

	// unsettled and settle: the organisation's rows only.
	pending, _, err := unsettled(ctx, all, node)
	if err != nil {
		t.Fatal(err)
	}
	for _, pf := range pending {
		if strings.HasPrefix(pf.deployment, "dep-shop") {
			t.Errorf("unsettled lists shop's fragment of %s", pf.app)
		}
	}
	if err := settle(ctx, all, node, pendingFragment{app: "x", deployment: "dep-shop-x"}); err != nil {
		t.Fatal(err)
	}
	if err := settle(ctx, dee, node, pendingFragment{app: "y", deployment: r.yDep}); err != nil {
		t.Fatal(err)
	}

	// sealedBehind: shop's fragment names SHOPENV secret on the node; the
	// organisation's do not.
	behind, err := svc.sealedBehind(ctx, all, node, &model.Assignment{SealedTo: "k",
		Containers: []model.Container{{Name: "sg-x-web", Env: map[string]string{"SHOPENV": "v"}}}})
	if err != nil || behind {
		t.Errorf("sealedBehind = %v, %v; want false (only shop's fragment names SHOPENV)", behind, err)
	}

	// volumeUsed and appVolumes: x's use, not shop's 777777.
	if used, ok, err := svc.volumeUsed(ctx, dee, r.xPre+"media"); err != nil || !ok || used != xVolumeUse {
		t.Errorf("volumeUsed(dee, x's media) = %d %v %v, want %d", used, ok, err, xVolumeUse)
	}
	vs, err := svc.appVolumes(ctx, dee, "x")
	if err != nil || len(vs) == 0 {
		t.Fatalf("appVolumes(dee, x) = %+v, %v", vs, err)
	}
	for _, v := range vs {
		if v.UsedBytes != xVolumeUse {
			t.Errorf("appVolumes(dee, x): %s uses %d, want %d", v.Name, v.UsedBytes, xVolumeUse)
		}
	}
	if vs, err := svc.appVolumes(ctx, dee, "y"); err != nil || len(vs) != 0 {
		t.Errorf("appVolumes(dee, y) = %+v, %v; want none", vs, err)
	}

	// copyVolume, logContainers and appNodeIDs: x on the node, y nowhere.
	if n, _, err := svc.copyVolume(ctx, dee, "x", "media"); err != nil || n != node {
		t.Errorf("copyVolume(dee, x) = %q, %v; want %s", n, err, node)
	}
	if _, _, err := svc.copyVolume(ctx, dee, "y", "media"); err == nil {
		t.Error("copyVolume(dee, y): no error")
	}
	if cs, _, _, err := svc.logContainers(ctx, dee, "y", ""); err != nil || len(cs) != 0 {
		t.Errorf("logContainers(dee, y) = %v, %v; want none", cs, err)
	}
	cs, _, _, err := svc.logContainers(ctx, dee, "x", "")
	if err != nil || len(cs) != 1 {
		t.Fatalf("logContainers(dee, x) = %v, %v", cs, err)
	}
	for _, c := range cs[node] {
		if !strings.HasPrefix(c.Name, r.xPre) {
			t.Errorf("logContainers(dee, x) reads %s", c.Name)
		}
	}
	if ids, err := appNodeIDs(ctx, dee, "x"); err != nil || !slices.Equal(ids, []string{node}) {
		t.Errorf("appNodeIDs(dee, x) = %v, %v; want [%s] (not shop's x too)", ids, err, node)
	}
	if ids, err := appNodeIDs(ctx, dee, "y"); err != nil || len(ids) != 0 {
		t.Errorf("appNodeIDs(dee, y) = %v, %v; want none", ids, err)
	}

	// olderBuildWarnings: the rolling node reports x's and y's web built
	// by an older version; dee is warned of x alone.
	if _, err := st.SetNodeRolling(ctx, node, true); err != nil {
		t.Fatal(err)
	}
	if err := storetest.Exec(context.Background(), st, `UPDATE node_reports SET body=? WHERE node_id=?`,
		`{"containers":[{"name":"`+r.xPre+`web","state":"running"},{"name":"`+r.yPre+`web","state":"running"}]}`, node); err != nil {
		t.Fatal(err)
	}
	keys := func(sc *store.Scoped) string {
		ws, err := olderBuildWarnings(ctx, st, sc)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, w := range ws {
			b.WriteString(w.Key + " ")
		}
		return b.String()
	}
	if got := keys(dee); got != "x " {
		t.Errorf("olderBuildWarnings(dee) = %q, want x", got)
	}
	if got := keys(all); got != "x y " {
		t.Errorf("olderBuildWarnings(all) = %q, want x and y", got)
	}

	// The node is the box's, granted to the default organisation alone:
	// shop, holding rows on it, lists no node and no report of it.
	if nodes, err := st.Nodes(ctx, shopOrg); err != nil || len(nodes) != 0 {
		t.Errorf("shop's nodes = %+v, %v; want none (the node is not granted to shop)", nodes, err)
	}
	if reps, err := st.NodeReports(ctx, shopOrg); err != nil || len(reps) != 0 {
		t.Errorf("shop's node reports = %+v, %v; want none", reps, err)
	}

	// legacyWarnings: an entry naming shop's deployment of x finds no
	// fragment of the organisation's.
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: ActorSystem, Action: legacySealedAction, Target: "x", App: "x",
		Data: map[string]any{"deployment": "dep-shop-x", "node": node, "all_sealed": []string{"sg-x-web"}}}); err != nil {
		t.Fatal(err)
	}
	if ws, err := svc.legacyWarnings(ctx, all); err != nil || len(ws) != 0 {
		t.Errorf("legacyWarnings = %+v, %v; want none (the deployment is shop's)", ws, err)
	}

	// backfillSecretEnv: shop's legacy fragment is not the organisation's.
	if _, err := svc.backfillSecretEnv(ctx, all); err != nil {
		t.Fatal(err)
	}

	// sweepLostRuns: dee sweeps x's lost runs alone; the organisation's
	// sweep never reaches shop's.
	long := time.Now().Add(-48 * time.Hour)
	if err := all.InsertRun(ctx, store.Run{ID: "rn-x-lost", App: "x", Service: "web", Actor: "owner",
		Command: []string{"true"}, State: store.RunQueued, CreatedAt: long}); err != nil {
		t.Fatal(err)
	}
	runState := func(o, id string) string {
		return strings.TrimSpace(dumpRows(t, storetest.Read(t, f.st), `SELECT state FROM runs WHERE org_id=? AND id=?`, o, id))
	}
	later := time.Now().Add(48 * time.Hour)
	if err := svc.sweepLostRuns(ctx, dee, later); err != nil {
		t.Fatal(err)
	}
	if runState(org, "rn-x-lost") != store.RunFailed || runState(org, r.yRun) != store.RunQueued {
		t.Errorf("dee's sweep: x's run %s, y's %s; want failed and queued", runState(org, "rn-x-lost"), runState(org, r.yRun))
	}
	if err := svc.sweepLostRuns(ctx, all, later); err != nil {
		t.Fatal(err)
	}
	if runState(org, r.yRun) != store.RunFailed || runState(shopOrg, "rn-shop-x") != store.RunQueued {
		t.Errorf("the organisation's sweep: y's run %s, shop's %s; want failed and queued", runState(org, r.yRun), runState(shopOrg, "rn-shop-x"))
	}

	if got := shopRows(); got != shopBefore {
		t.Errorf("shop's fragment rows changed:\nbefore\n%s\nafter\n%s", shopBefore, got)
	}
	if got := yRows(); got != yBefore {
		t.Errorf("y's fragment rows changed:\nbefore\n%s\nafter\n%s", yBefore, got)
	}
}
