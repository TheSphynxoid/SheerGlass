package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// grantOp is an operator acting from the default organisation.
func grantOp() Actor { return operatorOf(org) }

// grantsOf is nodeID's grants, by id.
func grantsOf(t *testing.T, f *fixture, nodeID string) []string {
	t.Helper()
	gs, err := f.st.NodeGrants(context.Background(), nodeID)
	if err != nil {
		t.Fatal(err)
	}
	return gs
}

// Review Focus 4: a revoke is refused, naming what is in the way, while
// the organisation still has apps on the node, a run not finished there,
// or an import or backup request the node has yet to answer; with nothing
// there it goes through, the node is recomposed without dropping anything,
// and the organisation's next deploy finds no node.
func TestRevokeGrantRefusedWhileUsed(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	deployAs(t, f, acme.ID, "shop", acmeShopSpec, nil)

	err := svc.RevokeNodeGrant(ctx, grantOp(), "box", "acme")
	wantKind(t, "revoke while acme runs shop on box", err, KindConflict)
	if want := "node box runs apps of acme: shop; move or delete them first"; err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
	if !slices.Contains(grantsOf(t, f, f.nodeID), acme.ID) {
		t.Fatal("the refused revoke took acme's grant")
	}

	// shop's fragments gone (the app deleted), its work left behind.
	db := store.Unscoped(f.st, "test")
	if _, err := db.ExecContext(ctx, `DELETE FROM app_fragments WHERE org_id=? AND node_id=?`, acme.ID, f.nodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := allApps(f.st, acme.ID).InsertRun(ctx, store.Run{ID: "rn-acme-shop", App: "shop", Service: "web", Actor: "owner",
		NodeID: f.nodeID, Command: []string{"true"}, State: store.RunQueued, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO imports(org_id, id, node_id, app, resource, spec, actor, created_at) VALUES(?, 'imp-acme', ?, 'shop', 'db', '{}', 'owner', ?)`,
		`INSERT INTO backup_requests(org_id, id, node_id, app, resource, kind, actor, created_at) VALUES(?, 'breq-acme', ?, 'shop', 'db', 'backup', 'owner', ?)`,
	} {
		if err := storetest.Exec(ctx, f.st, q, acme.ID, f.nodeID, now.UnixNano()); err != nil {
			t.Fatal(err)
		}
	}
	// A request older than a node answers is abandoned: never in the way.
	if err := storetest.Exec(ctx, f.st, `INSERT INTO imports(org_id, id, node_id, app, resource, spec, actor, created_at) VALUES(?, 'imp-old', ?, 'gone', 'db', '{}', 'owner', ?)`,
		acme.ID, f.nodeID, now.Add(-2*requestTTL).UnixNano()); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		want, done string
	}{
		{"node box has unfinished work of acme (a run of shop; an import into shop; a backup request of shop); let it finish, or stop the run, first",
			`UPDATE runs SET state='succeeded' WHERE org_id=? AND id='rn-acme-shop'`},
		{"node box has unfinished work of acme (an import into shop; a backup request of shop); let it finish, or stop the run, first",
			`UPDATE imports SET done_at=1 WHERE org_id=? AND id='imp-acme'`},
		{"node box has unfinished work of acme (a backup request of shop); let it finish, or stop the run, first",
			`UPDATE backup_requests SET done_at=1 WHERE org_id=? AND id='breq-acme'`},
	} {
		err := svc.RevokeNodeGrant(ctx, grantOp(), "box", "acme")
		wantKind(t, "revoke with work left", err, KindConflict)
		if err.Error() != step.want {
			t.Errorf("refusal %q, want %q", err, step.want)
		}
		if _, err := db.ExecContext(ctx, step.done, acme.ID); err != nil {
			t.Fatal(err)
		}
	}
	if len(platformEntries(t, f, "node.revoke")) != 0 {
		t.Error("a refused revoke was audited as done")
	}

	before, g0 := nodeAssignment(t, f, f.nodeID)
	if err := svc.RevokeNodeGrant(ctx, grantOp(), "box", "acme"); err != nil {
		t.Fatalf("revoke with nothing of acme's on box: %v", err)
	}
	if gs := grantsOf(t, f, f.nodeID); slices.Contains(gs, acme.ID) || !slices.Contains(gs, org) {
		t.Errorf("box's grants after the revoke = %v; want the default organisation's alone", gs)
	}
	after, g := nodeAssignment(t, f, f.nodeID)
	if !slices.Equal(containerNames(after), containerNames(before)) || g != g0 {
		t.Errorf("box after the revoke: %v (generation %d), want %v (generation %d)", containerNames(after), g, containerNames(before), g0)
	}
	wantKind(t, "revoke again", svc.RevokeNodeGrant(ctx, grantOp(), "box", "acme"), KindNotFound)

	_, err = svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: acmeShopSpec})
	wantKind(t, "acme deploys after the revoke", err, KindConflict)
	if want := "no node is granted to organisation acme; an operator grants one with sheerglass platform nodes grant <node> acme"; err.Error() != want {
		t.Errorf("deploy refusal %q, want %q", err, want)
	}
}

// A revoke while a deploy onto the node is in flight: the revoke goes
// through (the deploy has stored nothing yet), and the deploy, rechecking
// the grant in its transaction, is refused and stores nothing.
func TestRevokeDuringDeployRefusesTheDeploy(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	before, g0 := nodeAssignment(t, f, f.nodeID)
	var revokeErr error
	hook := func() { revokeErr = svc.RevokeNodeGrant(ctx, grantOp(), "box", "acme") }
	svc.beforeDeployTx.Store(&hook)
	_, err := svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: acmeShopSpec})
	svc.beforeDeployTx.Store(nil)
	if revokeErr != nil {
		t.Fatalf("revoke before the deploy's transaction: %v", revokeErr)
	}
	wantKind(t, "deploy after the revoke", err, KindConflict)
	if want := "node box is no longer granted to this organisation; deploy again"; err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
	after, g := nodeAssignment(t, f, f.nodeID)
	if g != g0 || !slices.Equal(containerNames(after), containerNames(before)) {
		t.Errorf("box changed: %v (generation %d) -> %v (generation %d)", containerNames(before), g0, containerNames(after), g)
	}
	if fs, err := appFragments(ctx, allApps(f.st, acme.ID), "shop"); err != nil || len(fs) != 0 {
		t.Errorf("acme's shop fragments %+v, %v; want none", fs, err)
	}
}

// Ruling T5-2: a node is granted to a second organisation only once its
// agent has said rename=1 (an A2b agent keeps two organisations' backups
// apart); a node's first grant is never refused for it.
func TestGrantSecondOrgNeedsRenamingAgent(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	svc := f.srv.Service()
	err := grantOnly(svc.GrantNode(ctx, grantOp(), "box", "acme"))
	wantKind(t, "a second organisation on an older agent", err, KindConflict)
	if !strings.Contains(err.Error(), "upgrade the agent on box first") {
		t.Errorf("refusal %q does not say to upgrade the agent", err)
	}
	if slices.Contains(grantsOf(t, f, f.nodeID), acme.ID) || len(platformEntries(t, f, "node.grant")) != 0 {
		t.Fatal("the refused grant was made or audited")
	}
	if _, err := f.st.SetNodeRenames(ctx, f.nodeID, true); err != nil {
		t.Fatal(err)
	}
	if err := grantOnly(svc.GrantNode(ctx, grantOp(), "box", "acme")); err != nil {
		t.Fatalf("grant once the agent renames: %v", err)
	}
	if !slices.Contains(grantsOf(t, f, f.nodeID), acme.ID) {
		t.Error("acme not granted box")
	}
	// Again: left as it is, not audited twice.
	if err := grantOnly(svc.GrantNode(ctx, grantOp(), "box", "acme")); err != nil || len(platformEntries(t, f, "node.grant")) != 1 {
		t.Errorf("a second grant = %v, %d entries; want nil and one", err, len(platformEntries(t, f, "node.grant")))
	}

	// A node of no organisation, its agent never polled: its first grant.
	if err := f.st.UpsertNode(ctx, store.Node{ID: "n-spare", Name: "spare"}); err != nil {
		t.Fatal(err)
	}
	if err := grantOnly(svc.GrantNode(ctx, grantOp(), "spare", "acme")); err != nil {
		t.Fatalf("a first grant: %v", err)
	}
	wantKind(t, "an unknown node", grantOnly(svc.GrantNode(ctx, grantOp(), "nowhere", "acme")), KindNotFound)
	wantKind(t, "an unknown organisation", grantOnly(svc.GrantNode(ctx, grantOp(), "box", "nobody")), KindNotFound)
	wantKind(t, "revoke an unknown organisation", svc.RevokeNodeGrant(ctx, grantOp(), "box", "nobody"), KindNotFound)
}

// The three routes are an operator's: an owner without the flag is
// refused, an operator is admitted, an agent never.
func TestGrantsOperatorOnly(t *testing.T) {
	h := newHoldFixture(t, "read", "deploy", "write", "secrets", "admin")
	f := h.fixture
	ctx := context.Background()
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SetNodeRenames(ctx, f.nodeID, true); err != nil {
		t.Fatal(err)
	}
	owner := putMember(t, f.st, org, "olga", RoleOwner, false)
	ownerTok := putToken(t, f.st, org, owner.ID, kindPersonal, "laptop", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	op := putMember(t, f.st, org, "opal", RoleOwner, true)
	opTok := putToken(t, f.st, org, op.ID, kindPersonal, "laptop", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	opAgent := putAgent(t, f.st, org, op.ID, []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	routes := []struct{ method, path string }{
		{http.MethodGet, "/v1/platform/nodes"},
		{http.MethodPut, "/v1/platform/nodes/box/grants/acme"},
		{http.MethodDelete, "/v1/platform/nodes/box/grants/acme"},
	}
	for _, tok := range []string{ownerTok, opAgent.Token, h.agent.Token} {
		for _, r := range routes {
			if code := nodeCall(t, f, r.method, r.path, tok, "", nil); code != http.StatusForbidden && code != http.StatusUnauthorized {
				t.Errorf("%s %s by a non-operator or an agent = %d, want refused", r.method, r.path, code)
			}
		}
	}
	if slices.Contains(grantsOf(t, f, f.nodeID), acme.ID) {
		t.Fatal("a refused caller granted the node")
	}
	for i, want := range []int{http.StatusOK, http.StatusOK, http.StatusNoContent} {
		r := routes[i]
		if code := nodeCall(t, f, r.method, r.path, opTok, "", nil); code != want {
			t.Errorf("%s %s by an operator = %d, want %d", r.method, r.path, code, want)
		}
		if i == 1 && !slices.Contains(grantsOf(t, f, f.nodeID), acme.ID) {
			t.Error("the operator's grant did not take")
		}
	}
	if slices.Contains(grantsOf(t, f, f.nodeID), acme.ID) {
		t.Error("the operator's revoke did not take")
	}
}

// A grant and a revoke are in the platform log naming node and
// organisation, and in the organisation's log naming the node alone: never
// the other organisations sharing it. A grant that waits is in the log of the
// organisation it was made in too, naming no other.
func TestGrantAudited(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	svc := f.srv.Service()
	if _, err := f.st.SetNodeRenames(ctx, f.nodeID, true); err != nil {
		t.Fatal(err)
	}
	if err := grantOnly(svc.GrantNode(ctx, grantOp(), "box", "acme")); err != nil {
		t.Fatal(err)
	}
	if err := svc.RevokeNodeGrant(ctx, grantOp(), "box", "acme"); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"node.grant", "node.revoke"} {
		es := platformEntries(t, f, action)
		if len(es) != 1 || es[0].Target != "box" || es[0].Data["node"] != "box" || es[0].Data["org"] != "acme" {
			t.Errorf("platform log %s = %+v; want one, {node: box, org: acme}", action, es)
		}
		// The grant says that it awaits acme's approval of the node's key,
		// which it names (box has none).
		own := auditEntries(t, f, acme.ID, action)
		want := map[string]any{"node": "box"}
		if action == "node.grant" {
			want["key_approval"], want["key_id"] = "awaited", store.NoKeyHold
		}
		if len(own) != 1 || !reflect.DeepEqual(own[0].Data, want) {
			t.Errorf("acme's log %s = %+v; want one, %v", action, own, want)
		}
		raw, _ := json.Marshal(own)
		if strings.Contains(string(raw), org) {
			t.Errorf("acme's %s entry names another organisation: %s", action, raw)
		}
		// The grant was made in the default organisation and waits: its log
		// reads that, naming no other organisation (TestKeyHoldStepsAreInEveryLog).
		// The revoke is the platform's and acme's alone.
		mine := auditEntries(t, f, org, action)
		wantMine := 0
		if action == "node.grant" {
			wantMine = 1
		}
		if len(mine) != wantMine {
			t.Errorf("the default organisation's log has %d %s entries, want %d", len(mine), action, wantMine)
		}
		if raw, _ := json.Marshal(mine); strings.Contains(string(raw), acme.ID) || strings.Contains(string(raw), "acme") {
			t.Errorf("the default organisation's %s entry names acme: %s", action, raw)
		}
	}
}

// The operator's listing names every organisation of each node; an
// organisation's own node list never names the others.
func TestPlatformNodesListsGrants(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	svc := f.srv.Service()
	if _, err := svc.PlatformNodes(ctx, adminOf(org)); kindOf(err) != KindForbidden {
		t.Errorf("PlatformNodes by a non-operator = %v, want forbidden", err)
	}
	ns, err := svc.PlatformNodes(ctx, grantOp())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(ns, func(n PlatformNode) bool { return n.Name == "box" })
	if i < 0 {
		t.Fatalf("box not listed: %+v", ns)
	}
	// The default organisation's galerie and shop, acme's shop.
	if box := ns[i]; !slices.Equal(box.Orgs, []string{"acme", org}) || box.Apps != 3 || box.ID != f.nodeID {
		t.Errorf("box = %+v; want orgs [acme %s], 3 apps", box, org)
	}
	if len(platformEntries(t, f, "platform.nodes")) != 1 {
		t.Error("the listing is not in the platform log")
	}
	st, err := svc.Nodes(ctx, acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(st)
	if strings.Contains(string(raw), `"`+org+`"`) {
		t.Errorf("acme's node list names the default organisation: %s", raw)
	}
}

// Task 6's Minor 4: composition refuses a node holding the fragments of an
// organisation it is not granted to, naming none, instead of dropping that
// organisation's containers from the node.
func TestComposeRefusesUngrantedFragments(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	before, g0 := nodeAssignment(t, f, f.nodeID)
	if err := f.st.RevokeNodeGrant(ctx, f.nodeID, acme.ID); err != nil { // past the service's refusal
		t.Fatal(err)
	}
	_, err := f.srv.recompose(ctx, []string{f.nodeID}, nil, false)
	if !errors.Is(err, errUngrantedFragments) || strings.Contains(err.Error(), "acme") {
		t.Fatalf("recompose = %v; want errUngrantedFragments, naming no organisation", err)
	}
	after, g := nodeAssignment(t, f, f.nodeID)
	if g != g0 || !slices.Equal(containerNames(after), containerNames(before)) {
		t.Errorf("box changed: generation %d -> %d", g0, g)
	}
}

// Ruling: the default organisation's grant of the box's ingress node and
// of its telemetry node is never revoked (they carry the box's platform);
// another organisation's grant of the same node is, when unused.
func TestRevokeRefusedOnPlatformNodes(t *testing.T) {
	f, _ := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	if err := f.st.UpsertNode(ctx, store.Node{ID: "n-far", Name: "far"}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, "n-far", org, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := saveAs(t, f, operatorOf(org), map[string]any{"telemetry.node": "far"}, false); err != nil {
		t.Fatal(err)
	}
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	box0, bg0 := nodeAssignment(t, f, f.nodeID)
	far0, fg0 := nodeAssignment(t, f, "n-far")
	if !slices.Contains(containerNames(box0), "sg-caddy") || !slices.Contains(containerNames(far0), "sg-otel") {
		t.Fatalf("the platform is not where the test needs it: box %v, far %v", containerNames(box0), containerNames(far0))
	}
	for _, c := range []struct{ node, nodeID, what string }{
		{"box", f.nodeID, "ingress (ingress.node)"},
		{"far", "n-far", "telemetry (telemetry.node)"},
	} {
		err := svc.RevokeNodeGrant(ctx, grantOp(), c.node, org)
		wantKind(t, "revoke the default organisation's grant of "+c.node, err, KindConflict)
		if want := "node " + c.node + " carries the box's platform (" + c.what + "); the default organisation keeps its grant there until the setting names another node"; err.Error() != want {
			t.Errorf("refusal %q, want %q", err, want)
		}
		if !slices.Contains(grantsOf(t, f, c.nodeID), org) {
			t.Errorf("the default organisation lost its grant of %s", c.node)
		}
	}
	if len(platformEntries(t, f, "node.revoke")) != 0 {
		t.Error("a refused revoke was audited")
	}
	box, bg := nodeAssignment(t, f, f.nodeID)
	far, fg := nodeAssignment(t, f, "n-far")
	if bg != bg0 || fg != fg0 || !slices.Equal(containerNames(box), containerNames(box0)) || !slices.Equal(containerNames(far), containerNames(far0)) {
		t.Errorf("the platform changed: box %v -> %v, far %v -> %v", containerNames(box0), containerNames(box), containerNames(far0), containerNames(far))
	}
	// acme's grant of the ingress node: unused, so revoked.
	if err := svc.RevokeNodeGrant(ctx, grantOp(), "box", "acme"); err != nil {
		t.Errorf("revoke acme's unused grant of the ingress node: %v", err)
	}
}

// DeleteOrg names the way out for a node the organisation shares (an
// operator's revoke), never the other organisations; a node it holds alone
// keeps the old text.
func TestDeleteOrgNamesRevokeForASharedNode(t *testing.T) {
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	svc := f.srv.Service()
	err := svc.DeleteOrg(ctx, OwnerActor(acme.ID, SourceCLI))
	wantKind(t, "delete acme sharing box", err, KindConflict)
	if want := "the organisation still uses node box, which it shares with other organisations; an operator takes it away with sheerglass platform nodes revoke box acme"; err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
	if err := f.st.UpsertNode(ctx, store.Node{ID: "n-own", Name: "own"}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, "n-own", acme.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := svc.RevokeNodeGrant(ctx, grantOp(), "box", "acme"); err != nil {
		t.Fatal(err)
	}
	err = svc.DeleteOrg(ctx, OwnerActor(acme.ID, SourceCLI))
	wantKind(t, "delete acme holding own", err, KindConflict)
	if want := "the organisation still has 1 node; their agents would lose their control plane"; err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
}

// grantOnly is GrantNode's error alone.
func grantOnly(_ NodeGrantResult, err error) error { return err }
