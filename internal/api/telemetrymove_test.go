package api

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// telemetry.node (and ingress.node) may not name a node whose grant to the
// default organisation awaits an owner's approval of its key: the box's
// platform would leave the node it is on and run nowhere until then.
func TestPlatformNodeSettingsRefuseAHeldGrant(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	far := registerFar(t, f, acme.ID)
	if err := f.st.GrantNode(ctx, far, org, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.HoldNodeGrant(ctx, far, org); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"telemetry.node", "ingress.node"} {
		for _, dry := range []bool{true, false} {
			err := saveAs(t, f, operatorOf(org), map[string]any{key: "far"}, dry)
			wantBoundary(t, key+"=far", err, key+": node far's grant to the default organisation awaits an owner's approval of its key; "+
				"an owner of the default organisation approves it first (sheerglass nodes approve-key far <key id>, or the Nodes page)")
		}
	}
	snap, err := f.srv.Service().snapshot(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Telemetry.Node == "far" || snap.Ingress.Node == "far" {
		t.Errorf("saved: telemetry.node %q, ingress.node %q", snap.Telemetry.Node, snap.Ingress.Node)
	}
}

// A move of telemetry that recreates other organisations' containers says
// so in its plan, and each of those organisations reads it in its own log,
// with its own containers and no other organisation's.
func TestTelemetryMoveTellsOtherOrgs(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	if err := f.st.UpsertNode(ctx, store.Node{ID: "n-far", Name: "far"}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, "n-far", org, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	acmeShop := objName(t, f.st, acme.ID, "shop", "web")
	plan, err := f.srv.Service().SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"telemetry.node": "far"}), true)
	if err != nil {
		t.Fatal(err)
	}
	const told = "of 1 other organisation's apps"
	if !slices.ContainsFunc(plan.Effects, func(e string) bool { return strings.Contains(e, told) }) {
		t.Fatalf("the plan does not say other organisations' containers are recreated: %q", plan.Effects)
	}
	if es := entriesOf(t, f, acme.ID, "node.platform_recompose"); len(es) != 0 {
		t.Errorf("a dry run told acme: %+v", es)
	}
	res, err := f.srv.Service().SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"telemetry.node": "far"}), false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(res.Effects, func(e string) bool { return strings.Contains(e, told) }) {
		t.Errorf("the save's effects: %q", res.Effects)
	}
	es := entriesOf(t, f, acme.ID, "node.platform_recompose")
	if len(es) != 1 {
		t.Fatalf("acme's log: %d node.platform_recompose entries, want 1", len(es))
	}
	data := toJSON(t, es[0].Data)
	if !strings.Contains(data, acmeShop) || !strings.Contains(data, "telemetry.node") || es[0].Target != "box" {
		t.Errorf("acme's entry: target %q, data %s; want box, telemetry.node and %s", es[0].Target, data, acmeShop)
	}
	for _, other := range []string{objName(t, f.st, org, "shop", "web"), org, "operator"} {
		if strings.Contains(data, other) {
			t.Errorf("acme's entry names %q: %s", other, data)
		}
	}
	if es := entriesOf(t, f, org, "node.platform_recompose"); len(es) != 0 {
		t.Errorf("the saving organisation got the entry meant for others: %+v", es)
	}
}

// entriesOf is orgID's audit entries of action.
func entriesOf(t *testing.T, f *fixture, orgID, action string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, orgID), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return es
}
