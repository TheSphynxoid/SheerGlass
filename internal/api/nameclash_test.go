package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// Ruling F-3: two organisations that each ran an app shop before v0.16.0,
// each on its own node, have one set of legacy names (sg-shop-web,
// sg-shop-default). Migration 0021 recorded the default organisation's
// (the v0.15.3 fixture's shop on box); acme's shop, which lost the clash,
// runs unrecorded under the same names on its own node. Composed onto one
// node they would replace each other's containers and share a network.

// clashedAcme is the v0.15.3 fixture with an organisation acme whose app
// shop lost 0021's clash: acme holds node own (granted to it alone), where
// its shop's fragment runs under the legacy names sg-shop-web and
// sg-shop-default, with no records. box's agent renames, so only the
// names stand in the way of a grant.
func clashedAcme(t *testing.T) (*store.Store, *Service, store.Org, string) {
	t.Helper()
	st, svc, _ := openV0153(t)
	ctx := context.Background()
	acme, err := st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(ctx, store.Node{ID: "n-acme-own", Name: "own"}); err != nil {
		t.Fatal(err)
	}
	if err := st.GrantNode(ctx, "n-acme-own", acme.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{"domain": "acme.test", "registry": "ghcr.io/acme"}), false); err != nil {
		t.Fatal(err)
	}
	all := allApps(st, acme.ID)
	if _, err := all.EnsureApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	// As 0021 leaves an app that ran before it: legacy names.
	if err := all.SetAppNames(ctx, "shop", store.NamesLegacy); err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: acme.ID, resolve.LabelApp: "shop", resolve.LabelService: "web"}
	frag := &model.Assignment{
		Containers: []model.Container{{Name: "sg-shop-web", Image: "nginx:1.27", Labels: labels, Networks: []string{"sg-shop-default"}}},
		Networks:   []model.NetworkSpec{{Name: "sg-shop-default", Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: acme.ID, resolve.LabelApp: "shop"}}},
	}
	if err := st.Tx(ctx, func(tx *store.Store) error {
		_, err := writeFragments(ctx, allApps(tx, acme.ID), "shop", "dep-acme-legacy", map[string]*model.Assignment{"n-acme-own": frag})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if objs, err := all.Objects(ctx, "shop"); err != nil || len(objs) != 0 {
		t.Fatalf("acme's shop records %v, %v; want none (it lost the clash)", objs, err)
	}
	box, err := st.NodeIDByName(ctx, "box")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetNodeRenames(ctx, box, true); err != nil {
		t.Fatal(err)
	}
	return st, svc, acme, box
}

// A grant of box (where the default organisation's shop runs as
// sg-shop-web) to acme is refused while acme's shop runs under that name:
// the refusal names acme's app and the name, never the default
// organisation. Nothing is granted or audited. Once acme's shop is gone
// from its node, the grant goes through.
func TestGrantRefusedOnALegacyNameClash(t *testing.T) {
	st, svc, acme, box := clashedAcme(t)
	ctx := context.Background()
	def, err := st.Org(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	err = grantOnly(svc.GrantNode(ctx, operatorOf(org), "box", "acme"))
	wantKind(t, "a grant onto a clashing name", err, KindConflict)
	for _, want := range []string{"app shop of acme", "container name sg-shop-web", "node box"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q lacks %q", err, want)
		}
	}
	if def.Slug == "" || strings.Contains(err.Error(), def.Slug) || strings.Contains(err.Error(), def.ID) {
		t.Errorf("refusal %q names the other organisation (%s)", err, def.Slug)
	}
	gs, err := st.NodeGrants(ctx, box)
	if err != nil || slices.Contains(gs, acme.ID) {
		t.Fatalf("box's grants %v, %v after the refusal", gs, err)
	}

	// acme's shop removed from its node: nothing clashes.
	if err := st.Tx(ctx, func(tx *store.Store) error {
		_, err := writeFragments(ctx, allApps(tx, acme.ID), "shop", "dep-acme-gone", nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := grantOnly(svc.GrantNode(ctx, operatorOf(org), "box", "acme")); err != nil {
		t.Fatalf("grant with no clash left: %v", err)
	}
	if gs, _ := st.NodeGrants(ctx, box); !slices.Contains(gs, acme.ID) {
		t.Errorf("box's grants %v: acme not granted", gs)
	}
}

// The backstop: a node granted to acme past GrantNode's check (as a store
// out of step would be) is never composed with a name twice. acme's
// deploy of shop onto box, under its legacy names, is refused as a
// conflict naming its own object and the node, never the default
// organisation; nothing of it is stored, and box's assignment is as it
// was.
func TestComposeRefusesADuplicateName(t *testing.T) {
	st, svc, acme, box := clashedAcme(t)
	ctx := context.Background()
	if err := st.GrantNode(ctx, box, acme.ID, "test", time.Now()); err != nil { // past the service's refusal
		t.Fatal(err)
	}
	def, err := st.Org(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	before, g0, err := st.Assignment(ctx, box)
	if err != nil {
		t.Fatal(err)
	}
	spec := "name: shop\nservices:\n  web:\n    image: nginx:1.27\n    placement:\n      node: box\n"
	_, err = svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: spec})
	wantKind(t, "a deploy composing a name twice", err, KindConflict)
	for _, want := range []string{"sg-shop-", "app shop", "node box"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q lacks %q", err, want)
		}
	}
	if strings.Contains(err.Error(), def.Slug) || strings.Contains(err.Error(), def.ID) {
		t.Errorf("refusal %q names the other organisation", err)
	}
	fs, err := appFragments(ctx, allApps(st, acme.ID), "shop")
	if err != nil || len(fs) != 1 || fs[0].node != "n-acme-own" {
		t.Errorf("acme's shop fragments %+v, %v: want only its legacy one on its own node", fs, err)
	}
	after, g, err := st.Assignment(ctx, box)
	if err != nil || g != g0 || string(after) != string(before) {
		t.Errorf("box's assignment moved: generation %d -> %d, %v", g0, g, err)
	}

	// The same through a recompose of box: refused, nothing stored.
	if err := st.Tx(ctx, func(tx *store.Store) error {
		_, err := writeFragments(ctx, allApps(tx, acme.ID), "shop", "dep-acme-box", map[string]*model.Assignment{box: {
			Containers: []model.Container{{Name: "sg-shop-web", Image: "nginx:1.27",
				Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: acme.ID, resolve.LabelApp: "shop", resolve.LabelService: "web"}}},
		}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, err = svc.recompose(ctx, []string{box}, nil, false)
	var dup errDuplicateName
	if !errors.As(err, &dup) || dup.name != "sg-shop-web" || dup.kind != "container" {
		t.Fatalf("recompose = %v; want the duplicate container sg-shop-web", err)
	}
	if strings.Contains(err.Error(), def.Slug) || strings.Contains(err.Error(), "acme") {
		t.Errorf("recompose error %q names an organisation", err)
	}
	if _, g2, _ := st.Assignment(ctx, box); g2 != g0 {
		t.Errorf("box's generation moved %d -> %d", g0, g2)
	}
}

// Ruling F-4: a legacy name clash inside one organisation that v0.15.3
// already composed onto a node (app x's network y-z and app x-y's network
// z are both sg-x-y-z, unpinned, so the agent ran one network for both) is
// composed after the upgrade as before, with a Status warning naming only
// that organisation's apps: the start's recompose succeeds and the box's
// first poll with rename=1 is answered, not 500. A deploy that adds a
// duplicate of its own (x's new service y-web is sg-x-y-web, x-y's web) is
// still refused, and nothing of it is stored.
func TestHeldSameOrgDuplicateStillComposes(t *testing.T) {
	r := newRenameRig(t)
	ctx, st := r.ctx, r.st
	frag := func(app, service, network string) *model.Assignment {
		labels := map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: org, resolve.LabelApp: app}
		cl := maps.Clone(labels)
		cl[resolve.LabelService] = service
		nl := maps.Clone(labels)
		nl[resolve.LabelNetwork] = network
		return &model.Assignment{
			Containers: []model.Container{{Name: "sg-" + app + "-" + service, Image: "nginx:1.27", Labels: cl, Networks: []string{"sg-x-y-z"}}},
			Networks:   []model.NetworkSpec{{Name: "sg-x-y-z", Labels: nl}},
		}
	}
	frags := map[string]*model.Assignment{"x": frag("x", "web", "y-z"), "x-y": frag("x-y", "web", "z")}
	all := allApps(st, org)
	before, _ := r.stored(r.box)
	for _, app := range []string{"x", "x-y"} {
		if _, err := all.EnsureApp(ctx, app); err != nil {
			t.Fatal(err)
		}
		if err := all.SetAppNames(ctx, app, store.NamesLegacy); err != nil {
			t.Fatal(err)
		}
		if err := st.Tx(ctx, func(tx *store.Store) error {
			_, err := writeFragments(ctx, allApps(tx, org), app, "dep-"+app+"-legacy", map[string]*model.Assignment{r.box: frags[app]})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		// As v0.15.3 composed it: each fragment appended, the network twice.
		before.Containers = append(before.Containers, frags[app].Containers...)
		before.Networks = append(before.Networks, frags[app].Networks...)
	}
	b, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Tx(ctx, func(tx *store.Store) error {
		_, err := tx.ForNode(r.box).PutAssignment(ctx, b)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// The start's recompose of every node.
	if _, err := r.svc.RecomposeStale(ctx, org); err != nil {
		t.Fatalf("recompose at start: %v", err)
	}
	a, _ := r.stored(r.box)
	n := 0
	for _, nw := range a.Networks {
		if nw.Name == "sg-x-y-z" {
			n++
		}
	}
	if _, ok := container(a, "sg-x-web"); !ok || n != 2 {
		t.Fatalf("box after the start: sg-x-web %v, sg-x-y-z %d times; want both apps as before", ok, n)
	}
	// Nor does it keep the assignment from being made again when that can't be
	// opened.
	newSim(t, r.srv, r.box).report(nil)
	damageCell(t, &fixture{st: st}, "assignments", "body_enc", "node_id=?", r.box)
	r.svc.repairAssignment(ctx, r.box)
	repaired, _ := r.stored(r.box)
	if len(repaired.Networks) != len(a.Networks) || len(repaired.Containers) != len(a.Containers) {
		t.Errorf("repaired: %d networks and %d containers, want %d and %d", len(repaired.Networks), len(repaired.Containers), len(a.Networks), len(a.Containers))
	}
	// Two apps' network says nothing of which app sent what: sg-otel
	// neither joins it nor receives OTLP there.
	if otel, ok := container(a, telemetry.OtelName); ok {
		var conf string
		for _, f := range otel.Files {
			conf += string(f.Content)
		}
		if slices.Contains(otel.Networks, "sg-x-y-z") || strings.Contains(conf, "sg-x-y-z") {
			t.Errorf("sg-otel joins or receives on the shared sg-x-y-z: %v\n%s", otel.Networks, conf)
		}
	} else {
		t.Error("no sg-otel on the box")
	}
	status, err := r.svc.Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	ws := warningsOf(status.Warnings, WarnSharedName)
	if len(ws) != 1 || ws[0].Key != "x" {
		t.Fatalf("shared-name warnings %+v; want one, of x and x-y", ws)
	}
	for _, want := range []string{"apps x and x-y", "network name sg-x-y-z", "node box"} {
		if !strings.Contains(ws[0].Message, want) {
			t.Errorf("warning %q lacks %q", ws[0].Message, want)
		}
	}

	// The box's agent, upgraded, polls with rename=1: answered.
	const tok = "sgn_test-box-token"
	if err := st.PutNodeToken(ctx, r.box, hashToken(tok), time.Now()); err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(r.srv.Handler())
	t.Cleanup(hs.Close)
	req, err := http.NewRequest(http.MethodGet, hs.URL+"/v1/nodes/"+r.box+"/assignment?after=0&"+sealCapability+"=1&"+rollingCapability+"=1&"+renameCapability+"=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("poll with rename=1: %d %s", resp.StatusCode, body)
	}
	if on, err := st.NodeRenames(ctx, r.box); err != nil || !on {
		t.Errorf("box's renames flag %v, %v; want on", on, err)
	}
	_, g1 := r.stored(r.box)

	// A deploy of x adding a duplicate of its own is refused.
	spec := "name: x\nservices:\n  web:\n    image: nginx:1.27\n    placement:\n      node: box\n  y-web:\n    image: nginx:1.27\n    placement:\n      node: box\n"
	_, err = r.svc.Deploy(ctx, OwnerActor(org, SourceCLI), "x", DeployRequest{Spec: spec})
	wantKind(t, "a deploy adding a duplicate name", err, KindConflict)
	if !strings.Contains(err.Error(), "sg-x-y-web") {
		t.Errorf("refusal %q does not name sg-x-y-web", err)
	}
	if _, g2 := r.stored(r.box); g2 != g1 {
		t.Errorf("box's generation moved %d -> %d on a refused deploy", g1, g2)
	}
	if fs, err := appFragments(ctx, all, "x"); err != nil || len(fs) != 1 || strings.Contains(fs[0].fragment, "sg-x-y-web") {
		t.Errorf("x's fragments %+v, %v; want its legacy one alone", fs, err)
	}
}

// One node that cannot be composed keeps no other node from its
// recompose: the start's recompose of every node fails naming that node,
// and the others are composed all the same. A duplicate across
// organisations is refused even when the node's stored assignment already
// holds it twice.
func TestRecomposeAllComposesEachNodeOnItsOwn(t *testing.T) {
	st, svc, acme, box := clashedAcme(t)
	ctx := context.Background()
	// A cross-organisation duplicate on box, past the service's refusals.
	if err := st.GrantNode(ctx, box, acme.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := st.Tx(ctx, func(tx *store.Store) error {
		_, err := writeFragments(ctx, allApps(tx, acme.ID), "shop", "dep-acme-box", map[string]*model.Assignment{box: {
			Containers: []model.Container{{Name: "sg-shop-web", Image: "nginx:1.27",
				Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: acme.ID, resolve.LabelApp: "shop", resolve.LabelService: "web"}}},
		}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// box's stored assignment holds both (as a store out of step might):
	// two organisations' duplicate is refused all the same.
	held, _, err := st.Assignment(ctx, box)
	if err != nil {
		t.Fatal(err)
	}
	var ha model.Assignment
	if err := json.Unmarshal(held, &ha); err != nil {
		t.Fatal(err)
	}
	ha.Containers = append(ha.Containers, model.Container{Name: "sg-shop-web", Image: "nginx:1.27"})
	if held, err = json.Marshal(ha); err != nil {
		t.Fatal(err)
	}
	if err := st.Tx(ctx, func(tx *store.Store) error {
		_, err := tx.ForNode(box).PutAssignment(ctx, held)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// far's blog changes, so far has something to recompose.
	far, err := st.NodeIDByName(ctx, "far")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetNodeRolling(ctx, far, true); err != nil {
		t.Fatal(err)
	}
	_, gFar0, err := st.Assignment(ctx, far)
	if err != nil {
		t.Fatal(err)
	}
	_, gBox0, err := st.Assignment(ctx, box)
	if err != nil {
		t.Fatal(err)
	}
	es, err := svc.RecomposeStale(ctx, org)
	var dup errDuplicateName
	if !errors.As(err, &dup) || !strings.Contains(err.Error(), "node box") {
		t.Fatalf("recompose at start = %v; want box's duplicate", err)
	}
	if _, g, _ := st.Assignment(ctx, box); g != gBox0 {
		t.Errorf("box's generation moved %d -> %d", gBox0, g)
	}
	if _, g, _ := st.Assignment(ctx, far); g == gFar0 {
		t.Errorf("far was not recomposed past box's failure (effects %+v)", es)
	}
	if !slices.ContainsFunc(es, func(e NodeEffect) bool { return e.Node == "far" }) {
		t.Errorf("effects %+v lack far", es)
	}
}
