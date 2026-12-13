package api

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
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
	err = svc.GrantNode(ctx, operatorOf(org), "box", "acme")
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
	if err := svc.GrantNode(ctx, operatorOf(org), "box", "acme"); err != nil {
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
