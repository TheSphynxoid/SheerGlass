package api

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// blobSpec is an app whose one service carries an env value of n bytes.
func blobSpec(name string, n int) string {
	return "name: " + name + "\nservices:\n  web:\n    image: nginx:1.27\n    env:\n      BLOB: \"" + strings.Repeat("x", n) + "\"\n"
}

// partOn is what org's apps take of nodeID's assignment, as the share
// counts it (partSize).
func partOn(t *testing.T, f *fixture, orgID, nodeID string) int {
	t.Helper()
	ctx := context.Background()
	all := allApps(f.st, orgID)
	rows, err := carriedNodeFragments(ctx, f.st, all, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	job, err := f.srv.Service().longestJob(ctx, all)
	if err != nil {
		t.Fatal(err)
	}
	n, err := orgPart(rows, "", job)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A node's assignment is sealed whole, so the organisations granted a node
// share what it may hold. One organisation's deploy that would take more
// than its share is refused, saying so, before anything is stored, and the
// other organisation still deploys within its own. A deploy that doesn't
// grow its organisation's part goes, also over a share a later grant made
// smaller.
func TestNoOrganisationTakesMoreThanItsShareOfANode(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	svc := f.srv.Service()
	const blob = 32 << 10
	// acme's part first as large as the default organisation's, so that
	// one share fits both and one blob more of acme's.
	if d, a := partOn(t, f, org, f.nodeID), partOn(t, f, acme.ID, f.nodeID); d > a {
		deployAs(t, f, acme.ID, "pad", blobSpec("pad", d-a), nil)
	}
	share := max(partOn(t, f, org, f.nodeID), partOn(t, f, acme.ID, f.nodeID)) + blob + blob/2
	svc.nodeBudget = 2 * share

	deployAs(t, f, acme.ID, "fill1", blobSpec("fill1", blob), nil)
	_, gen := nodeAssignment(t, f, f.nodeID)
	_, err := svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "fill2", DeployRequest{Spec: blobSpec("fill2", blob)})
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindConflict || !strings.Contains(se.Message, "share") || !strings.Contains(se.Message, "node") {
		t.Fatalf("a deploy over the organisation's share of the node: %v", err)
	}
	if _, _, err := allApps(f.st, acme.ID).LatestSpec(ctx, "fill2"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the refused deploy stored a spec: %v", err)
	}
	if _, g := nodeAssignment(t, f, f.nodeID); g != gen {
		t.Errorf("the refused deploy recomposed the node: generation %d, was %d", g, gen)
	}
	if got := partOn(t, f, acme.ID, f.nodeID); got > share {
		t.Errorf("acme takes %d bytes of the node, more than its share %d", got, share)
	}

	// The default organisation deploys within its share, whatever acme took.
	deployAs(t, f, org, "big", blobSpec("big", blob), nil)

	// A third organisation granted the node makes every share smaller;
	// acme's deploy that changes nothing still goes, one that grows doesn't.
	third, err := f.st.CreateOrg(ctx, "third", "Third")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, f.nodeID, third.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	svc.nodeBudget = 3 * (partOn(t, f, acme.ID, f.nodeID) - 100)
	deployAs(t, f, acme.ID, "fill1", blobSpec("fill1", blob), nil)
	if _, err := svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "fill1", DeployRequest{Spec: blobSpec("fill1", blob+1)}); !errors.As(err, &se) || se.Kind != KindConflict {
		t.Errorf("a deploy that grows a part over its share: %v", err)
	}
}

// A move brings the app's part of each node to the target organisation:
// one that would take the target over its share of a node is refused, and
// the app stays where it was.
func TestMoveWithinTheTargetsShareOfANode(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	p := r.plan(t, "perline")
	rows, err := carriedNodeFragments(ctx, r.st, allApps(r.st, org), r.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	// galerie's part as acme counts it, with acme's backup targets.
	job, err := r.svc.longestJob(ctx, allApps(r.st, r.acme.ID))
	if err != nil {
		t.Fatal(err)
	}
	gal := 0
	for _, row := range rows {
		if row.app == "galerie" {
			gal, err = orgPart([]fragmentRow{row}, "", job)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	grants, err := r.st.NodeGrants(ctx, r.nodeID)
	if err != nil || gal == 0 {
		t.Fatalf("galerie's fragment: %d bytes, grants %v, %v", gal, grants, err)
	}
	r.svc.nodeBudget = len(grants) * (partOn(t, r.fixture, r.acme.ID, r.nodeID) + gal - 1)
	_, err = r.svc.MoveApp(ctx, r.op, "galerie", MoveRequest{To: "acme", Name: "perline", Plan: p.Digest})
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindConflict || !strings.Contains(se.Message, "share") {
		t.Fatalf("a move over the target's share: %v", err)
	}
	if _, _, err := allApps(r.st, org).LatestSpec(ctx, "galerie"); err != nil {
		t.Errorf("galerie left its organisation: %v", err)
	}
	r.svc.nodeBudget = 0
	if _, err := r.svc.MoveApp(ctx, r.op, "galerie", MoveRequest{To: "acme", Name: "perline", Plan: p.Digest}); err != nil {
		t.Errorf("the move within the share: %v", err)
	}
}
