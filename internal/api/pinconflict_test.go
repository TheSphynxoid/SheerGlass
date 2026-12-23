package api

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// A node that reports a network of its assignment in conflict (its pinned
// range overlaps what the node uses, read at its last apply) keeps it as it
// is. The intake keeps only what names a network of the node's assignment,
// with a range written as netip writes it. The operators get
// node.network_conflict, naming the app and the range (once per window:
// TestEveryKindOncePerWindow); the
// app's next deploy that pins the same range is refused, and one that pins
// another goes through.
func TestPinInConflictIsReportedAndHeld(t *testing.T) {
	f := newSvcFixture(t, true)
	ctx := context.Background()
	if _, err := f.routeFixture.fixture.owner.Deploy(ctx, "shop", netSpec("shop", "", "10.20.0.0/24"), nil); err != nil {
		t.Fatal(err)
	}
	net := objName(t, f.st, org, "shop", "default")
	o, err := f.st.Org(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rep := f.healthy()
	rep.NetworkConflicts = []NetworkConflict{{Network: net, Range: "10.20.0.0/24"}, {Network: "sg-not-there", Range: "10.1.0.0/24"},
		{Network: net, Range: "10.20.0.5/24"}, {Network: net, Range: "the disk is full"}, {Network: net, Range: "10.20.0.0/24"}}
	f.report(t, rep, now)
	stored, _, err := f.srv.Service().storedReport(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if want := []NetworkConflict{{Network: net, Range: "10.20.0.0/24"}}; len(stored.NetworkConflicts) != 1 || stored.NetworkConflicts[0] != want[0] {
		t.Fatalf("stored conflicts %+v, want %+v", stored.NetworkConflicts, want)
	}

	watchAt(t, f.svc, now)
	es := ofKind(outbox(t, f.fixture, org, true), "node.network_conflict")
	if len(es) != 1 {
		t.Fatalf("node.network_conflict events: %+v", es)
	}
	want := "app shop of organisation " + o.Slug + ": network default pins 10.20.0.0/24, which overlaps what the node uses"
	if !strings.Contains(es[0].Title, want) || es[0].NodeID != f.nodeID {
		t.Errorf("event %+v, want a title with %q", es[0], want)
	}

	_, err = f.routeFixture.fixture.owner.Deploy(ctx, "shop", netSpec("shop", "", "10.20.0.0/24"), nil)
	if err == nil || !strings.Contains(err.Error(), "network default pins 10.20.0.0/24, which overlaps what node box uses") {
		t.Fatalf("a deploy with the same pin: %v", err)
	}
	if _, err := f.routeFixture.fixture.owner.Deploy(ctx, "shop", netSpec("shop", "", "10.21.0.0/24"), nil); err != nil {
		t.Errorf("a deploy with another pin: %v", err)
	}
}

// A network whose range Docker chose (no spec pinned one: made before
// v0.20.0) is reported as holding the range, never as pinning it, and its
// way out is a deploy with a free range pinned.
func TestConflictOfAChosenRangeSaysItHolds(t *testing.T) {
	f := newSvcFixture(t, true)
	ctx := context.Background()
	if _, err := f.routeFixture.fixture.owner.Deploy(ctx, "shop", "name: shop\nservices:\n  web:\n    image: nginx:1.27\n", nil); err != nil {
		t.Fatal(err)
	}
	net := objName(t, f.st, org, "shop", "default")
	now := time.Now()
	rep := f.healthy()
	rep.NetworkConflicts = []NetworkConflict{{Network: net, Range: "172.18.0.0/16"}}
	f.report(t, rep, now)
	watchAt(t, f.svc, now)
	es := ofKind(outbox(t, f.fixture, org, true), "node.network_conflict")
	if len(es) != 1 {
		t.Fatalf("node.network_conflict events: %+v", es)
	}
	if !strings.Contains(es[0].Title, "network default holds 172.18.0.0/16") || strings.Contains(es[0].Title, "pins") {
		t.Errorf("title %q, want the network holding the range, not pinning it", es[0].Title)
	}
	if !strings.Contains(es[0].Body, "with a free range pinned") || strings.Contains(es[0].Body, "with none where it pins one now") {
		t.Errorf("body %q, want a deploy with a free range pinned as the way out", es[0].Body)
	}
}

// A deploy that changes or takes away a pinned range says, in its answer,
// that the node makes the network again, stopping its containers once; a
// new network's pin says nothing of the kind.
func TestDeploySaysAPinChangeRestarts(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	pinned := blogSpec + "networks:\n  default:\n    ipv4_subnet: 10.61.0.0/24\n"
	if _, err := f.owner.DeployResult(ctx, "blog", pinned, nil); err != nil {
		t.Fatal(err)
	}
	res, err := f.owner.DeployResult(ctx, "blog", blogSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(res.Warnings, func(w string) bool {
		return strings.Contains(w, "no longer pins the address range 10.61.0.0/24") && strings.Contains(w, "stops and starts the app's containers on it once")
	}) {
		t.Errorf("warnings %q: want the pin's taking away to say it restarts", res.Warnings)
	}
	// Unchanged: nothing said.
	if res, err = f.owner.DeployResult(ctx, "blog", blogSpec, nil); err != nil || slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "makes this network again") }) {
		t.Errorf("an unchanged deploy: %q, %v", res.Warnings, err)
	}
	// A new network's pin: nothing is made again.
	side := blogSpec + "networks:\n  side:\n    ipv4_subnet: 10.62.0.0/24\n"
	if res, err = f.owner.DeployResult(ctx, "blog", side, nil); err != nil || slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "makes this network again") }) {
		t.Errorf("a new network's pin: %q, %v", res.Warnings, err)
	}
}
