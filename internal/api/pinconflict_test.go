package api

import (
	"context"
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
