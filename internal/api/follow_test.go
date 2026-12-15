package api

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestChooseFollowerOneNodeAtATime(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	n := func(key, v string, seen time.Duration) followNode {
		return followNode{Key: key, Version: v, LastSeen: ago(seen)}
	}
	const sv = "v0.5.0"
	miss := func(d time.Duration, v string) followMiss { return followMiss{At: ago(d), Version: v} }
	for _, tc := range []struct {
		name   string
		server string
		nodes  []followNode
		st     followState
		want   followState
	}{
		{name: "a dev server targets nobody", server: "dev",
			nodes: []followNode{n("a", "v0.4.0", 10*time.Second)}, want: followState{}},
		{name: "nobody older", server: sv,
			nodes: []followNode{n("a", "v0.5.0", 10*time.Second), n("b", "v0.6.0", 5*time.Second)}, want: followState{Server: sv}},
		{name: "the one seen longest ago first", server: sv,
			nodes: []followNode{n("a", "v0.4.0", 10*time.Second), n("b", "v0.4.9", 40*time.Second), n("c", "v0.5.0", 90*time.Second)},
			want:  followState{Server: sv, Node: "b", Since: now}},
		{name: "dev and unknown agents are never targeted", server: sv,
			nodes: []followNode{n("a", "dev", 50*time.Second), n("b", "", 40*time.Second), n("c", "v0.4.0", 10*time.Second)},
			want:  followState{Server: sv, Node: "c", Since: now}},
		{name: "an offline node is not targeted", server: sv,
			nodes: []followNode{n("a", "v0.4.0", time.Hour)}, want: followState{Server: sv}},
		{name: "the in-flight node keeps the target", server: sv,
			nodes: []followNode{n("a", "v0.4.0", 50*time.Second), n("b", "v0.4.0", 10*time.Second)},
			st:    followState{Server: sv, Node: "b", Since: ago(14 * time.Minute)},
			want:  followState{Server: sv, Node: "b", Since: ago(14 * time.Minute)}},
		{name: "a node that reports the target is done; the next follows", server: sv,
			nodes: []followNode{n("a", "v0.4.0", 50*time.Second), n("b", "v0.5.0", 10*time.Second)},
			st:    followState{Server: sv, Node: "b", Since: ago(time.Minute)},
			want:  followState{Server: sv, Node: "a", Since: now}},
		{name: "after 15 minutes the next node follows", server: sv,
			nodes: []followNode{n("a", "v0.4.0", 50*time.Second), n("b", "v0.4.0", 60*time.Second)},
			st:    followState{Server: sv, Node: "b", Since: ago(15 * time.Minute)},
			want:  followState{Server: sv, Node: "a", Since: now, TimedOut: map[string]followMiss{"b": miss(0, "v0.4.0")}}},
		{name: "a node that timed out is left alone; nobody else is older", server: sv,
			nodes: []followNode{n("a", "v0.4.0", 50*time.Second), n("b", "v0.4.0", 60*time.Second)},
			st:    followState{Server: sv, Node: "a", Since: ago(16 * time.Minute), TimedOut: map[string]followMiss{"b": miss(time.Hour, "v0.4.0")}},
			want:  followState{Server: sv, TimedOut: map[string]followMiss{"a": miss(0, "v0.4.0"), "b": miss(time.Hour, "v0.4.0")}}},
		{name: "a timed-out node does not hold the slot from the others", server: sv,
			nodes: []followNode{n("a", "v0.4.0", 90*time.Second), n("b", "v0.4.0", 10*time.Second)},
			st:    followState{Server: sv, TimedOut: map[string]followMiss{"a": miss(5*time.Hour, "v0.4.0")}},
			want:  followState{Server: sv, Node: "b", Since: now, TimedOut: map[string]followMiss{"a": miss(5*time.Hour, "v0.4.0")}}},
		{name: "after 6 hours a timed-out node is asked again", server: sv,
			nodes: []followNode{n("a", "v0.4.0", 90*time.Second)},
			st:    followState{Server: sv, TimedOut: map[string]followMiss{"a": miss(6*time.Hour, "v0.4.0")}},
			want:  followState{Server: sv, Node: "a", Since: now}},
		{name: "a timed-out node whose version changed is asked again", server: sv,
			nodes: []followNode{n("a", "v0.4.1", 90*time.Second)},
			st:    followState{Server: sv, TimedOut: map[string]followMiss{"a": miss(time.Hour, "v0.4.0")}},
			want:  followState{Server: sv, Node: "a", Since: now, TimedOut: map[string]followMiss{"a": miss(time.Hour, "v0.4.0")}}},
		{name: "a new server version starts afresh", server: "v0.6.0",
			nodes: []followNode{n("a", "v0.4.0", 90*time.Second)},
			st:    followState{Server: sv, TimedOut: map[string]followMiss{"a": miss(time.Hour, "v0.4.0")}},
			want:  followState{Server: "v0.6.0", Node: "a", Since: now}},
		{name: "a node that is applying is not asked", server: sv,
			nodes: []followNode{{Key: "a", Version: "v0.4.0", LastSeen: ago(90 * time.Second), Applying: true}, n("b", "v0.4.0", 10*time.Second)},
			want:  followState{Server: sv, Node: "b", Since: now}},
		{name: "a node asked just before it applies gives its turn back, and has not missed it", server: sv,
			nodes: []followNode{{Key: "a", Version: "v0.4.0", LastSeen: ago(10 * time.Second), Applying: true}},
			st:    followState{Server: sv, Node: "a", Since: ago(16 * time.Minute)},
			want:  followState{Server: sv}},
		{name: "all done", server: sv,
			nodes: []followNode{n("a", "v0.5.0", 50*time.Second)},
			st:    followState{Server: sv, Node: "a", Since: ago(time.Minute)},
			want:  followState{Server: sv}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := chooseFollower(tc.server, tc.nodes, tc.st, now)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// nodeClient registers another node and returns its id and client.
func nodeClient(t *testing.T, f *fixture, name string) (string, *Client) {
	t.Helper()
	ctx := context.Background()
	join, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, join, NodeInfo{Name: name, Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 1, MemoryMB: 512}, "")
	if err != nil {
		t.Fatal(err)
	}
	return reg.NodeID, testClient(t, f.http.URL, reg.NodeToken)
}

func TestPollTargetsOneOlderAgent(t *testing.T) {
	f := newFixtureWith(t, 20*time.Millisecond, func(c *fixtureConf) { c.Version = "v0.5.0" })
	ctx := context.Background()
	// The fixture's node polls first, so it is the one seen longest ago.
	a, err := f.node.Poll(ctx, f.nodeID, 0, "v0.4.0")
	if err != nil {
		t.Fatal(err)
	}
	if a.TargetVersion != "v0.5.0" {
		t.Fatalf("first older node: target %q", a.TargetVersion)
	}
	otherID, otherC := nodeClient(t, f, "other")
	b, err := otherC.Poll(ctx, otherID, 0, "v0.4.0")
	if err != nil {
		t.Fatal(err)
	}
	if b.TargetVersion != "" {
		t.Fatalf("a second node got a target while the first follows: %q", b.TargetVersion)
	}
	// The first reports the target: it is done, and the next one follows.
	if a, err = f.node.Poll(ctx, f.nodeID, 0, "v0.5.0"); err != nil || a.TargetVersion != "" {
		t.Fatalf("done node: %+v, %v", a, err)
	}
	if b, err = otherC.Poll(ctx, otherID, 0, "v0.4.0"); err != nil || b.TargetVersion != "v0.5.0" {
		t.Fatalf("next node: %+v, %v", b, err)
	}
	// An agent that sends no version (older than this protocol) gets none.
	if a, err = f.node.Poll(ctx, f.nodeID, 0, ""); err != nil || a.TargetVersion != "" {
		t.Fatalf("no version: %+v, %v", a, err)
	}
}

// The polls of a node that is applying use up no turn to upgrade: they are
// answered no version and no assignment, however long it takes, and the
// first poll after is asked. The version they name is kept (a log stream
// asks an agent again when it changes).
func TestApplyingNodeKeepsItsTurnToUpgrade(t *testing.T) {
	f := newFixtureWith(t, 20*time.Millisecond, func(c *fixtureConf) { c.Version = "v0.19.0" })
	ctx := context.Background()
	if _, err := f.st.PutAssignment(ctx, f.nodeID, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	fol := &f.srv.Service().follow
	if err := f.node.PollApplying(ctx, f.nodeID, "v0.18.0"); err != nil {
		t.Fatal(err)
	}
	if st := fol.state; st.Node != "" {
		t.Errorf("a node that is applying was asked to upgrade: %+v", st)
	}
	if v := fol.version(nodeKey(f.nodeID)); v != "v0.18.0" {
		t.Errorf("version = %q while it applies, want v0.18.0", v)
	}
	if a, err := f.node.Poll(ctx, f.nodeID, 1<<40, "v0.18.0"); err != nil || a.TargetVersion != "v0.19.0" {
		t.Errorf("the first poll after the apply: %+v, %v", a, err)
	}
}

func TestDevServerTargetsNobody(t *testing.T) {
	f := newFixtureWith(t, 20*time.Millisecond, func(c *fixtureConf) { c.Version = "dev" })
	a, err := f.node.Poll(context.Background(), f.nodeID, 0, "v0.4.0")
	if err != nil || a.TargetVersion != "" {
		t.Fatalf("%+v, %v", a, err)
	}
}

func TestReportedUpgradeOutcomeIsAuditedOnTheNode(t *testing.T) {
	f := newFixture(t, 20*time.Millisecond)
	ctx := context.Background()
	rep := Report{Containers: []ContainerState{}, Events: []Event{},
		Upgrade: &UpgradeRecord{Event: "rolled_back", Node: "spoofed", From: "v0.4.0", To: "v0.5.0", Server: "upgraded", Agent: "rolled_back",
			Backup: "/root/sheerglass-backups/20261204T120000Z", Error: "node did not report after the restart"}}
	if err := f.node.Report(ctx, f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
	es := platformEntries(t, f, "upgrade.rolled_back")
	if len(es) != 1 {
		t.Fatalf("entries %v", es)
	}
	if e := es[0]; e.Target != f.nodeID || e.Data["to"] != "v0.5.0" || e.Data["agent"] != "rolled_back" || e.Data["node"] != f.nodeID || e.Data["server"] != nil {
		t.Fatalf("entry %+v", e)
	}
	// An event other than an outcome is not recorded, and does not refuse
	// the report.
	rep.Upgrade = &UpgradeRecord{Event: "started", To: "v0.5.0"}
	if err := f.node.Report(ctx, f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
	if es := platformEntries(t, f, "upgrade.started"); len(es) != 0 {
		t.Fatalf("started recorded from a node: %v", es)
	}
	rep.Upgrade = &UpgradeRecord{Event: "completed", From: "v0.4.0", To: "v0.5.0", Agent: "upgraded"}
	if err := f.node.Report(ctx, f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
	if es := platformEntries(t, f, "upgrade.completed"); len(es) != 1 || es[0].Target != f.nodeID {
		t.Fatalf("completed %v", es)
	}
}
