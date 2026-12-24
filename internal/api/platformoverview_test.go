package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const gib = int64(1) << 30

// disksAt is a report's docker and data filesystems, used GiB of 100 and
// of 200.
func disksAt(docker, data int64) []DiskUsage {
	return []DiskUsage{{Name: "docker", UsedBytes: docker * gib, TotalBytes: 100 * gib},
		{Name: "data", UsedBytes: data * gib, TotalBytes: 200 * gib}}
}

// overNode stores node name (id n-<name>, 4 cores, 8 GiB), last seen at
// seen, granted to the default organisation.
func overNode(t *testing.T, f *fixture, name string, seen time.Time) string {
	t.Helper()
	ctx := context.Background()
	id := "n-" + name
	if err := f.st.UpsertNode(ctx, store.Node{ID: id, Name: name, Arch: "amd64", Availability: "always-on",
		CPUs: 4, MemoryMB: 8192, LastSeen: seen}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, id, org, "test", seen); err != nil {
		t.Fatal(err)
	}
	return id
}

// storeReport stores rep as nodeID's report, made at at.
func storeReport(t *testing.T, f *fixture, nodeID string, rep Report, at time.Time) {
	t.Helper()
	if err := f.st.PutNodeReport(context.Background(), nodeID, toJSON(t, rep), at); err != nil {
		t.Fatal(err)
	}
}

func overviewOf(t *testing.T, f *fixture) PlatformOverview {
	t.Helper()
	o, err := f.srv.Service().PlatformOverview(context.Background(), grantOp())
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func nodeOf(t *testing.T, o PlatformOverview, name string) PlatformNode {
	t.Helper()
	i := slices.IndexFunc(o.Nodes, func(n PlatformNode) bool { return n.Name == name })
	if i < 0 {
		t.Fatalf("no node %s in %+v", name, o.Nodes)
	}
	return o.Nodes[i]
}

// itemsOf are o's attention items of kind, "<severity> <node>: <message>".
func itemsOf(o PlatformOverview, kind string) []string {
	var out []string
	for _, a := range o.Attention {
		if a.Kind == kind {
			out = append(out, fmt.Sprintf("%s %s: %s", a.Severity, a.Node, a.Message))
		}
	}
	return out
}

// overviewFixture is a fixture of version v0.18.0 on a clock the test
// moves, without its own node: each test adds the nodes it is about.
func overviewFixture(t *testing.T, opt func(*fixtureConf)) (*fixture, *testClock) {
	t.Helper()
	clock := &testClock{t: time.Now().UTC().Truncate(time.Second)}
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) {
		c.Now = clock.Now
		c.Version = "v0.18.0"
		if opt != nil {
			opt(c)
		}
	})
	db := store.Unscoped(f.st, "test: no node but the test's own")
	for _, q := range []string{`DELETE FROM node_grants`, `DELETE FROM nodes`} {
		if _, err := db.ExecContext(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	return f, clock
}

// Five nodes, each in another state: worst first, only fresh figures in the
// totals, and one filesystem reported twice counted once.
func TestPlatformOverviewFigures(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	now := clock.Now()
	// "roomy" has two filesystems, "single" one that is reported twice and
	// filled a little between the two readings.
	storeReport(t, f, overNode(t, f, "roomy", now), Report{Containers: []ContainerState{
		{Name: "c1", State: "running"}, {Name: "c2", State: "restarting"}, {Name: "c3", State: "exited"}},
		Disks: disksAt(20, 60)}, now)
	storeReport(t, f, overNode(t, f, "single", now), Report{Disks: []DiskUsage{
		{Name: "docker", UsedBytes: 50 * gib, TotalBytes: 100 * gib},
		{Name: "data", UsedBytes: 50*gib + 1000, TotalBytes: 100 * gib}}}, now)
	storeReport(t, f, overNode(t, f, "full", now), Report{Disks: disksAt(96, 20)}, now)
	storeReport(t, f, overNode(t, f, "gone", now.Add(-3*time.Hour)), Report{Disks: disksAt(50, 50),
		Containers: []ContainerState{{Name: "c1", State: "running"}}}, now.Add(-3*time.Hour))
	storeReport(t, f, overNode(t, f, "older", now), Report{Containers: []ContainerState{{Name: "c1", State: "running"}}}, now)

	o := overviewOf(t, f)
	var order []string
	for _, n := range o.Nodes {
		order = append(order, n.Name)
	}
	if want := []string{"full", "gone", "older", "single", "roomy"}; !slices.Equal(order, want) {
		t.Fatalf("order %v, want %v", order, want)
	}
	roomy := nodeOf(t, o, "roomy")
	if !roomy.Online || roomy.Stale || !roomy.ReportedAt.Equal(now) || roomy.Cores == nil || *roomy.Cores != 4 || roomy.MemoryMB == nil || *roomy.MemoryMB != 8192 ||
		len(roomy.Disks) != 2 || roomy.Disks[0] != (PlatformDisk{Name: "docker", UsedBytes: 20 * gib, TotalBytes: 100 * gib}) ||
		roomy.Containers == nil || *roomy.Containers != (ContainerCounts{Running: 1, Restarting: 1, Failed: 1}) {
		t.Errorf("roomy = %s", toJSON(t, roomy))
	}
	if d := nodeOf(t, o, "single").Disks; len(d) != 1 || d[0] != (PlatformDisk{Name: "docker+data", UsedBytes: 50*gib + 1000, TotalBytes: 100 * gib}) {
		t.Errorf("single's disks = %+v, want one, the fuller reading", d)
	}
	if n := nodeOf(t, o, "gone"); n.Online || !n.Stale || len(n.Disks) != 2 || n.Containers != nil {
		t.Errorf("gone = %s; want its last disks, stale, and unknown containers", toJSON(t, n))
	}
	if n := nodeOf(t, o, "older"); !n.Online || n.Stale || n.Disks != nil || n.Containers == nil {
		t.Errorf("older = %s; want unknown disks", toJSON(t, n))
	}
	used := (96+20+20+60+50)*gib + 1000 // full, roomy, single
	if tt := o.Totals; tt.Nodes != 5 || tt.NodesOnline != 4 || tt.NodesCounted != 3 || tt.Disks == nil ||
		*tt.Disks != (PlatformDiskTotals{UsedBytes: used, FreeBytes: 700*gib - used, TotalBytes: 700 * gib}) {
		t.Errorf("totals = %s", toJSON(t, o.Totals))
	}
	if m := o.Totals.Memory; m == nil || m.NodesCounted != 5 || m.Cores != 20 || m.MemoryMB != 5*8192 {
		t.Errorf("memory totals = %+v", m)
	}
	if got := itemsOf(o, AttentionDisk); !slices.Equal(got, []string{"critical full: node full: docker is 96% full"}) {
		t.Errorf("disk items = %q", got)
	}
	if got := itemsOf(o, AttentionNode); !slices.Equal(got, []string{"critical gone: node gone is not responding"}) {
		t.Errorf("node items = %q", got)
	}
	if n := len(o.Attention); n < 3 || o.Attention[0].Severity != "critical" || o.Attention[n-1].Severity != "warning" {
		t.Errorf("attention isn't critical first: %+v", o.Attention)
	}
}

// With nothing to count, the sums are unknown, not 0. A node that measured
// one filesystem alone is in no sum, and not among the fine ones: how full
// the other is isn't known.
func TestPlatformOverviewNothingCounted(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	if o := overviewOf(t, f); o.Nodes == nil || o.Attention == nil || o.Totals.Disks != nil || o.Totals.Memory != nil || o.Totals.NodesCounted != 0 {
		t.Errorf("no node: %s", toJSON(t, o))
	}
	storeReport(t, f, overNode(t, f, "half", clock.Now()), Report{Disks: disksAt(10, 0)[:1]}, clock.Now())
	if o := overviewOf(t, f); o.Totals.Disks != nil {
		t.Errorf("half measured: totals %s", toJSON(t, o.Totals))
	}
	storeReport(t, f, overNode(t, f, "busy", clock.Now()), Report{Disks: disksAt(50, 50)}, clock.Now())
	o := overviewOf(t, f)
	if n := nodeOf(t, o, "half"); len(n.Disks) != 1 || o.Totals.NodesCounted != 1 || o.Nodes[0].Name != "half" {
		t.Errorf("half measured: %s, totals %s", toJSON(t, n), toJSON(t, o.Totals))
	}
}

// Two figures are one filesystem only when both differ by less than 1%: two
// disks that are merely alike stay two, or one's space would vanish from the
// totals.
func TestPlatformOneFilesystem(t *testing.T) {
	const size = int64(1_000_000)
	for _, c := range []struct {
		name        string
		used, total int64 // the data disk's, beside 500,000 of size
		one         bool
	}{
		{"the same", 500_000, size, true},
		{"filled by 0.9% meanwhile", 504_500, size, true},
		{"used 1% apart", 505_051, size, false},
		{"used 2% apart", 510_205, size, false},
		{"total 2% apart", 500_000, 1_020_409, false},
	} {
		ds := platformDisks([]DiskUsage{{Name: "docker", UsedBytes: 500_000, TotalBytes: size}, {Name: "data", UsedBytes: c.used, TotalBytes: c.total}})
		if one := len(ds) == 1 && ds[0].Name == oneDisk; one != c.one || !one && len(ds) != 2 {
			t.Errorf("%s: %+v, want one %v", c.name, ds, c.one)
		}
	}
	if ds := platformDisks([]DiskUsage{{Name: "docker", TotalBytes: size}, {Name: "data", TotalBytes: size}}); len(ds) != 1 {
		t.Errorf("empty: %+v", ds)
	}
}

// A report is fresh for reportStaleAfter, as it is for the alerts. A stale
// figure is in no total; a node that never reported has none at all.
func TestPlatformOverviewStale(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	now := clock.Now()
	rep := Report{Containers: []ContainerState{{Name: "c1", State: "running"}}, Disks: disksAt(50, 50)}
	storeReport(t, f, overNode(t, f, "fresh", now), rep, now.Add(-24*time.Minute))
	storeReport(t, f, overNode(t, f, "stale", now), rep, now.Add(-25*time.Minute))
	overNode(t, f, "silent", now)
	storeReport(t, f, overNode(t, f, "latest", now), rep, now)

	o := overviewOf(t, f)
	if n := nodeOf(t, o, "fresh"); n.Stale || n.Containers == nil {
		t.Errorf("24 min: %s", toJSON(t, n))
	}
	if n := nodeOf(t, o, "stale"); !n.Stale || !n.Online || len(n.Disks) != 2 || n.Containers != nil {
		t.Errorf("25 min: %s", toJSON(t, n))
	}
	silent := nodeOf(t, o, "silent")
	if raw := toJSON(t, silent); silent.Stale || !strings.Contains(raw, `"disks":null`) || !strings.Contains(raw, `"containers":null`) {
		t.Errorf("never reported: %s", raw)
	}
	if o.Totals.NodesCounted != 2 || o.Totals.Disks == nil || o.Totals.Disks.TotalBytes != 600*gib {
		t.Errorf("totals = %s", toJSON(t, o.Totals))
	}
	// The alerts don't read a report from before SheerGlass started, so the
	// overview doesn't call its figures fresh.
	if err := f.srv.Service().NotifyWatch(context.Background(), now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	o = overviewOf(t, f)
	if !nodeOf(t, o, "fresh").Stale || nodeOf(t, o, "latest").Stale {
		t.Errorf("after a start: fresh %s, latest %s", toJSON(t, nodeOf(t, o, "fresh")), toJSON(t, nodeOf(t, o, "latest")))
	}
}

// A node whose Docker doesn't answer can't measure its disks, so its report
// repeats the last figures: they are shown as old, count nowhere and raise
// no disk item. The node is an item, which names the last disk figure when
// it was high.
func TestPlatformDockerSilent(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	now := clock.Now()
	silent := func(name string, docker, data int64, seen, at time.Time) {
		storeReport(t, f, overNode(t, f, name, seen), Report{ContainersUnknown: true, Disks: disksAt(docker, data)}, at)
	}
	silent("half", 50, 50, now, now)
	silent("nearly", 84, 20, now, now)
	silent("high", 85, 194, now, now) // the data disk is at 97%
	silent("gone", 96, 20, now.Add(-time.Hour), now.Add(-time.Hour))
	silent("old", 96, 20, now, now.Add(-time.Hour))
	storeReport(t, f, overNode(t, f, "fine", now), Report{Disks: disksAt(10, 10)}, now)
	storeReport(t, f, overNode(t, f, "warned", now), Report{Disks: disksAt(86, 10)}, now)
	never := overNode(t, f, "nodisks", now)
	storeReport(t, f, never, Report{ContainersUnknown: true}, now)

	o := overviewOf(t, f)
	const says = ": Docker does not answer there, so its disks and containers can't be read until it does"
	want := []string{
		"critical gone: node gone is not responding",
		"warning half: node half" + says,
		"warning high: node high" + says + "; its data disk was 97% full when last read, which may be the cause",
		"warning nearly: node nearly" + says,
		"warning nodisks: node nodisks" + says}
	if got := itemsOf(o, AttentionNode); !slices.Equal(got, want) {
		t.Errorf("node items =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := itemsOf(o, AttentionDisk); !slices.Equal(got, []string{"warning warned: node warned: docker is 86% full"}) {
		t.Errorf("disk items = %q", got)
	}
	var order []string
	for _, n := range o.Nodes {
		order = append(order, n.Name)
	}
	if want := []string{"gone", "warned", "half", "high", "nearly", "nodisks", "old", "fine"}; !slices.Equal(order, want) {
		t.Errorf("order %v, want %v", order, want)
	}
	if n := nodeOf(t, o, "high"); !n.DockerSilent || !n.Stale || !n.Online || len(n.Disks) != 2 || n.Containers != nil || !n.ReportedAt.Equal(now) {
		t.Errorf("high = %s", toJSON(t, n))
	}
	// What an old report said of Docker says nothing of now.
	for _, name := range []string{"gone", "old", "fine"} {
		if nodeOf(t, o, name).DockerSilent {
			t.Errorf("%s: Docker is said not to answer", name)
		}
	}
	if o.Totals.NodesCounted != 2 || o.Totals.NodesOnline != 7 {
		t.Errorf("totals = %s", toJSON(t, o.Totals))
	}
}

// The thresholds are the alerts': 84.9% says nothing, 85% warns and 95% is
// critical, and the watcher raises disk.low for the same nodes with the
// same words. A stale figure raises neither.
func TestPlatformDiskThresholds(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	now := clock.Now()
	put := func(name string, per1000 int64, at time.Time) {
		storeReport(t, f, overNode(t, f, name, now), Report{Disks: []DiskUsage{
			{Name: "docker", UsedBytes: per1000, TotalBytes: 1000}, {Name: "data", UsedBytes: 1, TotalBytes: 1000}}}, at)
	}
	put("n849", 849, now)
	put("n850", 850, now)
	put("n949", 949, now)
	put("n950", 950, now)
	put("old960", 960, now.Add(-reportStaleAfter))
	want := []string{"critical n950: node n950: docker is 95% full", "warning n949: node n949: docker is 94% full",
		"warning n850: node n850: docker is 85% full"}
	if got := itemsOf(overviewOf(t, f), AttentionDisk); !slices.Equal(got, want) {
		t.Errorf("disk items = %q, want %q", got, want)
	}
	if err := f.srv.Service().NotifyWatch(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	var alerts []string
	for _, e := range ofKind(outbox(t, f, org, true), string(notify.DiskLow)) {
		alerts = append(alerts, fmt.Sprintf("%s %s: %s", e.Severity, strings.TrimPrefix(e.NodeID, "n-"), e.Title))
	}
	slices.Sort(alerts)
	slices.Sort(want)
	if !slices.Equal(alerts, want) {
		t.Errorf("alerts = %q, want the page's %q", alerts, want)
	}
}

// A node is an item when node.down is raised for it: after nodeDownAfter, a
// warning for a best-effort node, and not while the watcher holds the alert
// back because SheerGlass only just started.
func TestPlatformNodeDownAsTheAlert(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	ctx := context.Background()
	now := clock.Now()
	overNode(t, f, "quiet", now.Add(-nodeDownAfter+time.Second))
	overNode(t, f, "down", now.Add(-nodeDownAfter))
	id := overNode(t, f, "laptop", now.Add(-nodeDownAfter))
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE nodes SET availability='best-effort' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	o := overviewOf(t, f)
	want := []string{"critical down: node down is not responding", "warning laptop: node laptop is not responding"}
	if got := itemsOf(o, AttentionNode); !slices.Equal(got, want) {
		t.Errorf("node items = %q, want %q", got, want)
	}
	if len(o.Nodes) != 3 || nodeOf(t, o, "quiet").Online {
		t.Error("a node silent for almost 3 minutes is shown online")
	}
	// The watcher's first pass: a node has nodeDownAfter to poll again.
	if err := f.srv.Service().NotifyWatch(ctx, now); err != nil {
		t.Fatal(err)
	}
	o = overviewOf(t, f)
	if got := itemsOf(o, AttentionNode); got != nil || nodeOf(t, o, "down").Online {
		t.Errorf("node items just after a start = %q", got)
	}
	clock.Add(nodeDownAfter)
	if err := f.srv.Service().NotifyWatch(ctx, clock.Now()); err != nil {
		t.Fatal(err)
	}
	if got := itemsOf(overviewOf(t, f), AttentionNode); len(got) != 3 {
		t.Errorf("node items once the watcher raised them = %q, want 3", got)
	}
}

// The page never says that a node is down while its alert is held back: of a
// node that fell silent since the last pass after a start, nor of one at
// work whose agent doesn't poll meanwhile.
func TestPlatformNodeDownHeldAsTheAlert(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	start := clock.Now()
	pass := func() {
		t.Helper()
		if err := svc.NotifyWatch(ctx, clock.Now()); err != nil {
			t.Fatal(err)
		}
	}
	// same checks that the page and the alert say the same of the node.
	same := func(when, node string, down bool) {
		t.Helper()
		raised := false
		for _, e := range outbox(t, f, org, false) {
			raised = raised || e.Kind == string(notify.NodeDown) && e.NodeID == "n-"+node
		}
		shown := false
		for _, i := range itemsOf(overviewOf(t, f), AttentionNode) {
			shown = shown || strings.Contains(i, " "+node+": ")
		}
		if raised != down || shown != down {
			t.Errorf("%s: alert %v, page %v, want %v", when, raised, shown, down)
		}
	}
	overNode(t, f, "brief", start.Add(-160*time.Second))
	pass()
	clock.Add(25 * time.Second)
	same("silent for 185 s, 25 s after the start", "brief", false)
	clock.Add(nodeDownAfter - 25*time.Second)
	pass()
	same("3 minutes after the start", "brief", true)

	// An agent older than v0.18.0 is given work and doesn't poll while it
	// does it.
	id := overNode(t, f, "busy", clock.Now())
	pass()
	if _, err := f.st.PutAssignment(ctx, id, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	pass()
	clock.Add(10 * time.Minute)
	same("at work, before the pass", "busy", false)
	pass()
	same("at work", "busy", false)
	clock.Add(nodeWorkMax)
	pass()
	same("at work for too long", "busy", true)

	// One that polls on is down when it is silent, whatever its work.
	on := overNode(t, f, "polls", clock.Now())
	svc.follow.seen(nodeKey(on), "v0.18.0", aliveApplying, clock.Now())
	if _, err := f.st.PutAssignment(ctx, on, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	pass()
	clock.Add(nodeDownAfter)
	pass()
	same("one that polls on", "polls", true)
}

// The limits of every container of a node add up, whoever's it is; a node
// with no assignment has 0 set aside.
func TestPlatformSetAside(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	ctx := context.Background()
	id := overNode(t, f, "box1", clock.Now())
	b, err := json.Marshal(model.Assignment{Containers: []model.Container{
		{Name: "sg-one", CPUs: 0.5, MemoryMB: 256}, {Name: "sg-two", PriorName: "old-two", CPUs: 1.25, MemoryMB: 512},
		{Name: "sg-caddy", CPUs: 0.25, MemoryMB: 128}, {Name: "sg-free"}, {Name: "sg-memory", MemoryMB: 64}}})
	if err != nil {
		t.Fatal(err)
	}
	g, err := f.st.PutAssignment(ctx, id, b)
	if err != nil {
		t.Fatal(err)
	}
	overNode(t, f, "empty", clock.Now())
	// The report is of this assignment and lacks one of its containers:
	// service.down alerts on that, so it counts as failed here. One still
	// under its prior name is there.
	rep := Report{Generation: g, Containers: []ContainerState{
		{Name: "sg-one", State: "running"}, {Name: "old-two", State: "running"}, {Name: "sg-caddy", State: "running"}, {Name: "sg-memory", State: "running"}}}
	storeReport(t, f, id, rep, clock.Now())
	o := overviewOf(t, f)
	n := nodeOf(t, o, "box1")
	if n.CoresSetAside == nil || *n.CoresSetAside != 2 || *n.MemorySetAsideMB != 960 || *n.NoLimit != 1 || *n.NoCPULimit != 2 {
		t.Errorf("box1 = %s", toJSON(t, n))
	}
	if n.Containers == nil || *n.Containers != (ContainerCounts{Running: 4, Failed: 1}) {
		t.Errorf("box1's containers = %+v", n.Containers)
	}
	if n := nodeOf(t, o, "empty"); n.CoresSetAside == nil || *n.CoresSetAside != 0 || *n.MemorySetAsideMB != 0 || *n.NoLimit != 0 || *n.NoCPULimit != 0 {
		t.Errorf("empty = %s", toJSON(t, n))
	}
	if m := o.Totals.Memory; m == nil || m.NodesCounted != 2 || m.CoresSetAside != 2 || m.MemorySetAsideMB != 960 || m.NoLimit != 1 || m.NoCPULimit != 2 {
		t.Errorf("totals = %+v", m)
	}
	// Before the node applied the assignment, the missing one is no failure.
	rep.Generation = g - 1
	storeReport(t, f, id, rep, clock.Now())
	if c := nodeOf(t, overviewOf(t, f), "box1").Containers; c == nil || c.Failed != 0 {
		t.Errorf("containers of an older generation = %+v", c)
	}
}

// One node whose report or assignment can't be read (not JSON, or the
// store's own error, as for a record that doesn't decrypt) has unknown
// figures and says why; the others answer as usual, and nothing of the
// record is shown or logged.
func TestPlatformOverviewOneNodeUnreadable(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	ctx := context.Background()
	now := clock.Now()
	buf := captureLog(t)
	db := store.Unscoped(f.st, "test: break one node's records")
	rep := Report{Containers: []ContainerState{{Name: "c1", State: "running"}}, Disks: disksAt(50, 50)}
	for _, name := range []string{"good", "badreport", "badassignment", "noreport", "noassignment"} {
		id := overNode(t, f, name, now)
		storeReport(t, f, id, rep, now)
		if _, err := f.st.PutAssignment(ctx, id, []byte(`{"containers":[{"name":"c1","cpus":1,"memory_mb":100}]}`)); err != nil {
			t.Fatal(err)
		}
	}
	// Encrypted (v0.20.0): a value that doesn't open.
	damageCell(t, f, "node_reports", "body_enc", "node_id=?", "n-badreport")
	damageCell(t, f, "assignments", "body_enc", "node_id=?", "n-badassignment")
	for _, q := range []string{
		`UPDATE node_reports SET at='canary-at' WHERE node_id='n-noreport'`,
		`UPDATE assignments SET generation='canary-generation' WHERE node_id='n-noassignment'`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	o := overviewOf(t, f)
	if len(o.Nodes) != 5 {
		t.Fatalf("%d nodes, want 5", len(o.Nodes))
	}
	if n := nodeOf(t, o, "good"); len(n.Disks) != 2 || n.Containers == nil || n.MemorySetAsideMB == nil || n.Unreadable != nil {
		t.Errorf("good = %s", toJSON(t, n))
	}
	for _, name := range []string{"badreport", "noreport"} {
		n := nodeOf(t, o, name)
		if n.Disks != nil || n.Containers != nil || n.MemorySetAsideMB == nil || *n.MemorySetAsideMB != 100 ||
			!slices.Equal(n.Unreadable, []string{UnreadableReport}) {
			t.Errorf("%s = %s", name, toJSON(t, n))
		}
	}
	for _, name := range []string{"badassignment", "noassignment"} {
		n := nodeOf(t, o, name)
		if len(n.Disks) != 2 || n.Containers != nil || n.CoresSetAside != nil || n.MemorySetAsideMB != nil || n.NoLimit != nil || n.NoCPULimit != nil ||
			!slices.Equal(n.Unreadable, []string{UnreadableAssignment}) {
			t.Errorf("%s = %s", name, toJSON(t, n))
		}
	}
	if o.Totals.NodesCounted != 3 || o.Totals.Memory.NodesCounted != 3 || o.Totals.Memory.MemoryMB != 3*8192 {
		t.Errorf("totals = %s", toJSON(t, o.Totals))
	}
	for _, name := range []string{"noreport", "badassignment"} {
		if _, err := f.srv.Service().PlatformNodeDetail(ctx, grantOp(), name); err != nil {
			t.Errorf("the detail of %s: %v", name, err)
		}
	}
	if out := toJSON(t, o) + buf.String(); strings.Contains(out, "canary") {
		t.Errorf("an unreadable record is shown: %s", out)
	}
	// Only a record is forgiven: a read that was given up is no answer.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.srv.Service().PlatformOverview(gone, grantOp()); err == nil {
		t.Error("a cancelled read answered")
	}
}

// A machine whose memory its agent could not tell (0) has none that is
// known: null, and in no total.
func TestPlatformMachineUnknown(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	overNode(t, f, "known", clock.Now())
	if err := f.st.UpsertNode(context.Background(), store.Node{ID: "n-odd", Name: "odd", CPUs: 8, LastSeen: clock.Now()}); err != nil {
		t.Fatal(err)
	}
	o := overviewOf(t, f)
	if n := nodeOf(t, o, "odd"); n.MemoryMB != nil || n.Cores == nil || *n.Cores != 8 || !strings.Contains(toJSON(t, n), `"memory_mb":null`) {
		t.Errorf("odd = %s", toJSON(t, n))
	}
	if m := o.Totals.Memory; m == nil || m.NodesCounted != 1 || m.MemoryMB != 8192 || m.Cores != 4 {
		t.Errorf("totals = %+v", m)
	}
}

// The agent's version is the one its last poll sent, unknown after an hour.
func TestPlatformAgentVersion(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	now := clock.Now()
	svc := f.srv.Service()
	for name, v := range map[string]string{"older": "v0.17.1", "same": "v0.18.0", "newer": "v0.19.0", "mute": ""} {
		svc.follow.seen(nodeKey(overNode(t, f, name, now)), v, "", now)
	}
	long := now.Add(-2 * time.Hour)
	svc.follow.seen(nodeKey(overNode(t, f, "left", long)), "v0.17.1", "", long)
	o := overviewOf(t, f)
	for name, want := range map[string]PlatformNode{"older": {Agent: "v0.17.1", Behind: true}, "same": {Agent: "v0.18.0"},
		"newer": {Agent: "v0.19.0"}, "mute": {}, "left": {}} {
		if n := nodeOf(t, o, name); n.Agent != want.Agent || n.Behind != want.Behind {
			t.Errorf("%s: agent %q behind %v, want %q %v", name, n.Agent, n.Behind, want.Agent, want.Behind)
		}
	}
	// One that is offline is an item as that, not for its version.
	off := now.Add(-10 * time.Minute)
	svc.follow.seen(nodeKey(overNode(t, f, "off", off)), "v0.17.1", "", off)
	o = overviewOf(t, f)
	if n := nodeOf(t, o, "off"); !n.Behind || n.Online {
		t.Errorf("off = %s", toJSON(t, n))
	}
	if got := itemsOf(o, AttentionVersion); len(got) != 1 || !strings.HasPrefix(got[0], "warning older: ") {
		t.Errorf("version items = %q", got)
	}
	if o.Release.Running != "v0.18.0" || o.Release.Newest != "" {
		t.Errorf("release = %+v; none is known", o.Release)
	}
	svc.latestCache.versions, svc.latestCache.okAt = []string{"v0.18.1", "v0.19.0"}, now
	if r := overviewOf(t, f).Release; r.Newest != "v0.19.0" || r.Available != "v0.19.0" || r.Patch != "v0.18.1" || !r.CheckedAt.Equal(now) {
		t.Errorf("release = %+v", r)
	}
}

// The control plane's own backup: its state, and the age of the last good
// run, which a failed one after it doesn't hide.
func TestPlatformSelfBackup(t *testing.T) {
	for _, c := range []struct {
		name   string
		target bool
		runs   map[int]bool // hours ago: it succeeded
		want   string
		lastOK int // hours ago, 0 none
		sev    string
	}{
		{"none set", false, nil, backup.SelfNone, 0, "warning"},
		{"never run", true, nil, backup.SelfNever, 0, "warning"},
		{"failed after a good one", true, map[int]bool{30: true, 6: false}, backup.SelfFailed, 30, "critical"},
		{"stale", true, map[int]bool{30: true}, backup.SelfStale, 30, "warning"},
		{"protected", true, map[int]bool{30: false, 1: true}, backup.SelfProtected, 1, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, clock := overviewFixture(t, func(o *fixtureConf) {
				if c.target {
					o.Settings["backup.targets"] = []config.TargetConf{defaultNAS}
					o.Settings["backup.self_target"] = defaultNAS.Name
				}
			})
			ago := func(h int) time.Time { return clock.Now().Add(-time.Duration(h) * time.Hour) }
			for _, h := range []int{30, 6, 1} {
				ok, ran := c.runs[h]
				if !ran {
					continue
				}
				r := backup.Result{App: backup.SelfApp, Resource: backup.SelfResource, Target: defaultNAS.Name,
					Kind: backup.KindBackup, OK: ok, At: ago(h)}
				if !ok {
					r.Error = "restic backup: exit status 1: canary"
				}
				if err := f.srv.RecordSelfBackup(context.Background(), org, r); err != nil {
					t.Fatal(err)
				}
			}
			o := overviewOf(t, f)
			b := o.SelfBackup
			if b.State != c.want || (b.Target == defaultNAS.Name) != c.target {
				t.Errorf("self backup = %+v, want %s", b, c.want)
			}
			if c.lastOK == 0 && !b.LastOK.IsZero() || c.lastOK != 0 && !b.LastOK.Equal(ago(c.lastOK)) {
				t.Errorf("last ok = %v", b.LastOK)
			}
			got := itemsOf(o, AttentionSelfBackup)
			if c.sev == "" && got != nil || c.sev != "" && (len(got) != 1 || !strings.HasPrefix(got[0], c.sev+" : ")) {
				t.Errorf("items = %q, want severity %q", got, c.sev)
			}
			if strings.Contains(toJSON(t, o), "canary") {
				t.Error("a tool's error text is shown")
			}
		})
	}
}

// The public entry's certificate, as the watcher last read it.
func TestPlatformCertificate(t *testing.T) {
	ctx := context.Background()
	direct := func(o *fixtureConf) {
		o.Settings["public.mode"], o.Settings["public.hostname"] = "direct", entryHost
	}
	t.Run("direct", func(t *testing.T) {
		f, clock := overviewFixture(t, direct)
		svc := f.srv.Service()
		now := clock.Now()
		if c := overviewOf(t, f).Certificate; c != (PlatformCertificate{State: CertUnknown}) {
			t.Errorf("before the first check: %+v", c)
		}
		expires := now.Add(30 * 24 * time.Hour)
		svc.watch.certAddr = entryServer(t, selfSigned(t, entryHost, expires))
		if err := svc.NotifyWatch(ctx, now); err != nil {
			t.Fatal(err)
		}
		if c := overviewOf(t, f).Certificate; c.State != CertOK || !c.Expires.Equal(expires) || !c.CheckedAt.Equal(now) {
			t.Errorf("30 days: %+v", c)
		}
		clock.Add(16*24*time.Hour + time.Second)
		o := overviewOf(t, f)
		if got := itemsOf(o, AttentionCertificate); o.Certificate.State != CertExpiring || len(got) != 1 || !strings.HasPrefix(got[0], "warning : ") {
			t.Errorf("14 days: %+v %q", o.Certificate, got)
		}
		clock.Add(20 * 24 * time.Hour)
		if got := itemsOf(overviewOf(t, f), AttentionCertificate); len(got) != 1 || !strings.Contains(got[0], "expired") {
			t.Errorf("expired: %q", got)
		}
	})
	t.Run("unreadable, then readable", func(t *testing.T) {
		f, clock := overviewFixture(t, direct)
		svc := f.srv.Service()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		svc.watch.certAddr = l.Addr().String()
		l.Close()
		if err := svc.NotifyWatch(ctx, clock.Now()); err != nil {
			t.Fatal(err)
		}
		o := overviewOf(t, f)
		if c := o.Certificate; c.State != CertUnreadable || !c.Expires.IsZero() || c.CheckedAt.IsZero() || len(itemsOf(o, AttentionCertificate)) != 1 {
			t.Errorf("unreadable: %+v %q", c, itemsOf(o, AttentionCertificate))
		}
		// A failed read is tried again soon: after a reboot the entry may
		// start later than SheerGlass.
		svc.watch.certAddr = entryServer(t, selfSigned(t, entryHost, clock.Now().Add(60*24*time.Hour)))
		clock.Add(certRetry)
		if err := svc.NotifyWatch(ctx, clock.Now()); err != nil {
			t.Fatal(err)
		}
		if c := overviewOf(t, f).Certificate; c.State != CertOK {
			t.Errorf("after the retry: %+v", c)
		}
	})
	// noEntry is an address nothing listens on.
	noEntry := func(t *testing.T) string {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	pass := func(t *testing.T, f *fixture, clock *testClock) PlatformOverview {
		t.Helper()
		if err := f.srv.Service().NotifyWatch(ctx, clock.Now()); err != nil {
			t.Fatal(err)
		}
		return overviewOf(t, f)
	}
	t.Run("a failed read keeps the date", func(t *testing.T) {
		f, clock := overviewFixture(t, direct)
		svc := f.srv.Service()
		read := clock.Now()
		expires := read.Add(15 * 24 * time.Hour)
		svc.watch.certAddr = entryServer(t, selfSigned(t, entryHost, expires))
		pass(t, f, clock)
		svc.watch.certAddr = noEntry(t)
		clock.Add(certEvery)
		o := pass(t, f, clock)
		c := o.Certificate
		if c.State != CertUnreadable || !c.Expires.Equal(expires) || !c.ReadAt.Equal(read) || !c.CheckedAt.Equal(clock.Now()) || !c.LastTryFailed {
			t.Errorf("15 days left: %+v", c)
		}
		day := expires.Format("2006-01-02")
		if got := itemsOf(o, AttentionCertificate); !slices.Equal(got, []string{"warning : the public entry's certificate could not be read; when last read, it was to expire " + day}) {
			t.Errorf("items = %q", got)
		}
		alerts := func() []store.NotifyEvent { return ofKind(outbox(t, f, org, true), string(notify.CertExpiring)) }
		if es := alerts(); len(es) != 0 {
			t.Errorf("cert.expiring with 15 days left: %+v", es)
		}
		// Near its end that is what matters, and it still says so. The alert
		// is raised from the same date.
		clock.Add(2 * 24 * time.Hour)
		o = pass(t, f, clock)
		if es := alerts(); len(es) != 1 || es[0].Subject != entryHost || !strings.HasSuffix(es[0].Title, "expires "+day) {
			t.Errorf("cert.expiring with 13 days left = %+v", es)
		}
		if c := o.Certificate; c.State != CertExpiring || !c.Expires.Equal(expires) || !c.ReadAt.Equal(read) || !c.LastTryFailed {
			t.Errorf("13 days left: %+v", c)
		}
		if got := itemsOf(o, AttentionCertificate); !slices.Equal(got, []string{"warning : the public entry's certificate expires " + day + "; the last try to read it failed"}) {
			t.Errorf("items = %q", got)
		}
		// Renewed and read again.
		svc.watch.certAddr = entryServer(t, selfSigned(t, entryHost, clock.Now().Add(60*24*time.Hour)))
		clock.Add(certRetry)
		if c := pass(t, f, clock).Certificate; c.State != CertOK || c.LastTryFailed || !c.ReadAt.Equal(clock.Now()) || !c.CheckedAt.Equal(clock.Now()) {
			t.Errorf("read again: %+v", c)
		}
	})
	t.Run("every six hours after a good read", func(t *testing.T) {
		f, clock := overviewFixture(t, direct)
		svc := f.srv.Service()
		svc.watch.certAddr = noEntry(t)
		pass(t, f, clock)
		svc.watch.certAddr = entryServer(t, selfSigned(t, entryHost, clock.Now().Add(60*24*time.Hour)))
		clock.Add(certRetry)
		read := clock.Now()
		pass(t, f, clock)
		clock.Add(certEvery - time.Second)
		if c := pass(t, f, clock).Certificate; !c.CheckedAt.Equal(read) {
			t.Errorf("read again before six hours: %+v", c)
		}
		clock.Add(time.Second)
		if c := pass(t, f, clock).Certificate; !c.CheckedAt.Equal(clock.Now()) {
			t.Errorf("not read after six hours: %+v", c)
		}
	})
	t.Run("another host, off and on", func(t *testing.T) {
		f, clock := overviewFixture(t, direct)
		svc := f.srv.Service()
		first := clock.Now().Add(60 * 24 * time.Hour)
		svc.watch.certAddr = entryServer(t, selfSigned(t, entryHost, first))
		pass(t, f, clock)
		save := func(values map[string]any) {
			t.Helper()
			snap, _, err := f.settings.Commit(ctx, "test", allApps(f.st, org), settingsRequest(t, values).Values)
			if err != nil {
				t.Fatal(err)
			}
			f.holder.Set(org, snap)
		}
		// The first host's certificate says nothing of the second's, which is
		// read at the next pass.
		save(map[string]any{"public.hostname": "second.example.net"})
		if c := overviewOf(t, f).Certificate; c != (PlatformCertificate{State: CertUnknown}) {
			t.Errorf("another host before its first read: %+v", c)
		}
		svc.watch.certAddr = noEntry(t)
		clock.Add(30 * time.Second)
		if c := pass(t, f, clock).Certificate; c.State != CertUnreadable || !c.Expires.IsZero() {
			t.Errorf("another host that can't be read: %+v", c)
		}
		second := clock.Now().Add(90 * 24 * time.Hour)
		svc.watch.certAddr = entryServer(t, selfSigned(t, "second.example.net", second))
		clock.Add(certRetry)
		if c := pass(t, f, clock).Certificate; c.State != CertOK || !c.Expires.Equal(second) {
			t.Errorf("another host: %+v", c)
		}
		// Turned off and on, the old reading is not taken for a new one.
		save(map[string]any{"public.mode": "off"})
		clock.Add(certEvery)
		if c := pass(t, f, clock).Certificate; c != (PlatformCertificate{State: CertOff}) {
			t.Errorf("off: %+v", c)
		}
		save(map[string]any{"public.mode": "direct"})
		if c := overviewOf(t, f).Certificate; c != (PlatformCertificate{State: CertUnknown}) {
			t.Errorf("on again before a read: %+v", c)
		}
		clock.Add(30 * time.Second)
		if c := pass(t, f, clock).Certificate; c.State != CertOK || !c.CheckedAt.Equal(clock.Now()) {
			t.Errorf("on again: %+v", c)
		}
	})
	t.Run("off", func(t *testing.T) {
		f, _ := overviewFixture(t, nil)
		if c := overviewOf(t, f).Certificate; c != (PlatformCertificate{State: CertOff}) {
			t.Errorf("off: %+v", c)
		}
	})
	t.Run("tunnel", func(t *testing.T) {
		f, _, _ := publicEntryFixture(t)
		if _, err := enablePublic(t, f, "tunnel"); err != nil {
			t.Fatal(err)
		}
		if c := overviewOf(t, f).Certificate; c != (PlatformCertificate{State: CertCloudflare}) {
			t.Errorf("tunnel: %+v", c)
		}
	})
}

// A failed last cleanup and a missing authenticator are items; the node's
// detail has the last cleanup, counted.
func TestPlatformCleanupAndAuthenticators(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	ctx := context.Background()
	now := clock.Now()
	id := overNode(t, f, "box1", now)
	putMember(t, f.st, org, "nadia", RoleOwner, true) // no authenticator
	if d, err := f.srv.Service().PlatformNodeDetail(ctx, grantOp(), "box1"); err != nil || d.Cleanup != nil || d.Volumes == nil || d.Node.Name != "box1" {
		t.Errorf("before any cleanup: %s %v", toJSON(t, d), err)
	}
	for i, r := range []model.CleanupResult{
		{RunID: "r1", OK: true, FreedBytes: 7 * gib, Removed: []model.RemovedImage{{Ref: "canary/image:1", ID: "sha256:1"}, {Ref: "canary/image:2", ID: "sha256:2"}}},
		{RunID: "r2", Error: "canary-error"},
	} {
		r.Started = now.Add(time.Duration(i-5) * time.Hour)
		r.Finished = r.Started
		if err := f.st.PutCleanupRun(ctx, id, r); err != nil {
			t.Fatal(err)
		}
		d, err := f.srv.Service().PlatformNodeDetail(ctx, grantOp(), "box1")
		if err != nil {
			t.Fatal(err)
		}
		if c := d.Cleanup; c == nil || !c.FinishedAt.Equal(r.Finished) || c.OK != r.OK || c.Removed != len(r.Removed) || c.FreedBytes != r.FreedBytes {
			t.Errorf("cleanup = %+v, want %s's", c, r.RunID)
		}
		if got := itemsOf(overviewOf(t, f), AttentionCleanup); (len(got) == 1) == r.OK {
			t.Errorf("cleanup items after ok=%v: %q", r.OK, got)
		}
	}
	o := overviewOf(t, f)
	if !slices.Equal(o.NoAuthenticator, []string{"nadia"}) || len(itemsOf(o, AttentionAuthenticator)) != 1 {
		t.Errorf("no authenticator = %v %q", o.NoAuthenticator, itemsOf(o, AttentionAuthenticator))
	}
	if o.Orgs != 1 || o.Accounts != 1 || o.PendingInvites != 0 {
		t.Errorf("counts = %d %d %d", o.Orgs, o.Accounts, o.PendingInvites)
	}
	if strings.Contains(toJSON(t, o), "canary") {
		t.Error("an image or an error text is shown")
	}
	// A record that can't be read is neither a good run nor none.
	buf := captureLog(t)
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE cleanup_runs SET removed='canary-removed' WHERE id='r2'`); err != nil {
		t.Fatal(err)
	}
	o = overviewOf(t, f)
	if n := nodeOf(t, o, "box1"); !slices.Equal(n.Unreadable, []string{UnreadableCleanup}) || itemsOf(o, AttentionCleanup) != nil {
		t.Errorf("unreadable cleanup: %s %q", toJSON(t, n), itemsOf(o, AttentionCleanup))
	}
	d, err := f.srv.Service().PlatformNodeDetail(ctx, grantOp(), "box1")
	if err != nil || d.Cleanup != nil || !slices.Equal(d.Node.Unreadable, []string{UnreadableCleanup}) {
		t.Errorf("unreadable cleanup: %s %v", toJSON(t, d), err)
	}
	if log := buf.String(); !strings.Contains(log, "n-box1: its stored cleanup can't be read") || strings.Contains(log+toJSON(t, o), "canary") {
		t.Errorf("log = %q", log)
	}
	_, err = f.srv.Service().PlatformNodeDetail(ctx, grantOp(), "nowhere")
	wantKind(t, "an unknown node", err, KindNotFound)
}

// Nobody but an operator on the private listener reads either, and no
// refusal names a node.
func TestPlatformOverviewOperatorOnly(t *testing.T) {
	h := newHoldFixture(t, "read", "deploy", "write", "secrets", "admin")
	f := h.fixture
	ctx := context.Background()
	svc := f.srv.Service()
	overNode(t, f, "hidden-node", time.Now())
	owner := putMember(t, f.st, org, "olga", RoleOwner, false)
	opal := putMember(t, f.st, org, "opal", RoleOwner, true)
	one := Actor{Org: org, Name: "sam", Account: "sam", Source: SourceCLI, Access: testAccess(org, "sam", RoleDeployer)}
	one.Access.Bindings[0].Scope = authz.BindingScope{Kind: authz.ScopeApp, App: scopeApps(t, f.st, "shop")["shop"]}

	tokens := map[string]string{
		"an owner who is no operator": putToken(t, f.st, org, owner.ID, kindPersonal, "o", []string{"admin"}, time.Time{}),
		"an agent":                    h.agent.Token,
		"an operator's agent":         putAgent(t, f.st, org, opal.ID, []string{"read", "admin"}, time.Time{}).Token,
	}
	opTok := putToken(t, f.st, org, opal.ID, kindPersonal, "p", []string{"admin"}, time.Time{})
	pub := publicAPI(t, f)
	for _, path := range []string{"/v1/platform/overview", "/v1/platform/nodes/hidden-node"} {
		for who, tok := range tokens {
			if code, body := postAs(t, f, http.MethodGet, path, tok, ""); code != http.StatusForbidden || strings.Contains(body, "hidden-node") {
				t.Errorf("%s GET %s = %d %s", who, path, code, body)
			}
		}
		req, err := http.NewRequest(http.MethodGet, pub.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+opTok)
		req.Header.Set("X-Forwarded-For", addrA)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode < 400 {
			t.Errorf("an operator on the public listener GET %s = %d", path, res.StatusCode)
		}
	}
	cl := testClient(t, f.http.URL, opTok)
	if o, err := cl.PlatformOverview(ctx); err != nil || nodeOf(t, o, "hidden-node").Cores == nil {
		t.Errorf("an operator's overview = %+v %v", o, err)
	}
	if d, err := cl.PlatformNode(ctx, "hidden-node"); err != nil || d.Node.Name != "hidden-node" {
		t.Errorf("an operator's node = %+v %v", d, err)
	}
	// The service checks again, whatever the route did. (A public request's
	// actor never has the operator flag: TestPublicActorsNeverOperators.)
	for who, a := range map[string]Actor{"an admin": adminOf(org), "a member of one app": one} {
		_, err := svc.PlatformOverview(ctx, a)
		_, err2 := svc.PlatformNodeDetail(ctx, a, "hidden-node")
		_, err3 := svc.PlatformNodeDetail(ctx, a, "nowhere")
		for _, e := range []error{err, err2, err3} {
			if kindOf(e) != KindForbidden || strings.Contains(e.Error(), "hidden-node") {
				t.Errorf("%s: %v, want forbidden", who, e)
			}
		}
	}
}

// Two organisations on one node: the operator reads their names and what
// their volumes use, and nothing of what they hold.
func TestPlatformOverviewNamesNoContent(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	svc := f.srv.Service()
	a, g := nodeAssignment(t, f, f.nodeID)
	rep := Report{Generation: g, Disks: disksAt(10, 10)}
	for _, c := range a.Containers {
		rep.Containers = append(rep.Containers, ContainerState{Name: c.Name, State: "exited", Error: "canary-error of " + c.Name})
	}
	storeReport(t, f, f.nodeID, rep, time.Now())
	nc := f.st.ForNode(f.nodeID)
	at := time.Now().Add(-time.Minute).UTC()
	for o, vols := range map[string][]store.VolumeUsage{
		org:     {{Name: "canary-vol-1", UsedBytes: 30}, {Name: "canary-vol-2", UsedBytes: 12}},
		acme.ID: {{Name: "canary-vol-3", UsedBytes: 100}}} {
		if err := nc.PutVolumeUsage(ctx, o, vols, at); err != nil {
			t.Fatal(err)
		}
	}
	// Figures of different times are as old as the oldest.
	at = at.Add(-time.Hour)
	if _, err := store.Unscoped(f.st, "test: an older figure").ExecContext(ctx, `UPDATE volume_usage SET at=? WHERE name='canary-vol-2'`, at.UnixNano()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetSecret(ctx, OwnerActor(acme.ID, SourceCLI), "shop", "CANARY_SECRET", "canary-value"); err != nil {
		t.Fatal(err)
	}
	o := overviewOf(t, f)
	d, err := svc.PlatformNodeDetail(ctx, grantOp(), "box")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Volumes) != 2 || d.Volumes[0].Org != "acme" || d.Volumes[0].UsedBytes != 100 || !d.Volumes[0].At.Equal(at.Add(time.Hour)) ||
		d.Volumes[1].Org != org || d.Volumes[1].UsedBytes != 42 || !d.Volumes[1].At.Equal(at) {
		t.Errorf("volumes = %+v", d.Volumes)
	}
	if n := d.Node; n.Apps != 3 || !slices.Equal(n.Orgs, []string{"acme", org}) || n.Containers == nil || n.Containers.Failed != len(a.Containers) {
		t.Errorf("node = %s", toJSON(t, n))
	}
	out := strings.ToLower(toJSON(t, o) + toJSON(t, d))
	words := []string{"canary", "shop", "galerie", ".test", "example.com", "nginx", "ghcr.io", "session_secret", "caddy"}
	for _, c := range a.Containers {
		words = append(words, strings.ToLower(c.Name), strings.ToLower(c.Image))
	}
	for _, v := range a.Volumes {
		words = append(words, strings.ToLower(v.Name))
	}
	for _, w := range words {
		if strings.Contains(out, w) {
			t.Errorf("%q is in the answer: %s", w, out)
		}
	}
}

// A node's detail names the organisations it could be granted to: each one
// that doesn't have it, by slug, and none that has.
func TestPlatformNodeOtherOrgs(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	ctx := context.Background()
	id := overNode(t, f, "box1", clock.Now()) // the default organisation's
	overNode(t, f, "box2", clock.Now())
	orgs := map[string]string{}
	for _, slug := range []string{"zinc", "acme", "bluebird"} {
		o, err := f.st.CreateOrg(ctx, slug, "The "+slug)
		if err != nil {
			t.Fatal(err)
		}
		orgs[slug] = o.ID
	}
	want := func(when, node string, others ...OrgName) {
		t.Helper()
		d, err := f.srv.Service().PlatformNodeDetail(ctx, grantOp(), node)
		if err != nil {
			t.Fatal(err)
		}
		if d.OtherOrgs == nil || !slices.Equal(d.OtherOrgs, others) {
			t.Errorf("%s: %s could be granted to %v, want %v", when, node, d.OtherOrgs, others)
		}
	}
	acme, blue, zinc := OrgName{"acme", "The acme"}, OrgName{"bluebird", "The bluebird"}, OrgName{"zinc", "The zinc"}
	want("at first", "box1", acme, blue, zinc)
	if err := f.st.GrantNode(ctx, id, orgs["bluebird"], "test", clock.Now()); err != nil {
		t.Fatal(err)
	}
	want("granted to bluebird", "box1", acme, zinc)
	want("granted to bluebird", "box2", acme, blue, zinc) // another node's grant
	for _, slug := range []string{"acme", "zinc"} {
		if err := f.st.GrantNode(ctx, id, orgs[slug], "test", clock.Now()); err != nil {
			t.Fatal(err)
		}
	}
	want("granted to all", "box1")
}

// A read is written to the platform log at most once an hour for each
// operator, action and node; one that could not be written is tried again.
func TestPlatformOverviewAudited(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	overNode(t, f, "box1", clock.Now())
	overNode(t, f, "box2", clock.Now())
	op := func(name string) Actor {
		a := grantOp()
		a.Name, a.Account = name, name
		return a
	}
	read := func(who string) {
		t.Helper()
		if _, err := svc.PlatformOverview(ctx, op(who)); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"box1", "box2"} {
			if _, err := svc.PlatformNodeDetail(ctx, op(who), n); err != nil {
				t.Fatal(err)
			}
		}
	}
	// want checks the log's entries of the reads, "<actor> <action> <target>".
	want := func(when string, entries ...string) {
		t.Helper()
		var got []string
		for _, e := range platformEntries(t, f, "") {
			if strings.HasPrefix(e.Action, "platform.") {
				got = append(got, e.Actor+" "+e.Action+" "+e.Target)
			}
		}
		if !slices.Equal(got, entries) {
			t.Fatalf("%s: entries %q, want %q", when, got, entries)
		}
	}
	first := []string{"alice platform.overview " + platformOrg, "alice platform.node n-box1", "alice platform.node n-box2"}

	// A read whose entry fails is refused, and leaves the next one due.
	store.TriggersForTest(t, f.st) // the log turns triggers off otherwise
	db := store.Unscoped(f.st, "test: break the audit log")
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER no_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'broken'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PlatformOverview(ctx, op("alice")); err == nil {
		t.Error("a read that could not be audited was answered")
	}
	if _, err := db.ExecContext(ctx, `DROP TRIGGER no_audit`); err != nil {
		t.Fatal(err)
	}

	read("alice")
	want("the first reads", first...)
	clock.Add(readAuditEvery - time.Second)
	read("alice")
	want("within the hour", first...)
	read("bob")
	all := append(slices.Clone(first), "bob platform.overview "+platformOrg, "bob platform.node n-box1", "bob platform.node n-box2")
	want("another operator", all...)
	clock.Add(time.Second)
	read("alice")
	read("bob")
	all = append(all, first...)
	want("an hour later", all...)

	// A refused read is never held back by an earlier one, nor does it count
	// as one.
	if _, err := svc.PlatformOverview(ctx, adminOf(org)); kindOf(err) != KindForbidden {
		t.Errorf("a non-operator within the hour: %v", err)
	}
	want("a refused read", all...)
	// Other reads are written each time, as before.
	for range 2 {
		if _, err := svc.PlatformNodes(ctx, op("alice")); err != nil {
			t.Fatal(err)
		}
	}
	want("the list of nodes", append(all, "alice platform.nodes "+platformOrg, "alice platform.nodes "+platformOrg)...)
}

// The limit counts for each credential: somebody who reads with a stolen
// token or a stolen browser session leaves a trace of their own, also while
// the owner's page and the owner's other token read all the time. An entry
// names its token, and never a session.
func TestPlatformOverviewAuditedPerCredential(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	overNode(t, f, "box1", clock.Now())
	opal := putMember(t, f.st, org, "opal", RoleOwner, true)
	own := putToken(t, f.st, org, opal.ID, kindPersonal, "laptop", []string{"admin"}, time.Time{})
	stolen := putToken(t, f.st, org, opal.ID, kindPersonal, "old-laptop", []string{"admin"}, time.Time{})
	const ownSession, stolenSession = "hash-of-own-session", "hash-of-stolen-session"
	ui := func(session string) {
		t.Helper()
		a, err := svc.SessionActor(ctx, opal.ID, org)
		if err != nil {
			t.Fatal(err)
		}
		a.SessionHash = session
		if _, err := svc.PlatformOverview(ctx, a); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.PlatformNodeDetail(ctx, a, "box1"); err != nil {
			t.Fatal(err)
		}
	}
	cli := func(tok string) {
		t.Helper()
		cl := testClient(t, f.http.URL, tok)
		if _, err := cl.PlatformOverview(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := cl.PlatformNode(ctx, "box1"); err != nil {
			t.Fatal(err)
		}
	}
	id := func(tok string) string {
		t.Helper()
		row, err := f.st.APIToken(ctx, hashToken(tok))
		if err != nil || row.ID == "" {
			t.Fatalf("token: %+v %v", row, err)
		}
		return row.ID
	}
	want := func(when string, entries ...string) {
		t.Helper()
		for _, action := range []string{"platform.overview", "platform.node"} {
			var got []string
			for _, e := range platformEntries(t, f, action) {
				if e.Actor != "opal" {
					t.Errorf("%s: an entry of %s", when, e.Actor)
				}
				tok, _ := e.Data["token"].(string)
				got = append(got, e.Source+" "+tok)
			}
			if !slices.Equal(got, entries) {
				t.Errorf("%s: %s entries %q, want %q", when, action, got, entries)
			}
		}
	}
	ui(ownSession)
	cli(own)
	clock.Add(time.Minute)
	ui(ownSession)
	cli(stolen)
	log := []string{"ui ", "cli " + id(own), "cli " + id(stolen)}
	want("the stolen token", log...)
	ui(stolenSession)
	log = append(log, "ui ")
	want("the stolen session", log...)
	for range 3 {
		clock.Add(time.Minute)
		ui(ownSession)
		ui(stolenSession)
		cli(own)
		cli(stolen)
	}
	want("within the hour", log...)
	if raw := toJSON(t, platformEntries(t, f, "")); strings.Contains(raw, stolen) || strings.Contains(raw, hashToken(stolen)) || strings.Contains(raw, ownSession) || strings.Contains(raw, stolenSession) {
		t.Error("the log holds a token, its hash or a session")
	}
}

// A clock set back hides no read, and the time of a read is taken with the
// lock held: a read that began first and is written last is no clock set
// back.
func TestPlatformOverviewAuditedClock(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	svc := f.srv.Service()
	entries := func() int { return len(platformEntries(t, f, "platform.overview")) }
	overviewOf(t, f)
	clock.Add(-24 * time.Hour)
	overviewOf(t, f)
	if n := entries(); n != 2 {
		t.Errorf("%d entries after the clock was set back a day, want 2", n)
	}
	overviewOf(t, f)
	if n := entries(); n != 2 {
		t.Errorf("%d entries on the clock set back, want 2", n)
	}

	// A second read runs whole while the first one is between its start and
	// its entry.
	clock.Add(48 * time.Hour)
	calls, lockedAt := 0, 0
	svc.clock = func() time.Time {
		calls++
		at := clock.Now()
		if svc.audited.mu.TryLock() {
			svc.audited.mu.Unlock()
		} else {
			lockedAt = calls
		}
		if calls == 1 {
			outer := svc.clock
			svc.clock = clock.Now
			clock.Add(time.Second)
			overviewOf(t, f)
			svc.clock = outer
		}
		return at
	}
	overviewOf(t, f)
	if lockedAt < 2 {
		t.Errorf("the entry's time was not taken with the lock held (%d times asked)", calls)
	}
	if n := entries(); n != 3 {
		t.Errorf("%d entries after two reads at once, want 3", n)
	}
}

// Reads at the same time write one entry.
func TestPlatformOverviewAuditedOnceAtOnce(t *testing.T) {
	f, _ := overviewFixture(t, nil)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := f.srv.Service().PlatformOverview(context.Background(), grantOp()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if es := platformEntries(t, f, "platform.overview"); len(es) != 1 {
		t.Errorf("%d entries, want 1", len(es))
	}
}

// The operator's list of nodes has the same figures, by name.
func TestPlatformNodesHasFigures(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	storeReport(t, f, overNode(t, f, "b", clock.Now()), Report{Disks: disksAt(96, 10)}, clock.Now())
	overNode(t, f, "a", clock.Now())
	ns, err := f.srv.Service().PlatformNodes(context.Background(), grantOp())
	if err != nil {
		t.Fatal(err)
	}
	if len(ns) != 2 || ns[0].Name != "a" || ns[0].Disks != nil || !ns[1].Online || len(ns[1].Disks) != 2 {
		t.Errorf("nodes = %s", toJSON(t, ns))
	}
}

// A node whose apply failed is named in the attention list: what it holds
// back waits, and its deploys are not applied (A10). Its words name no
// container, app or organisation.
func TestPlatformBlockedNode(t *testing.T) {
	f, clock := overviewFixture(t, nil)
	now := clock.Now()
	storeReport(t, f, overNode(t, f, "blocked", now), Report{Disks: disksAt(10, 10), Containers: []ContainerState{
		{Name: "sg-abcdef-shop-web", State: StateRunning, Error: notAppliedYet + reasonOther},
		{Name: "sg-zzzzzz-crm-db", State: StateRunning, Error: "The image is on this node, but this organisation's registry login gives no access to it."}}}, now)
	storeReport(t, f, overNode(t, f, "fine", now), Report{Disks: disksAt(10, 10), Containers: []ContainerState{
		{Name: "sg-abcdef-blog-site", State: StateRunning}}}, now)
	o := overviewOf(t, f)
	want := []string{"warning blocked: node blocked: its assignment is not all applied yet; the deploys to it say why"}
	if got := itemsOf(o, AttentionNode); !slices.Equal(got, want) {
		t.Errorf("node items =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A setting stored in a form a save now refuses (before v0.20.0, a key in
// another case or given twice) is one item for operators, naming the
// organisation and the setting, never the value; saved again, it is gone.
func TestPlatformOverviewNamesLooseSettings(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	sc := allApps(f.st, org)
	const loose = `{"small":{"CPUs":1,"memory_mb":512,"memory_mb":768}}`
	row, err := store.RowKey("sizes")
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Tx(ctx, func(in *store.Scoped) error {
		sealed, err := in.Seal(ctx, "settings", "value_enc", row, []byte(loose))
		if err != nil {
			return err
		}
		if _, err := in.Q().ExecContext(ctx, `DELETE FROM settings WHERE org_id=@sg_org AND key='sizes'`); err != nil {
			return err
		}
		_, err = in.Q().ExecContext(ctx, `INSERT INTO settings(org_id, key, value_enc, updated_at, updated_by)
			VALUES(@sg_org, 'sizes', @v, 1, 'old')`, sql.Named("v", sealed))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	snap, err := f.settings.Snapshot(ctx, sc)
	if err != nil {
		t.Fatalf("a loose setting can't be read: %v", err)
	}
	f.holder.Set(org, snap)
	items := func() []PlatformAttention {
		o, err := f.srv.Service().PlatformOverview(ctx, operatorOf(org))
		if err != nil {
			t.Fatal(err)
		}
		var out []PlatformAttention
		for _, a := range o.Attention {
			if a.Kind == AttentionSettings {
				out = append(out, a)
			}
		}
		return out
	}
	got := items()
	if len(got) != 1 || !strings.Contains(got[0].Message, "setting sizes") || !strings.Contains(got[0].Message, "save it again") ||
		strings.Contains(got[0].Message, "768") || got[0].Severity != "warning" {
		t.Fatalf("items = %+v", got)
	}
	if _, err := f.srv.Service().SaveSettings(ctx, operatorOf(org), settingsRequest(t, map[string]any{"sizes": snap.Sizes}), false); err != nil {
		t.Fatal(err)
	}
	if got := items(); len(got) != 0 {
		t.Errorf("after saving it again: %+v", got)
	}
}
