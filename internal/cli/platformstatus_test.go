package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

var statusNow = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func ptr[T any](v T) *T { return &v }

// platformBox is a box of five nodes, worst first, as the server answers:
// one nearly full, one offline, one whose agent reports no disks, one with
// a single filesystem and one that is fine.
func platformBox() api.PlatformOverview {
	const g = int64(1) << 30
	ago := func(d time.Duration) time.Time { return statusNow.Add(-d) }
	disks := func(docker, data int64) []api.PlatformDisk {
		return []api.PlatformDisk{{Name: "docker", UsedBytes: docker * g, TotalBytes: 100 * g}, {Name: "data", UsedBytes: data * g, TotalBytes: 200 * g}}
	}
	node := func(name string, n api.PlatformNode) api.PlatformNode {
		n.ID, n.Name, n.Orgs, n.Apps, n.Cores, n.MemoryMB = "n-"+name, name, []string{"acme", "default"}, 3, ptr(4), ptr(8192)
		if n.LastSeen.IsZero() {
			n.LastSeen, n.Online = ago(10*time.Second), true
		}
		n.CoresSetAside, n.MemorySetAsideMB, n.NoLimit, n.NoCPULimit = ptr(1.5), ptr(2048), ptr(1), ptr(2)
		return n
	}
	full := node("full", api.PlatformNode{ReportedAt: ago(time.Minute), Disks: disks(96, 20), Containers: &api.ContainerCounts{Running: 12, Restarting: 1, Failed: 1}, Agent: "v0.18.0"})
	gone := node("gone", api.PlatformNode{LastSeen: ago(3 * time.Hour), ReportedAt: ago(3 * time.Hour), Stale: true, Disks: disks(62, 30)})
	older := node("older", api.PlatformNode{ReportedAt: ago(time.Minute), Containers: &api.ContainerCounts{Running: 2}, Agent: "v0.17.1", Behind: true})
	older.Unreadable = []string{api.UnreadableAssignment}
	older.CoresSetAside, older.MemorySetAsideMB, older.NoLimit, older.NoCPULimit, older.Containers = nil, nil, nil, nil, nil
	single := node("single", api.PlatformNode{ReportedAt: ago(time.Minute), Agent: "v0.18.0", Containers: &api.ContainerCounts{Running: 2},
		Disks: []api.PlatformDisk{{Name: "docker+data", UsedBytes: 41 * g, TotalBytes: 100 * g}}})
	roomy := node("roomy", api.PlatformNode{ReportedAt: ago(time.Minute), Disks: disks(20, 60), Containers: &api.ContainerCounts{}, Agent: "v0.18.0"})
	return api.PlatformOverview{
		Nodes: []api.PlatformNode{full, gone, older, single, roomy},
		Totals: api.PlatformTotals{Nodes: 5, NodesOnline: 4, NodesCounted: 3,
			Disks:  &api.PlatformDiskTotals{UsedBytes: 237 * g, FreeBytes: 463 * g, TotalBytes: 700 * g},
			Memory: &api.PlatformMemoryTotals{NodesCounted: 4, Cores: 16, MemoryMB: 4 * 8192, CoresSetAside: 6, MemorySetAsideMB: 8192, NoLimit: 4, NoCPULimit: 6}},
		Attention: []api.PlatformAttention{
			{Kind: api.AttentionDisk, Severity: "critical", Node: "full", Message: "node full: docker is 96% full"},
			{Kind: api.AttentionNode, Severity: "critical", Node: "gone", Message: "node gone is not responding"},
			{Kind: api.AttentionSelfBackup, Severity: "warning", Message: "it is not known whether SheerGlass's own state is backed up off-box"}},
		SelfBackup:      api.PlatformSelfBackup{State: api.SelfUnknown},
		Certificate:     api.PlatformCertificate{State: api.CertUnknown},
		Release:         api.PlatformRelease{Running: "v0.18.0"},
		NoAuthenticator: nil, Orgs: 2, Accounts: 4, PendingInvites: 1,
	}
}

// statusHarness is a harness on statusNow whose server answers o.
func statusHarness(t *testing.T, o api.PlatformOverview) *harness {
	t.Helper()
	h := newHarness(t)
	h.cli.clk = clock.NewFake(statusNow)
	h.mux.HandleFunc("GET /v1/platform/overview", answer(o))
	h.mux.HandleFunc("GET /v1/platform/nodes", answer(o.Nodes))
	return h
}

// answer answers v at statusNow.
func answer(v any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", statusNow.Format(http.TimeFormat))
		writeJSON(w, v)
	}
}

// output runs the command and returns what it printed, checking that no
// line is wider than 80 columns, has an escape or ends in blanks.
func (h *harness) output(t *testing.T, args ...string) string {
	t.Helper()
	h.stdout.Reset()
	h.stderr.Reset()
	if code := h.run(args...); code != 0 {
		t.Fatalf("%v: exit %d: %s", args, code, h.stderr)
	}
	out := h.stdout.String()
	for _, l := range strings.Split(out, "\n") {
		if utf8.RuneCountInString(l) > 80 || strings.ContainsRune(l, '\x1b') || l != strings.TrimRight(l, " ") {
			t.Errorf("%v: a bad line (%d columns): %q", args, utf8.RuneCountInString(l), l)
		}
	}
	return out
}

// What needs attention comes first, then the nodes in the server's order,
// then the sums. What isn't known is a word, and a stale figure has its
// age.
func TestPlatformStatusOutput(t *testing.T) {
	h := statusHarness(t, platformBox())
	const want = `NEEDS ATTENTION
critical  node full: docker is 96% full
critical  node gone is not responding
warning   it is not known whether SheerGlass's own state is backed up off-box

NODE    STATE         DOCKER DISK   DATA DISK        CONTAINERS
full    online        96%           10%              12 of 14 running
gone    offline (3h)  62% (3h ago)  15% (3h ago)     unknown
older   online        unknown       unknown          unknown
single  online        41%           41% (same disk)  2 of 2 running
roomy   online        20%           30%              0 of 0 running

Disks          237.0 GiB of 700.0 GiB used, 463.0 GiB free
               (3 of 5 nodes counted)
Set aside      8.0 GiB of 32.0 GiB of memory, 6 of 16 cores
               (4 of 5 nodes counted)
No limit       4 containers for memory, 6 for CPU
State backup   unknown
Certificate    unknown (not checked yet)
Release        v0.18.0; the newest release is unknown
Organisations  2
Accounts       4; which have no authenticator is unknown
Invites        1 pending
`
	if got := h.output(t, "platform", "status"); got != want {
		t.Errorf("platform status:\n%s\nwant:\n%s", got, want)
	}
	if s := h.sent(); len(s) != 1 || s[0] != "GET /v1/platform/overview" {
		t.Errorf("sent %v", s)
	}
	if code := h.run("platform", "status", "extra"); code == 0 {
		t.Error("a stray argument was accepted")
	}
}

// A box where nothing is wrong, one with nothing counted, and each state of
// what isn't a node.
func TestPlatformStatusWords(t *testing.T) {
	ago := func(d time.Duration) time.Time { return statusNow.Add(-d) }
	for _, c := range []struct {
		set  func(o *api.PlatformOverview)
		want []string
	}{
		{func(o *api.PlatformOverview) { o.Attention = []api.PlatformAttention{} }, []string{"Nothing that SheerGlass knows of needs attention."}},
		{func(o *api.PlatformOverview) { o.Nodes, o.Totals = nil, api.PlatformTotals{} },
			[]string{"No node has joined.", "Disks          unknown (0 of 0 nodes counted)", "Set aside      unknown (0 of 0 nodes counted)"}},
		{func(o *api.PlatformOverview) { o.Totals.Memory.NoLimit, o.Totals.Memory.NoCPULimit = 0, 1 }, []string{"No limit       1 container for CPU"}},
		{func(o *api.PlatformOverview) { o.SelfBackup = api.PlatformSelfBackup{State: "none"} }, []string{"State backup   none off-box"}},
		{func(o *api.PlatformOverview) { o.SelfBackup = api.PlatformSelfBackup{State: "never", Target: "nas"} }, []string{"State backup   to nas: has not run yet"}},
		{func(o *api.PlatformOverview) {
			o.SelfBackup = api.PlatformSelfBackup{State: "failed", Target: "nas", LastOK: ago(50 * time.Hour)}
		}, []string{"State backup   to nas: the last run failed; last good one 2d ago"}},
		{func(o *api.PlatformOverview) { o.SelfBackup = api.PlatformSelfBackup{State: "failed", Target: "nas"} }, []string{"State backup   to nas: the last run failed; none succeeded yet"}},
		{func(o *api.PlatformOverview) {
			o.SelfBackup = api.PlatformSelfBackup{State: "stale", Target: "nas", LastOK: ago(30 * time.Hour)}
		}, []string{"State backup   to nas: overdue, last good one 30h ago"}},
		{func(o *api.PlatformOverview) {
			o.SelfBackup = api.PlatformSelfBackup{State: "protected", Target: "nas", LastOK: ago(time.Hour)}
		}, []string{"State backup   to nas: ok, 1h ago"}},
		{func(o *api.PlatformOverview) {
			o.Certificate = api.PlatformCertificate{State: "ok", Expires: ago(-60 * 24 * time.Hour), CheckedAt: ago(5 * time.Hour)}
		}, []string{"Certificate    expires 2027-02-14 (checked 5h ago)"}},
		{func(o *api.PlatformOverview) {
			o.Certificate = api.PlatformCertificate{State: "expiring", Expires: ago(24 * time.Hour), CheckedAt: ago(5 * time.Hour)}
		}, []string{"Certificate    expired 2026-12-15 (checked 5h ago)"}},
		{func(o *api.PlatformOverview) {
			o.Certificate = api.PlatformCertificate{State: "unreadable", CheckedAt: ago(5 * time.Minute)}
		}, []string{"Certificate    unknown: it could not be read (tried 5m ago)"}},
		{func(o *api.PlatformOverview) {
			o.Certificate = api.PlatformCertificate{State: "unreadable", Expires: ago(-60 * 24 * time.Hour), CheckedAt: ago(5 * time.Minute), ReadAt: ago(5 * time.Hour), LastTryFailed: true}
		}, []string{"Certificate    expires 2027-02-14 (read 5h ago; the last try, 5m ago, failed)"}},
		{func(o *api.PlatformOverview) { o.Certificate.State = "cloudflare" }, []string{"Certificate    Cloudflare's (tunnel)"}},
		{func(o *api.PlatformOverview) { o.Certificate.State = "off" }, []string{"Certificate    none: the public entry is off"}},
		// A state this CLI is too old to know is shown as it is.
		{func(o *api.PlatformOverview) { o.Certificate.State, o.SelfBackup.State = "revoked", "paused" }, []string{"Certificate    revoked", "State backup   paused"}},
		{func(o *api.PlatformOverview) { o.Release.Newest = "v0.18.0" }, []string{"Release        v0.18.0, the newest"}},
		{func(o *api.PlatformOverview) {
			o.Release.Newest, o.Release.Available, o.Release.Patch = "v0.19.0", "v0.19.0", "v0.18.1"
		}, []string{"Release        v0.18.0; v0.19.0 is available, and the patch v0.18.1"}},
		{func(o *api.PlatformOverview) { o.NoAuthenticator = []string{} }, []string{"Accounts       4, all that need an authenticator have one"}},
		{func(o *api.PlatformOverview) { o.NoAuthenticator = []string{"nadia", "olga"} }, []string{"Accounts       4; with no authenticator: nadia, olga"}},
	} {
		o := platformBox()
		c.set(&o)
		out := statusHarness(t, o).output(t, "platform", "status")
		for _, w := range c.want {
			if !strings.Contains(out, w+"\n") {
				t.Errorf("no line %q in:\n%s", w, out)
			}
		}
	}
}

// --json is the API's answer: the same values, null where it has null.
func TestPlatformStatusJSON(t *testing.T) {
	o := platformBox()
	h := statusHarness(t, o)
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal([]byte(h.jsonOutput(t, "platform", "status", "--json")), &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("platform status --json = %v, want %v", got, want)
	}
}

// jsonOutput is output for JSON, whose lines may be of any width.
func (h *harness) jsonOutput(t *testing.T, args ...string) string {
	t.Helper()
	h.stdout.Reset()
	if code := h.run(args...); code != 0 {
		t.Fatalf("%v: exit %d: %s", args, code, h.stderr)
	}
	return h.stdout.String()
}

// The list of nodes: the state and the disks beside the grants. A long name
// and many organisations keep to 80 columns.
func TestPlatformNodesFigures(t *testing.T) {
	o := platformBox()
	h := statusHarness(t, o)
	const want = `NODE    STATE         DOCKER DISK   DATA DISK        APPS  ORGANISATIONS
full    online        96%           10%              3     acme, default
gone    offline (3h)  62% (3h ago)  15% (3h ago)     3     acme, default
older   online        unknown       unknown          3     acme, default
single  online        41%           41% (same disk)  3     acme, default
roomy   online        20%           30%              3     acme, default
`
	if got := h.output(t, "platform", "nodes"); got != want {
		t.Errorf("platform nodes:\n%s\nwant:\n%s", got, want)
	}
	o.Nodes = o.Nodes[:2]
	o.Nodes[1].Name = "a-node-of-the-longest-name-ther"
	o.Nodes[0].Orgs = []string{"acme", "another-organisation", "default", "yet-another-one", "the-last-of-them"}
	out := statusHarness(t, o).output(t, "platform", "nodes")
	for _, w := range append([]string{o.Nodes[1].Name}, o.Nodes[0].Orgs...) {
		if !strings.Contains(out, w) {
			t.Errorf("%s is cut in:\n%s", w, out)
		}
	}
	statusHarness(t, o).output(t, "platform", "status")

	// Docker doesn't answer: the report is new, its figures are not.
	o.Nodes = []api.PlatformNode{{Name: "wedged", Orgs: []string{"default"}, Online: true, Stale: true, DockerSilent: true, LastSeen: statusNow, ReportedAt: statusNow,
		Disks: []api.PlatformDisk{{Name: "docker+data", UsedBytes: 97, TotalBytes: 100}}}}
	out = statusHarness(t, o).output(t, "platform", "nodes")
	if !strings.Contains(out, "wedged  online  97% (old)    97% (same disk, old)") {
		t.Errorf("platform nodes with a silent Docker:\n%s", out)
	}

	// One filesystem's figure has its age in both columns.
	o.Nodes[0].DockerSilent, o.Nodes[0].ReportedAt = false, statusNow.Add(-3*time.Hour)
	out = statusHarness(t, o).output(t, "platform", "nodes")
	if !strings.Contains(out, "97% (3h ago)  97% (same disk, 3h ago)") {
		t.Errorf("a stale filesystem:\n%s", out)
	}
	// Everything at its widest, with the longest names.
	const long = "a-name-of-the-longest-that-is-ok"
	o.Nodes[0].Name, o.Nodes[0].Orgs = long[:31], []string{long[:31], "b" + long[1:31]}
	o.Nodes[0].Online, o.Nodes[0].LastSeen = false, statusNow.Add(-3*time.Hour)
	out = statusHarness(t, o).output(t, "platform", "nodes")
	for _, w := range []string{"\n" + long[:31] + "\n", "\n    " + long[:31] + ", b" + long[1:31] + "\n"} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in:\n%s", w, out)
		}
	}

	// A server older than the figures sends none: the state isn't offline
	// and the disks aren't empty, they're unknown. One that never polled says
	// so.
	o.Nodes = []api.PlatformNode{{Name: "box", Orgs: []string{"default"}, LastSeen: statusNow}, {Name: "new", Stale: true}}
	out = statusHarness(t, o).output(t, "platform", "nodes")
	if !strings.Contains(out, "box   unknown     unknown      unknown") || !strings.Contains(out, "new   never seen  unknown      unknown") {
		t.Errorf("platform nodes of an older server:\n%s", out)
	}
}

// One node: each figure with its reason when it isn't known.
func TestPlatformNodesShow(t *testing.T) {
	o := platformBox()
	h := statusHarness(t, o)
	details := map[string]api.PlatformNodeDetail{
		"full": {Node: o.Nodes[0], Volumes: []api.OrgVolumes{{Org: "acme", UsedBytes: 5 << 30, At: statusNow.Add(-time.Minute)}, {Org: "default", UsedBytes: 1 << 20, At: statusNow.Add(-time.Minute)}},
			Cleanup: &api.PlatformCleanup{OK: true, FinishedAt: statusNow.Add(-9 * time.Hour), Removed: 1, FreedBytes: 7 << 30}},
		"gone":   {Node: o.Nodes[1], Volumes: []api.OrgVolumes{}, Cleanup: &api.PlatformCleanup{FinishedAt: statusNow.Add(-33 * time.Hour)}},
		"older":  {Node: o.Nodes[2], Volumes: []api.OrgVolumes{}},
		"single": {Node: o.Nodes[3], Volumes: []api.OrgVolumes{}},
	}
	h.mux.HandleFunc("GET /v1/platform/nodes/{node}", func(w http.ResponseWriter, r *http.Request) { answer(details[r.PathValue("node")])(w, r) })
	for name, want := range map[string]string{
		"full": `Node           full
State          online
Last report    2026-12-16T11:59Z (1m ago)
Docker disk    96% full: 96.0 GiB of 100.0 GiB, 4.0 GiB free
Data disk      10% full: 20.0 GiB of 200.0 GiB, 180.0 GiB free
Machine        4 cores, 8.0 GiB of memory
Set aside      1.5 cores, 2.0 GiB of memory
No limit       1 container for memory, 2 for CPU
Containers     12 running, 1 restarting, 1 failed
Agent          v0.18.0
Image cleanup  9h ago: 1 image removed, 7.0 GiB freed
Organisations  acme, default (3 apps)

VOLUMES OF  USED     REPORTED
acme        5.0 GiB  1m ago
default     1.0 MiB  1m ago
`,
		"gone": `Node           gone
State          offline, last seen 2026-12-16T09:00Z (3h ago)
Last report    2026-12-16T09:00Z (3h ago): its figures may have changed
Docker disk    62% full (3h ago): 62.0 GiB of 100.0 GiB, 38.0 GiB free
Data disk      15% full (3h ago): 30.0 GiB of 200.0 GiB, 170.0 GiB free
Machine        4 cores, 8.0 GiB of memory
Set aside      1.5 cores, 2.0 GiB of memory
No limit       1 container for memory, 2 for CPU
Containers     unknown: its last report is too old
Agent          unknown
Image cleanup  33h ago: failed
Organisations  acme, default (3 apps)
Volumes        none measured
`,
		"older": `Node           older
State          online
Last report    2026-12-16T11:59Z (1m ago)
Docker disk    unknown: the node doesn't report it
Data disk      unknown: the node doesn't report it
Machine        4 cores, 8.0 GiB of memory
Set aside      unknown: what is assigned to it can't be read
Containers     unknown: what is assigned to it can't be read
Agent          v0.17.1, older than the server
Image cleanup  none known
Organisations  acme, default (3 apps)
Volumes        none measured
`,
	} {
		if got := h.output(t, "platform", "nodes", "show", name); got != want {
			t.Errorf("platform nodes show %s:\n%s\nwant:\n%s", name, got, want)
		}
	}
	if out := h.output(t, "platform", "nodes", "show", "single"); !strings.Contains(out, "Data disk      the same disk as Docker's\n") {
		t.Errorf("one filesystem:\n%s", out)
	}
	for _, c := range []struct {
		set  func(n *api.PlatformNode)
		want string
	}{
		{func(n *api.PlatformNode) { n.ReportedAt = time.Time{} }, "unknown: it has not reported yet"},
		{func(n *api.PlatformNode) { n.ReportedAt, n.Unreadable = time.Time{}, []string{api.UnreadableReport} }, "unknown: its report can't be read"},
	} {
		d := details["single"]
		d.Node.Disks, d.Node.Containers = nil, nil
		c.set(&d.Node)
		details["single"] = d
		out := h.output(t, "platform", "nodes", "show", "single")
		for _, label := range []string{"Last report    ", "Docker disk    ", "Data disk      ", "Containers     "} {
			if !strings.Contains(out, label+c.want+"\n") {
				t.Errorf("no %q in:\n%s", label+c.want, out)
			}
		}
	}
	d := details["single"]
	d.Node.Unreadable, d.Node.ReportedAt, d.Node.Stale, d.Node.DockerSilent = nil, statusNow, true, true
	d.Node.Disks = platformBox().Nodes[0].Disks
	details["single"] = d
	silent := h.output(t, "platform", "nodes", "show", "single")
	for _, w := range []string{"Last report    2026-12-16T12:00Z (<1m ago): Docker did not answer\n",
		"Docker disk    96% full (old): 96.0 GiB of 100.0 GiB, 4.0 GiB free\n", "Containers     unknown: Docker did not answer\n"} {
		if !strings.Contains(silent, w) {
			t.Errorf("no %q in:\n%s", w, silent)
		}
	}
	d.Node.Unreadable, d.Node.MemoryMB = []string{api.UnreadableCleanup}, nil
	details["single"] = d
	out := h.output(t, "platform", "nodes", "show", "single")
	for _, w := range []string{"Image cleanup  unknown: its record can't be read\n", "Machine        4 cores, memory unknown\n"} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in:\n%s", w, out)
		}
	}
	var got api.PlatformNodeDetail
	if err := json.Unmarshal([]byte(h.jsonOutput(t, "platform", "nodes", "show", "full", "--json")), &got); err != nil || !reflect.DeepEqual(got, details["full"]) {
		t.Errorf("platform nodes show --json = %+v %v", got, err)
	}
	for _, args := range [][]string{{"platform", "nodes", "show"}, {"platform", "nodes", "show", "a", "b"}} {
		if code := h.run(args...); code == 0 {
			t.Errorf("%v accepted", args)
		}
	}
}

// Against the real server: a node no one knows, and one that is there.
func TestPlatformNodesShowUnknown(t *testing.T) {
	h, st := operatorServer(t)
	ctx := context.Background()
	if err := st.UpsertNode(ctx, store.Node{ID: "n-box", Name: "box"}); err != nil {
		t.Fatal(err)
	}
	if code := h.run("platform", "nodes", "show", "x"); code == 0 || !strings.Contains(h.stderr.String(), `no node named "x"`) {
		t.Errorf("an unknown node: exit %d, %q", code, h.stderr)
	}
	out := h.output(t, "platform", "nodes", "show", "box")
	for _, w := range []string{"State          never seen\n", "Machine        cores unknown, memory unknown\n", "Organisations  none (0 apps)\n"} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in:\n%s", w, out)
		}
	}
	if out := h.output(t, "platform", "status"); !strings.Contains(out, "\nNODE") || !strings.Contains(out, "box   never seen  unknown") {
		t.Errorf("platform status:\n%s", out)
	}
}

// Ages are counted from the server's time, which its answer has: a wrong
// local clock makes no old figure look new. Without one, the local clock
// counts.
func TestPlatformAgesFromTheServer(t *testing.T) {
	o := platformBox()
	detail := api.PlatformNodeDetail{Node: o.Nodes[1], Volumes: []api.OrgVolumes{{Org: "acme", UsedBytes: 1, At: statusNow.Add(-3 * time.Hour)}}}
	for _, off := range []time.Duration{-4 * time.Hour, 0, 30 * 24 * time.Hour} {
		h := statusHarness(t, o)
		h.mux.HandleFunc("GET /v1/platform/nodes/{node}", answer(detail))
		h.cli.clk = clock.NewFake(statusNow.Add(off))
		for _, args := range [][]string{{"platform", "status"}, {"platform", "nodes"}, {"platform", "nodes", "show", "gone"}} {
			out := h.output(t, args...)
			if !strings.Contains(out, "(3h ago)") || strings.Contains(out, "<1m") || strings.Contains(out, "30d") {
				t.Errorf("a clock off by %v, %v:\n%s", off, args, out)
			}
		}
	}
	for _, date := range []string{"", "yesterday"} {
		h := newHarness(t)
		h.cli.clk = clock.NewFake(statusNow)
		h.mux.HandleFunc("GET /v1/platform/nodes", func(w http.ResponseWriter, r *http.Request) {
			w.Header()["Date"] = nil
			if date != "" {
				w.Header().Set("Date", date)
			}
			writeJSON(w, o.Nodes)
		})
		if out := h.output(t, "platform", "nodes"); !strings.Contains(out, "62% (3h ago)") {
			t.Errorf("Date %q:\n%s", date, out)
		}
	}
}

// What a server sends is printed without the characters a terminal acts on.
func TestPlatformControlCharacters(t *testing.T) {
	const evil = "e\x1b[2J\u009bvi\u202el\r\nx"
	o := platformBox()
	o.Nodes[0].Name, o.Nodes[0].Orgs, o.Nodes[0].Agent = evil, []string{evil}, evil
	o.Attention[0].Severity, o.Attention[0].Message = evil, evil
	o.SelfBackup = api.PlatformSelfBackup{State: "failed", Target: evil}
	o.Certificate.State, o.Release.Running, o.Release.Newest, o.NoAuthenticator = evil, evil, evil, []string{evil}
	h := statusHarness(t, o)
	h.mux.HandleFunc("GET /v1/platform/nodes/{node}", answer(api.PlatformNodeDetail{Node: o.Nodes[0], Volumes: []api.OrgVolumes{{Org: evil}}}))
	for _, args := range [][]string{{"platform", "status"}, {"platform", "nodes"}, {"platform", "nodes", "show", "box"}} {
		out := h.output(t, args...)
		if i := strings.IndexFunc(out, func(r rune) bool { return r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) }); i >= 0 {
			t.Errorf("%v prints a control character at %d: %q", args, i, out)
		}
		if !strings.Contains(out, "e[2Jvil") {
			t.Errorf("%v: the rest of the name is gone: %q", args, out)
		}
	}
}

// How long ago, in one unit; a clock a little behind the server's isn't in
// the future.
func TestAgo(t *testing.T) {
	for d, want := range map[time.Duration]string{-time.Minute: "<1m", 59 * time.Second: "<1m", time.Minute: "1m", 59 * time.Minute: "59m",
		time.Hour: "1h", 47 * time.Hour: "47h", 48 * time.Hour: "2d", 23*time.Hour + 59*time.Minute: "23h", 400 * 24 * time.Hour: "400d"} {
		if got := age(statusNow.Add(-d), statusNow); got != want {
			t.Errorf("age of %v = %s, want %s", d, got, want)
		}
	}
}
