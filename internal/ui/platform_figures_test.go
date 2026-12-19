package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// gb is a gigabyte, as a disk's maker counts.
const gb = int64(1e9)

// boxNode is a node of a box the operator's pages are tested on.
type boxNode struct {
	name  string
	orgs  []string      // by slug; the first has the apps
	apps  int           // how many, with that many containers
	away  time.Duration // how long ago it was seen and reported last
	mute  bool          // it never reported
	agent string        // "": unknown
	disks []api.DiskUsage
	// The machine, and what its containers set aside; the last one has no
	// limits.
	cores, memoryMB     int
	coresSet, memorySet float64
	failed              int  // containers that failed, beside those of the apps
	dockerSilent        bool // Docker didn't answer for its last report
	volumes             map[string]int64
}

func disksOf(dockerUsed, dockerTotal, dataUsed, dataTotal int64) []api.DiskUsage {
	return []api.DiskUsage{{Name: "docker", UsedBytes: dockerUsed * gb, TotalBytes: dockerTotal * gb},
		{Name: "data", UsedBytes: dataUsed * gb, TotalBytes: dataTotal * gb}}
}

// fiveNodes are nodes in every state an operator's page shows: a data disk
// that is nearly full, offline, an agent that reports no disks, two disks
// that are fine, and one disk for both.
func fiveNodes() []boxNode {
	return []boxNode{
		{name: "north-1", orgs: []string{"northwind"}, apps: 8, agent: "v0.18.0", disks: disksOf(205, 500, 205, 500), cores: 8, memoryMB: 32768,
			coresSet: 3, memorySet: 12288, volumes: map[string]int64{"northwind": 120 * gb}},
		{name: "south-1", orgs: []string{"atlas", "northwind"}, apps: 13, agent: "v0.18.0", disks: disksOf(104, 200, 640, 1000), cores: 8, memoryMB: 32768,
			coresSet: 6, memorySet: 20480, volumes: map[string]int64{"atlas": 400 * gb, "northwind": 180 * gb}},
		{name: "west-1", orgs: []string{"bluebird"}, apps: 5, agent: "v0.16.2", cores: 4, memoryMB: 16384, coresSet: 2, memorySet: 6144, failed: 1},
		{name: "east-1", orgs: []string{"northwind"}, apps: 4, away: 3*time.Hour + 10*time.Minute, agent: "v0.18.0", disks: disksOf(48, 100, 310, 500), cores: 4, memoryMB: 16384,
			coresSet: 3, memorySet: 9216, volumes: map[string]int64{"northwind": 200 * gb}},
		{name: "north-2", orgs: []string{"bluebird", "northwind"}, apps: 11, agent: "v0.18.0", disks: disksOf(71, 100, 480, 500), cores: 8, memoryMB: 32768,
			coresSet: 5.5, memorySet: 24576, volumes: map[string]int64{"northwind": 310 * gb, "bluebird": 82 * gb}},
	}
}

// tellingNames are what the nodes of a box hold of the organisations: none
// may be on an operator's page.
var tellingNames = []string{"canary-container", "canary-image", "CANARY_ENV", "canary-value", "canary-volume", "canary-host"}

// newBox is a UI of version v0.18.0 over a box with nodes, with dana (an
// operator and the owner of every organisation) signed in.
func newBox(t *testing.T, nodes []boxNode) *uiFixture {
	t.Helper()
	f := newUIFixtureWith(t, func(o *api.Options) { o.Version, o.PollTimeout = "v0.18.0", time.Millisecond })
	f.signIn(t)
	fillBox(t, f, nodes)
	return f
}

// fillBox adds nodes, and the organisations they are granted to, to f.
func fillBox(t *testing.T, f *uiFixture, nodes []boxNode) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db := store.Unscoped(f.st, "test: a box's nodes")
	ids := map[string]string{fixtureOrg: fixtureOrg}
	for _, n := range nodes {
		for _, slug := range n.orgs {
			if ids[slug] == "" {
				ids[slug] = f.otherOrg(t, f.defaultAccount(t), slug, strings.ToUpper(slug[:1])+slug[1:]).ID
			}
		}
	}
	for _, n := range nodes {
		join, err := api.CreateJoinToken(ctx, f.st, f.log, fixtureOrg, "sheerglass", "")
		must(err)
		reg, err := api.NewClient(f.hs.URL, "").Register(ctx, join, api.NodeInfo{Name: n.name, Arch: "amd64", Location: "datacenter",
			Availability: "always-on", CPUs: max(n.cores, 1), MemoryMB: max(n.memoryMB, 1)}, "")
		must(err)
		if n.agent != "" {
			must(api.NewClient(f.hs.URL, reg.NodeToken).PollApplying(ctx, reg.NodeID, n.agent))
		}
		at := f.clock.Now().Add(-n.away)
		_, err = db.ExecContext(ctx, `UPDATE nodes SET cpus=?, memory_mb=?, last_seen=? WHERE id=?`, n.cores, n.memoryMB, at.UnixNano(), reg.NodeID)
		must(err)
		_, err = db.ExecContext(ctx, `DELETE FROM node_grants WHERE node_id=?`, reg.NodeID)
		must(err)
		for _, slug := range n.orgs {
			must(f.st.GrantNode(ctx, reg.NodeID, ids[slug], "test", at))
		}
		var containers []map[string]any
		var rep api.Report
		for i := range n.apps {
			name := fmt.Sprintf("canary-container-%s-%d", n.name, i)
			c := map[string]any{"name": name, "image": "canary-image", "env": map[string]string{"CANARY_ENV": "canary-value"}, "hosts": []string{"canary-host.example.net"}}
			if i < n.apps-1 {
				c["cpus"], c["memory_mb"] = n.coresSet/float64(n.apps-1), int(n.memorySet)/(n.apps-1)
				if i == 0 {
					c["memory_mb"] = int(n.memorySet) - (n.apps-2)*(int(n.memorySet)/(n.apps-1))
				}
			}
			containers = append(containers, c)
			rep.Containers = append(rep.Containers, api.ContainerState{Name: name, State: "running"})
			must(storetest.Exec(ctx, f.st, `INSERT INTO app_fragments(org_id,app,node_id,fragment,deployment,generation) VALUES(?,?,?,'{}','d1',1)`,
				ids[n.orgs[0]], fmt.Sprintf("canary-host-%d", i), reg.NodeID))
		}
		for i := range n.failed {
			rep.Containers = append(rep.Containers, api.ContainerState{Name: fmt.Sprintf("canary-container-x%d", i), State: "exited", Error: "canary-value"})
		}
		body, err := json.Marshal(map[string]any{"containers": containers})
		must(err)
		rep.Generation, err = f.st.PutAssignment(ctx, reg.NodeID, body)
		must(err)
		if !n.mute {
			rep.Disks, rep.ContainersUnknown = n.disks, n.dockerSilent
			raw, err := json.Marshal(rep)
			must(err)
			must(f.st.PutNodeReport(ctx, reg.NodeID, string(raw), at))
		}
		for slug, used := range n.volumes {
			must(f.st.ForNode(reg.NodeID).PutVolumeUsage(ctx, ids[slug], []store.VolumeUsage{{Name: "canary-volume", UsedBytes: used}}, at))
		}
	}
}

// cleanedUp gives node (by name) an image cleanup that ended ago before now.
func cleanedUp(t *testing.T, f *uiFixture, node string, ok bool, ago time.Duration) {
	t.Helper()
	id, err := f.st.NodeIDByName(context.Background(), node)
	if err != nil {
		t.Fatal(err)
	}
	at := f.clock.Now().Add(-ago)
	r := model.CleanupResult{RunID: "run-" + node, OK: ok, Started: at, Finished: at}
	if ok {
		r.FreedBytes, r.Removed = 3_100_000_000, []model.RemovedImage{{Ref: "canary-image:v1", ID: "sha256:aa", SizeBytes: 3_100_000_000}}
	} else {
		r.Error = "canary-value"
	}
	if err := f.st.PutCleanupRun(context.Background(), id, r); err != nil {
		t.Fatal(err)
	}
}

var (
	anyTag = regexp.MustCompile(`<[^>]*>`)
	blanks = regexp.MustCompile(`\s+`)
)

// wordsOf is what html says: its text without the tags.
func wordsOf(html string) string {
	said := blanks.ReplaceAllString(anyTag.ReplaceAllString(html, " "), " ")
	return strings.TrimSpace(strings.NewReplacer("&#39;", "'", " ,", ",").Replace(said))
}

// between is what stands in html after from, up to to.
func between(t *testing.T, html, from, to string) string {
	t.Helper()
	_, rest, ok := strings.Cut(html, from)
	part, _, ended := strings.Cut(rest, to)
	if !ok || !ended {
		t.Fatalf("no %q up to %q in the page: %.3000s", from, to, wordsOf(html))
	}
	return part
}

// nodeCell is the cell of the column label in node's row.
func nodeCell(t *testing.T, page, node, label string) string {
	t.Helper()
	return between(t, between(t, page, `id="node-row-`+node+`"`, "</tr>"), `data-label="`+label+`"`, "</td>")
}

// factOf is the value beside label among a page's facts.
func factOf(t *testing.T, page, label string) string {
	t.Helper()
	return between(t, page, `<dt class="label">`+label+`</dt>`, "</dd>")
}

func okPage(t *testing.T, f *uiFixture, path string) string {
	t.Helper()
	res := f.get(t, f.client, path, nil)
	b := body(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, res.StatusCode, b)
	}
	return b
}

// wantWords fails for each of words that html doesn't say.
func wantWords(t *testing.T, what, html string, words ...string) {
	t.Helper()
	said := wordsOf(html)
	for _, w := range words {
		if !strings.Contains(said, w) {
			t.Errorf("%s doesn't say %q: %.1500s", what, w, said)
		}
	}
}

// The page shows every node, worst first: how full its disks are, and for
// what isn't known or is old, the word and why, never 0 and never a green
// badge.
func TestPlatformPage(t *testing.T) {
	f := newBox(t, fiveNodes())
	page := okPage(t, f, "/platform")

	var order []string
	for _, m := range regexp.MustCompile(`id="node-row-([^"]+)"`).FindAllStringSubmatch(page, -1) {
		order = append(order, m[1])
	}
	if got := strings.Join(order, " "); got != "north-2 east-1 west-1 south-1 north-1" {
		t.Errorf("the nodes stand as %q, want the worst first", got)
	}
	full := nodeCell(t, page, "north-2", "Data disk")
	wantWords(t, "north-2's data disk", full, "96%", "Critical", "20 GB free")
	if !strings.Contains(full, "badge-err") {
		t.Error("96% has no badge in the error colour")
	}
	wantWords(t, "north-2's Docker disk", nodeCell(t, page, "north-2", "Docker disk"), "71%", "29 GB free")
	wantWords(t, "north-2's memory", nodeCell(t, page, "north-2", "Memory set aside"), "24 of 32 GB")
	wantWords(t, "north-2's cores", nodeCell(t, page, "north-2", "Cores set aside"), "5.5 of 8")
	wantWords(t, "north-2's containers", nodeCell(t, page, "north-2", "Containers"), "11 running")
	wantWords(t, "north-2's organisations", nodeCell(t, page, "north-2", "Organisations"), "bluebird, northwind")
	if !strings.Contains(page, `href="/platform/nodes/north-2"`) {
		t.Error("north-2 has no link to its page")
	}

	wantWords(t, "east-1's state", nodeCell(t, page, "east-1", "State"), "Offline", "3 h ago")
	wantWords(t, "east-1's containers", nodeCell(t, page, "east-1", "Containers"), "Unknown", "offline")
	for _, d := range []struct{ label, pct string }{{"Docker disk", "48%"}, {"Data disk", "62%"}} {
		wantWords(t, "east-1's "+d.label, nodeCell(t, page, "east-1", d.label), d.pct, "Old", "3 h ago")
		wantWords(t, "west-1's "+d.label, nodeCell(t, page, "west-1", d.label), "Unknown", "doesn't report it")
	}
	wantWords(t, "west-1's state", nodeCell(t, page, "west-1", "State"), "Online", "Older agent: v0.16.2")
	wantWords(t, "west-1's containers", nodeCell(t, page, "west-1", "Containers"), "5 running", "1 failed")
	wantWords(t, "north-1's data disk", nodeCell(t, page, "north-1", "Data disk"), "Same disk as Docker")
	for _, node := range []string{"east-1", "west-1"} {
		for _, label := range []string{"Docker disk", "Data disk"} {
			if c := nodeCell(t, page, node, label); strings.Contains(c, "badge-ok") || regexp.MustCompile(`\b0(\.0)?%`).MatchString(c) || strings.Contains(c, " free") {
				t.Errorf("%s's %s looks fine, or empty: %s", node, label, c)
			}
		}
	}

	totals := between(t, page, `id="platform-totals"`, "</section>")
	wantWords(t, "the totals", totals, "4 of 5 online", "2 shared between organisations", "800 GB of 2.3 TB", "3 of 5 nodes counted",
		"71 GB of 128 GB", "not their use", "5 containers without a memory limit", "37 running", "1 failed", "4 of 5 nodes counted")

	need := between(t, page, `id="platform-attention"`, "</section>")
	wantWords(t, "what needs attention", need, "north-2: the data disk is 96% full", "20 GB free of 500 GB. 11 apps are there.", "Open north-2",
		"east-1 has not been heard from for 3 hours", "4 apps are there, and their state is not known.",
		"west-1 runs an older agent: v0.16.2", "The server runs v0.18.0.", "It doesn't report its disks.", "SheerGlass's own state is not backed up off-box")
	if strings.Contains(need, "badge-ok") || strings.Index(need, "north-2") > strings.Index(need, "west-1") {
		t.Error("what needs attention isn't critical first")
	}

	self := between(t, page, `id="platform-self"`, "</section>")
	wantWords(t, "SheerGlass itself", self, "On-box only", "v0.18.0", "Confirmed", "3 of 4 online agents run the server's version")
	for path, words := range map[string]string{"/platform/orgs": "4", "/platform/accounts": "1"} {
		if !regexp.MustCompile(`href="` + path + `"[^>]*>\s*(<span>)?` + words + `\b`).MatchString(page) {
			t.Errorf("no link to %s with the count %s", path, words)
		}
	}
	wantWords(t, "the page", page, "Read just now")
	for _, name := range tellingNames {
		if strings.Contains(page, name) {
			t.Errorf("the page names an organisation's content: %s", name)
		}
	}
}

// A node whose Docker doesn't answer repeats its last figures: they are old,
// and nobody knows how old, so the report's time isn't given as their age.
func TestPlatformPageDockerSilent(t *testing.T) {
	n := fiveNodes()[4]
	n.dockerSilent = true
	f := newBox(t, []boxNode{n})
	page := okPage(t, f, "/platform")
	for _, label := range []string{"Docker disk", "Data disk"} {
		c := nodeCell(t, page, "north-2", label)
		wantWords(t, label, c, "Old", "age not known")
		if strings.Contains(c, "<time") || strings.Contains(c, "badge-") {
			t.Errorf("%s gives an age or a state: %s", label, wordsOf(c))
		}
	}
	wantWords(t, "the state", nodeCell(t, page, "north-2", "State"), "Online", "Docker doesn't answer")
	wantWords(t, "the containers", nodeCell(t, page, "north-2", "Containers"), "Unknown", "Docker doesn't answer")
	wantWords(t, "the totals", between(t, page, `id="platform-totals"`, "</section>"), "Unknown", "No node has fresh figures of its disks")
	wantWords(t, "what needs attention", between(t, page, `id="platform-attention"`, "</section>"),
		"north-2: Docker doesn't answer", "can't be read until it does", "The data disk was 96% full when last read, which may be the cause.")
}

// One view writes one entry to the platform log, and the minute's refresh
// none.
func TestPlatformPageOneRead(t *testing.T) {
	f := newBox(t, fiveNodes()[:1])
	before := len(f.platformEntries(t, ""))
	okPage(t, f, "/platform")
	es := f.platformEntries(t, "")[before:]
	if len(es) != 1 || es[0].Action != "platform.overview" || es[0].Actor != "dana" {
		t.Errorf("one view wrote %+v, want one platform.overview", es)
	}
	if res := f.get(t, f.client, "/platform", map[string]string{"HX-Request": "true"}); res.StatusCode != http.StatusOK {
		t.Fatalf("the refresh: %d", res.StatusCode)
	}
	if got := len(f.platformEntries(t, "")) - before; got != 1 {
		t.Errorf("a view and a refresh wrote %d entries, want 1", got)
	}
}

// The minute's refresh gets the figures alone: the parts of the page it
// replaces, with their ids.
func TestPlatformRefreshIsThePartsAlone(t *testing.T) {
	f := newBox(t, fiveNodes())
	partID := regexp.MustCompile(`id="([^"]+)"[^>]* data-part`)
	ids := func(html string) string {
		var out []string
		for _, m := range partID.FindAllStringSubmatch(html, -1) {
			out = append(out, m[1])
		}
		return strings.Join(out, " ")
	}
	page := okPage(t, f, "/platform")
	if !strings.Contains(page, `data-refresh="/platform"`) {
		t.Error("the page doesn't say where its figures come from")
	}
	res := f.get(t, f.client, "/platform", map[string]string{"HX-Request": "true"})
	part := body(t, res)
	if ids(page) == "" || ids(part) != ids(page) {
		t.Errorf("the refresh has the parts %q, the page %q", ids(part), ids(page))
	}
	for _, no := range []string{"<html", "<main", "<nav", "<dialog", "<form", "csrf"} {
		if strings.Contains(part, no) {
			t.Errorf("the refresh carries %s", no)
		}
	}
	checkStableIDs(t, "the platform's figures", part, body(t, f.get(t, f.client, "/platform", map[string]string{"HX-Request": "true"})))
}

// Without a node the page says how to add one, and shows no figure of nodes.
func TestPlatformPageNoNode(t *testing.T) {
	f := newBox(t, nil)
	page := okPage(t, f, "/platform")
	wantWords(t, "the page", page, "No node has joined", "Add a node")
	if !strings.Contains(page, `href="/nodes"`) || strings.Contains(page, `id="platform-totals"`) && strings.Contains(between(t, page, `id="platform-totals"`, "</div>"), "stat-value") {
		t.Error("no link to add a node, or totals of nothing")
	}
	// An operator of no organisation has no Nodes page of one.
	opie := f.bareOperator(t, "opie")
	page = body(t, f.get(t, f.signInAs(t, opie), "/platform", nil))
	wantWords(t, "the page of an operator of no organisation", page, "No node has joined", "sheerglassd join-token")
	if strings.Contains(page, `href="/nodes"`) {
		t.Error("a link to a page that an operator of no organisation can't open")
	}
}

// The page is an operator's: an owner gets 404. An operator of no
// organisation gets it without a link into one.
func TestPlatformPageStill404(t *testing.T) {
	f := newBox(t, fiveNodes())
	vera := f.account(t, "vera", api.RoleOwner)
	for _, hdr := range []map[string]string{nil, {"HX-Request": "true"}} {
		res := f.get(t, f.signInAs(t, vera), "/platform", hdr)
		if b := body(t, res); res.StatusCode != http.StatusNotFound || strings.Contains(b, "north-2") {
			t.Errorf("an owner who is no operator (%v): %d %.200s", hdr, res.StatusCode, b)
		}
	}
	opie := f.bareOperator(t, "opie")
	page := body(t, f.get(t, f.signInAs(t, opie), "/platform", nil))
	wantWords(t, "the page", page, "north-2: the data disk is 96% full")
	for _, m := range regexp.MustCompile(`<a [^>]*href="([^"]*)"`).FindAllStringSubmatch(page, -1) {
		if h := m[1]; !strings.HasPrefix(h, "/platform") && h != "/" && h != "#main" && h != "/llms.txt" && h != "/notifications" {
			t.Errorf("a link to %s", h)
		}
	}
}

// A disk's bar is a meter with a name, its figure and its state in words; it
// has its length without a script.
func TestDiskFigureAccessible(t *testing.T) {
	f := newBox(t, fiveNodes())
	page := okPage(t, f, "/platform")
	meter := func(cell string) string { return between(t, cell, `role="meter"`, "</div>") }
	for _, c := range []struct{ node, name, now, says, x2 string }{
		{"north-2", "Data disk of north-2", "96", "96% used, critical", "96%"},
		{"south-1", "Data disk of south-1", "64", "64% used", "64%"},
		{"east-1", "Data disk of east-1", "62", "62% used, an old figure", "62%"},
	} {
		m := meter(nodeCell(t, page, c.node, "Data disk"))
		for _, want := range []string{`aria-label="` + c.name + `"`, `aria-valuemin="0"`, `aria-valuemax="100"`, `aria-valuenow="` + c.now + `"`,
			`aria-valuetext="` + c.says + `"`, `x2="` + c.x2 + `"`} {
			if !strings.Contains(m, want) {
				t.Errorf("%s's bar lacks %s: %s", c.node, want, m)
			}
		}
	}
	if strings.Contains(nodeCell(t, page, "west-1", "Data disk"), `role="meter"`) {
		t.Error("an unknown figure has a bar")
	}
}

// partsOf is what the Platform page's parts say of o to who may open links.
func partsOf(t *testing.T, o api.PlatformOverview, links boxLinks, now time.Time) string {
	t.Helper()
	var b strings.Builder
	if err := pages.PlatformParts(platformFigures(o, links, now)).Render(context.Background(), &b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Each state of SheerGlass's own backup, its certificate, release and
// authenticators has its words: what isn't known is Unknown, an old date says
// that it is old, and only what is fine is green.
func TestPlatformSelfFacts(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	ago := func(h int) time.Time { return now.Add(-time.Duration(h) * time.Hour) }
	in := func(days int) time.Time { return now.Add(time.Duration(days)*24*time.Hour + time.Hour) }
	all := boxLinks{Backups: "/backups", Certificate: "/settings/public", Updates: "/settings/updates"}
	for _, c := range []struct {
		name, label string
		o           api.PlatformOverview
		links       boxLinks
		badge       string // its class, "" for none
		says        []string
		not         []string
	}{
		{"backup: good", "Own backup", api.PlatformOverview{SelfBackup: api.PlatformSelfBackup{State: backup.SelfProtected, Target: "nas", LastOK: ago(5)}}, all,
			"badge-ok", []string{"Protected off-box", "To nas", "Last good one 5 h ago", "Backups"}, nil},
		{"backup: failed, a good one before", "Own backup", api.PlatformOverview{SelfBackup: api.PlatformSelfBackup{State: backup.SelfFailed, Target: "nas", LastOK: ago(72)}}, boxLinks{},
			"badge-err", []string{"Failed", "3 days ago"}, []string{"Backups"}},
		{"backup: never", "Own backup", api.PlatformOverview{SelfBackup: api.PlatformSelfBackup{State: backup.SelfNever, Target: "nas"}}, all,
			"badge-warn", []string{"Never run", "None has succeeded yet"}, nil},
		{"backup: unknown", "Own backup", api.PlatformOverview{SelfBackup: api.PlatformSelfBackup{State: api.SelfUnknown}}, all,
			"badge-neutral", []string{"Unknown", "It can't be told"}, nil},
		{"certificate: fine", "Certificate", api.PlatformOverview{Certificate: api.PlatformCertificate{State: api.CertOK, Expires: in(80), CheckedAt: ago(2), ReadAt: ago(2)}}, all,
			"badge-ok", []string{"Valid", "until 2027-03-06", "Read 2 h ago", "Public entry"}, []string{"old"}},
		{"certificate: fine, the last try failed", "Certificate", api.PlatformOverview{Certificate: api.PlatformCertificate{State: api.CertUnreadable, Expires: in(80), CheckedAt: ago(1), ReadAt: ago(7), LastTryFailed: true}}, boxLinks{},
			"badge-neutral", []string{"Unknown", "was to expire 2027-03-06", "The last try to read it failed", "The date is old: read 7 h ago"}, []string{"Public entry"}},
		{"certificate: soon", "Certificate", api.PlatformOverview{Certificate: api.PlatformCertificate{State: api.CertExpiring, Expires: in(9), CheckedAt: ago(2), ReadAt: ago(2)}}, all,
			"badge-warn", []string{"Expires soon", "2026-12-25"}, nil},
		{"certificate: soon, the last try failed", "Certificate", api.PlatformOverview{Certificate: api.PlatformCertificate{State: api.CertExpiring, Expires: in(9), CheckedAt: ago(1), ReadAt: ago(7), LastTryFailed: true}}, all,
			"badge-warn", []string{"Expires soon", "The last try to read it failed", "The date is old: read 7 h ago"}, nil},
		{"certificate: over", "Certificate", api.PlatformOverview{Certificate: api.PlatformCertificate{State: api.CertExpiring, Expires: ago(30), CheckedAt: ago(2), ReadAt: ago(2)}}, all,
			"badge-err", []string{"Expired", "2026-12-15"}, nil},
		{"certificate: never read", "Certificate", api.PlatformOverview{Certificate: api.PlatformCertificate{State: api.CertUnreadable, CheckedAt: ago(1), LastTryFailed: true}}, all,
			"badge-neutral", []string{"Unknown", "It could not be read", "Tried 1 h ago"}, []string{"0001"}},
		{"certificate: not checked", "Certificate", api.PlatformOverview{Certificate: api.PlatformCertificate{State: api.CertUnknown}}, all,
			"badge-neutral", []string{"Unknown", "Not checked yet"}, []string{"0001"}},
		{"certificate: tunnel", "Certificate", api.PlatformOverview{Certificate: api.PlatformCertificate{State: api.CertCloudflare}}, all, "", []string{"Cloudflare's"}, nil},
		{"certificate: none", "Certificate", api.PlatformOverview{Certificate: api.PlatformCertificate{State: api.CertOff}}, all, "badge-neutral", []string{"Off", "There is no public entry"}, nil},
		{"certificate: a new state", "Certificate", api.PlatformOverview{Certificate: api.PlatformCertificate{State: "a-new-state"}}, all, "badge-neutral", []string{"Unknown"}, nil},
		{"release: newest", "Server", api.PlatformOverview{Release: api.PlatformRelease{Running: "v0.18.0", Newest: "v0.18.0", CheckedAt: ago(47)}}, all, "badge-ok", []string{"Newest", "v0.18.0", "Checked yesterday"}, nil},
		{"release: newest, by an old check", "Server", api.PlatformOverview{Release: api.PlatformRelease{Running: "v0.18.0", Newest: "v0.18.0", CheckedAt: ago(30*24 - 1)}}, all, "badge-neutral",
			[]string{"Unknown", "v0.18.0", "It was the newest when last checked", "Checked 29 days ago"}, []string{"Newest"}},
		{"release: ahead of the newest", "Server", api.PlatformOverview{Release: api.PlatformRelease{Running: "v0.19.0", Newest: "v0.18.0", CheckedAt: ago(3)}}, all, "", []string{"The newest release is v0.18.0", "Checked 3 h ago"}, nil},
		{"release: a newer one", "Server", api.PlatformOverview{Release: api.PlatformRelease{Running: "v0.18.0", Newest: "v0.19.0", Available: "v0.19.0", Patch: "v0.18.3", CheckedAt: ago(3)}}, all,
			"badge-warn", []string{"Update available", "runs v0.18.0", "v0.19.0 is out", "So is the patch v0.18.3", "Checked 3 h ago", "Updates"}, []string{"sheerglass upgrade"}},
		{"release: a newer one, no Updates page", "Server", api.PlatformOverview{Release: api.PlatformRelease{Running: "v0.18.0", Newest: "v0.19.0", Available: "v0.19.0"}}, boxLinks{},
			"badge-warn", []string{"v0.19.0 is out", "sheerglass upgrade"}, []string{"patch"}},
		{"release: not known", "Server", api.PlatformOverview{Release: api.PlatformRelease{Running: "v0.18.0"}}, all, "", []string{"v0.18.0", "The newest release is not known", "Not checked yet"}, []string{"Newest "}},
		{"authenticators: not known", "Authenticators", api.PlatformOverview{}, all, "badge-neutral", []string{"Unknown", "It can't be told who has none"}, nil},
		{"authenticators: all", "Authenticators", api.PlatformOverview{NoAuthenticator: []string{}}, all, "badge-ok", []string{"Confirmed"}, nil},
		{"authenticators: some lack one", "Authenticators", api.PlatformOverview{NoAuthenticator: []string{"a1", "b2", "c3", "d4", "e5", "f6", "g7"}}, all,
			"badge-warn", []string{"Not confirmed", "a1, b2, c3, d4, e5 and 2 more", "Accounts"}, []string{"f6"}},
	} {
		f := factOf(t, partsOf(t, c.o, c.links, now), c.label)
		wantWords(t, c.name, f, c.says...)
		for _, w := range c.not {
			if strings.Contains(wordsOf(f), w) {
				t.Errorf("%s says %q: %s", c.name, w, wordsOf(f))
			}
		}
		if c.badge == "" && strings.Contains(f, `class="badge `) || c.badge != "" && !strings.Contains(f, c.badge+`"`) {
			t.Errorf("%s: want the badge %q: %s", c.name, c.badge, f)
		}
	}
}

// Every kind of attention item says what it is about in full, and leads to
// where it can be looked at, if the person may go there. One this page can't
// word better has the API's own words.
func TestPlatformAttentionWords(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	disks := []api.PlatformDisk{{Name: "docker", UsedBytes: 86 * gb, TotalBytes: 100 * gb}, {Name: "data", UsedBytes: 194 * gb, TotalBytes: 200 * gb}}
	o := api.PlatformOverview{
		Nodes: []api.PlatformNode{
			{Name: "n1", Online: true, Apps: 1, Disks: disks, ReportedAt: now, LastSeen: now, Agent: "v0.17.0", Behind: true},
			{Name: "n2", LastSeen: now.Add(-50 * time.Hour), ReportedAt: now.Add(-50 * time.Hour), Stale: true},
			{Name: "n3", Online: true, ReportedAt: now, LastSeen: now, Disks: []api.PlatformDisk{{Name: "docker+data", UsedBytes: 90 * gb, TotalBytes: 100 * gb}}},
		},
		SelfBackup:  api.PlatformSelfBackup{State: backup.SelfStale, Target: "nas", LastOK: now.Add(-73 * time.Hour)},
		Certificate: api.PlatformCertificate{State: api.CertExpiring, Expires: now.Add(9*24*time.Hour + time.Hour), LastTryFailed: true},
		Release:     api.PlatformRelease{Running: "v0.18.0"}, NoAuthenticator: []string{"pam", "wes"},
		Attention: []api.PlatformAttention{
			{Kind: api.AttentionDisk, Severity: "critical", Node: "n1", Message: "m1"},
			{Kind: api.AttentionNode, Severity: "critical", Node: "n2", Message: "m2"},
			{Kind: api.AttentionDisk, Severity: "warning", Node: "n1", Message: "m3"},
			{Kind: api.AttentionDisk, Severity: "warning", Node: "n3", Message: "m4"},
			{Kind: api.AttentionSelfBackup, Severity: "warning", Message: "m5"},
			{Kind: api.AttentionCertificate, Severity: "warning", Message: "m6"},
			{Kind: api.AttentionVersion, Severity: "warning", Node: "n1", Message: "m7"},
			{Kind: api.AttentionCleanup, Severity: "warning", Node: "n3", Message: "m8"},
			{Kind: api.AttentionAuthenticator, Severity: "warning", Message: "m9"},
			{Kind: "a-new-kind", Severity: "a-new-severity", Node: "n3", Message: "something new"},
			{Kind: api.AttentionDisk, Severity: "warning", Node: "gone", Message: "node gone: data is 90% full"},
		},
	}
	want := [][4]string{
		{"Critical", "n1: the data disk is 97% full", "6 GB free of 200 GB. 1 app is there.", "/platform/nodes/n1"},
		{"Critical", "n2 has not been heard from for 2 days", "No app is there.", "/platform/nodes/n2"},
		{"Warning", "n1: the Docker disk is 86% full", "14 GB free of 100 GB. 1 app is there.", "/platform/nodes/n1"},
		{"Warning", "n3: the disk is 90% full", "10 GB free of 100 GB. No app is there.", "/platform/nodes/n3"},
		{"Warning", "The backup of SheerGlass's own state is overdue", "The last good one is 3 days old.", "/backups"},
		{"Warning", "The public entry's certificate expires in 9 days", "On 2026-12-25. It renews by itself, normally weeks before. The last try to read it failed, so this may have changed.", "/settings/public"},
		{"Warning", "n1 runs an older agent: v0.17.0", "The server runs v0.18.0.", "/platform/nodes/n1"},
		{"Warning", "n3: the last image cleanup failed", "Until one succeeds, unused images stay on its Docker disk.", "/platform/cleanup"},
		{"Warning", "2 accounts have no authenticator", "pam, wes. The public hostname stays off until every owner, admin and operator has one.", "/platform/accounts"},
		{"Unknown", "something new", "", "/platform/nodes/n3"},
		{"Warning", "node gone: data is 90% full", "", "/platform/nodes/gone"},
	}
	items := attentionItems(o, boxLinks{Backups: "/backups", Certificate: "/settings/public"}, now)
	ids := map[string]bool{}
	for i, it := range items {
		if got := [4]string{it.Status.Word, it.Title, it.Detail, it.Href}; got != want[i] {
			t.Errorf("item %d:\n%q, want\n%q", i, got, want[i])
		}
		if it.Action == "" || ids[it.ID] {
			t.Errorf("item %d: the link %q has the id %q", i, it.Action, it.ID)
		}
		ids[it.ID] = true
	}
	if len(items) != len(want) {
		t.Fatalf("%d items, want %d", len(items), len(want))
	}
	// Who can't open the box's own pages gets no link to them.
	for _, it := range attentionItems(o, boxLinks{}, now)[4:6] {
		if it.Href != "" {
			t.Errorf("%q links to %s", it.Title, it.Href)
		}
	}
	// A long list folds, and says what it folds.
	page := between(t, partsOf(t, o, boxLinks{}, now), `id="platform-attention"`, "</section>")
	if strings.Count(page, "<li") != len(want) || strings.Count(between(t, page, "<ul", "</ul>"), "<li") != 8 {
		t.Error("the list doesn't show 8 items and fold the rest")
	}
	wantWords(t, "a long list", page, "Needs attention 11", "3 more")
	slices.Reverse(o.Attention)
	wantWords(t, "a long list whose end is critical", partsOf(t, o, boxLinks{}, now), "3 more, 2 of them critical")
}

// With nothing to do the page says so, and not that all is well: what it
// doesn't know it names.
func TestPlatformPageQuiet(t *testing.T) {
	now := time.Now()
	o := api.PlatformOverview{Nodes: []api.PlatformNode{{Name: "n1", Online: true}}, Totals: api.PlatformTotals{Nodes: 1, NodesOnline: 1}}
	page := partsOf(t, o, boxLinks{}, now)
	wantWords(t, "a quiet page", page, "Nothing that SheerGlass knows of needs attention. How full the disks of 1 node are is not known.")
	for _, c := range []struct {
		label string
		says  []string
	}{{"Docker disk", []string{"Unknown", "It hasn't reported yet"}}, {"Data disk", []string{"Unknown", "It hasn't reported yet"}},
		{"Containers", []string{"Unknown", "It hasn't reported yet"}}, {"Memory set aside", []string{"Unknown", "What is assigned to it can't be read"}},
		{"Cores set aside", []string{"Unknown", "What is assigned to it can't be read"}}} {
		wantWords(t, c.label, nodeCell(t, page, "n1", c.label), c.says...)
	}
	if totals := between(t, page, `id="platform-totals"`, "</section>"); strings.Count(totals, "Unknown") != 3 || strings.Contains(totals, `role="meter"`) {
		t.Errorf("three totals are not known: %s", wordsOf(totals))
	}
	// One disk measured alone, a machine of unknown size, nothing set aside.
	cores, mem, none := 0.0, 0, 0
	o.Nodes[0] = api.PlatformNode{Name: "n1", Online: true, ReportedAt: now, Disks: []api.PlatformDisk{{Name: "data", UsedBytes: 85 * gb, TotalBytes: 100 * gb}},
		CoresSetAside: &cores, MemorySetAsideMB: &mem, NoLimit: &none, NoCPULimit: &none, Containers: &api.ContainerCounts{Restarting: 2}}
	page = partsOf(t, o, boxLinks{}, now)
	wantWords(t, "a disk that couldn't be measured", nodeCell(t, page, "n1", "Docker disk"), "Unknown", "It couldn't be measured")
	wantWords(t, "a disk at 85%", nodeCell(t, page, "n1", "Data disk"), "85%", "Nearly full")
	wantWords(t, "the memory", nodeCell(t, page, "n1", "Memory set aside"), "0 GB of an unknown size")
	wantWords(t, "the containers", nodeCell(t, page, "n1", "Containers"), "0 running", "2 restarting")
	// A report that can't be read isn't one that never came.
	o.Nodes[0] = api.PlatformNode{Name: "n1", Online: true, Unreadable: []string{api.UnreadableReport}}
	wantWords(t, "an unreadable report", nodeCell(t, partsOf(t, o, boxLinks{}, now), "n1", "Data disk"), "Unknown", "Its report can't be read")
}

// Each thing left to do for the encryption is an item of its own, linked to
// the encryption page, its backticks taken out.
func TestEncryptionAttentionItems(t *testing.T) {
	o := api.PlatformOverview{Attention: []api.PlatformAttention{
		{Kind: api.AttentionEncryption, Severity: "warning", Message: "plain text is left: run `sudo sheerglassd scrub`"},
		{Kind: api.AttentionEncryption, Severity: "warning", Message: "a rotation isn't finished"},
	}}
	items := attentionItems(o, boxLinks{}, time.Now())
	if len(items) != 2 || items[0].ID == items[1].ID {
		t.Fatalf("items = %+v", items)
	}
	for _, it := range items {
		if it.Href != "/platform/encryption" || strings.Contains(it.Title, "`") {
			t.Errorf("item = %+v", it)
		}
	}
}

// A node found polling over plain HTTP is an item of the Platform page,
// with the fix, and a warning of its organisations' overview.
func TestPlatformPageNodeOverPlainHTTP(t *testing.T) {
	f := newBox(t, fiveNodes())
	ctx := context.Background()
	id, err := f.st.NodeIDByName(ctx, "west-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SetNodePlainHTTP(ctx, id, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	page := okPage(t, f, "/platform")
	wantWords(t, "the Platform page", page, "west-1 polls over plain HTTP, without a pinned key", "sheerglass join-token --replace west-1")
	if strings.Contains(page, "`") {
		t.Error("the Platform page shows a backtick")
	}
}
