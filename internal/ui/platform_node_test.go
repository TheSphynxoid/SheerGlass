package ui

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// spaceRow is the row of the node page's table of what takes the space.
func spaceRow(t *testing.T, page, what string) string {
	t.Helper()
	return between(t, between(t, page, `id="node-space"`, "</section>"), "<b>"+what+"</b>", "</tr>")
}

// A node's page shows its disks, what each organisation's volumes take and
// what is left over; what nobody measures is Unknown, not 0.
func TestPlatformNodePage(t *testing.T) {
	f := newBox(t, fiveNodes())
	cleanedUp(t, f, "north-2", true, 50*time.Hour)
	page := okPage(t, f, "/platform/nodes/north-2")
	if !regexp.MustCompile(`<a [^>]*href="/platform/nodes"[^>]*class="link"|<a [^>]*class="link"[^>]*href="/platform/nodes"`).MatchString(page) {
		t.Error("no link back to the nodes")
	}
	wantWords(t, "the page", page, "north-2", "Online", "Read just now")
	for label, words := range map[string][]string{"Last seen": {"just now"}, "Organisations": {"bluebird, northwind"}, "Apps": {"11"}, "Containers": {"11 running"},
		"Agent": {"v0.18.0"}, "Machine": {"8 cores, 32 GB of memory"}, "Memory set aside": {"24 of 32 GB"}, "Cores set aside": {"5.5 of 8"},
		"Memory in use": {"Unknown", "Agents don't measure it"}, "Processor in use": {"Unknown", "Agents don't measure it"}, "Without a limit": {"1 for memory, 1 for processor"},
		"Result": {"Done"}, "Finished": {"2 days ago"}, "Freed": {"3.1 GB"}, "Removed": {"1 image"}} {
		wantWords(t, label, factOf(t, page, label), words...)
	}
	disks := between(t, page, `id="node-disks"`, "</section>")
	wantWords(t, "the disks", disks, "Reported just now", "Data disk", "96% full", "Critical", "480 GB used, 20 GB free, 500 GB in all", "Docker disk", "71% full", "71 GB used, 29 GB free, 100 GB in all")
	if strings.Count(disks, `role="meter"`) != 2 {
		t.Error("two disks don't have two bars")
	}
	for what, words := range map[string][]string{"Volumes of northwind": {"Data", "310 GB", "just now"}, "Volumes of bluebird": {"Data", "82 GB"},
		"Everything else on the data disk": {"Data", "88 GB", "The rest"}, "Images and build cache": {"Docker", "Unknown", "Agents don't measure it"}} {
		wantWords(t, what, spaceRow(t, page, what), words...)
	}
	for _, name := range tellingNames {
		if strings.Contains(page, name) {
			t.Errorf("the page names an organisation's content: %s", name)
		}
	}
	// No organisation's volumes are left out without a word.
	wantWords(t, "west-1", spaceRow(t, okPage(t, f, "/platform/nodes/west-1"), "Volumes of bluebird"), "None measured")
}

// The volumes and the disk are measured at different times. When the volumes
// add up to more than the disk's use, the rest isn't known, and never less
// than nothing.
func TestPlatformNodeRestUnknown(t *testing.T) {
	n := fiveNodes()[4]
	n.volumes = map[string]int64{"northwind": 470 * gb, "bluebird": 20 * gb}
	silent := fiveNodes()[1]
	silent.dockerSilent = true
	f := newBox(t, []boxNode{n, silent, fiveNodes()[2]})
	rest := spaceRow(t, okPage(t, f, "/platform/nodes/north-2"), "Everything else on the data disk")
	wantWords(t, "the rest", rest, "Unknown", "measured at different times")
	if strings.Contains(wordsOf(rest), "-10") || strings.Contains(wordsOf(rest), " GB") {
		t.Errorf("the rest has a size: %s", wordsOf(rest))
	}
	// Nor from a disk's figure of unknown age, or without one.
	page := okPage(t, f, "/platform/nodes/south-1")
	wantWords(t, "the rest, with Docker silent", spaceRow(t, page, "Everything else on the data disk"), "Unknown", "The disk's figure is old")
	wantWords(t, "the disks, with Docker silent", between(t, page, `id="node-disks"`, "</section>"), "Old, age not known", "Docker doesn't answer")
	if strings.Contains(between(t, page, `id="node-disks"`, "</section>"), "Reported") {
		t.Error("the report's time is given as the age of disks from before it")
	}
	wantWords(t, "the rest, without a disk", spaceRow(t, okPage(t, f, "/platform/nodes/west-1"), "Everything else on the data disk"), "Unknown", "How full the disk is isn't known")
}

// An online node whose volumes were measured long ago has old figures of
// them, and the rest says what it was worked out from.
func TestPlatformNodeOldVolumes(t *testing.T) {
	f := newBox(t, fiveNodes()[1:2])
	if _, err := store.Unscoped(f.st, "test: older figures").ExecContext(context.Background(),
		`UPDATE volume_usage SET at=? WHERE used_bytes=?`, f.clock.Now().Add(-130*time.Minute).UnixNano(), 400*gb); err != nil {
		t.Fatal(err)
	}
	page := okPage(t, f, "/platform/nodes/south-1")
	wantWords(t, "the old volumes", spaceRow(t, page, "Volumes of atlas"), "400 GB", "Old: 2 h ago")
	if fresh := wordsOf(spaceRow(t, page, "Volumes of northwind")); strings.Contains(fresh, "Old") {
		t.Errorf("fresh volumes are called old: %s", fresh)
	}
	wantWords(t, "the rest", spaceRow(t, page, "Everything else on the data disk"), "60 GB", "by old figures of the volumes")
}

// One filesystem for both is one bar, and what is left over holds the
// images too.
func TestPlatformNodePageOneDisk(t *testing.T) {
	f := newBox(t, fiveNodes()[:1])
	page := okPage(t, f, "/platform/nodes/north-1")
	disks := between(t, page, `id="node-disks"`, "</section>")
	wantWords(t, "the disk", disks, "One disk for Docker and the data", "41% full")
	if strings.Count(disks, `role="meter"`) != 1 {
		t.Error("one disk has more than one bar")
	}
	wantWords(t, "the rest", spaceRow(t, page, "Everything else, images and build cache included"), "85 GB")
	if strings.Contains(page, "<b>Images and build cache</b>") {
		t.Error("the images have a row beside the rest that holds them")
	}
}

// Of a node that is away every figure says that it is old and how old, and
// a cleanup asked for says when it will run.
func TestPlatformNodeOffline(t *testing.T) {
	f := newBox(t, fiveNodes())
	page := okPage(t, f, "/platform/nodes/east-1")
	wantWords(t, "the page", page, "Offline", "Clean up images now", "It runs when the node is back.")
	wantWords(t, "the containers", factOf(t, page, "Containers"), "Unknown", "offline")
	wantWords(t, "last seen", factOf(t, page, "Last seen"), "3 h ago")
	disks := between(t, page, `id="node-disks"`, "</section>")
	if strings.Count(wordsOf(disks), "Old: 3 h ago") != 2 || strings.Contains(disks, "badge-") {
		t.Errorf("the disks don't say that they are old: %s", wordsOf(disks))
	}
	for _, what := range []string{"Volumes of northwind", "Everything else on the data disk"} {
		wantWords(t, what, spaceRow(t, page, what), "Old: 3 h ago")
	}
	if strings.Contains(okPage(t, f, "/platform/nodes/north-2"), "It runs when the node is back.") {
		t.Error("an online node's cleanup waits for it to be back")
	}
	if none := between(t, page, `id="node-cleanup"`, "</section>"); !strings.Contains(none, "No cleanup is known of this node.") {
		t.Errorf("without a cleanup: %s", wordsOf(none))
	}
	cleanedUp(t, f, "east-1", false, 30*time.Hour)
	wantWords(t, "a failed cleanup", factOf(t, okPage(t, f, "/platform/nodes/east-1"), "Result"), "Failed")
}

// A name that is no node's is a 404 that repeats nothing of it, as is the
// page for who is no operator.
func TestPlatformNodeUnknown(t *testing.T) {
	f := newBox(t, fiveNodes()[:1])
	for _, name := range []string{"nope", "a%2Fb", "%3Cb%3Ewild%3C%2Fb%3E", "..%2Fnorth-1"} {
		for _, hdr := range []map[string]string{nil, {"HX-Request": "true"}} {
			res := f.get(t, f.client, "/platform/nodes/"+name, hdr)
			if b := body(t, res); res.StatusCode != http.StatusNotFound || strings.Contains(b, "wild") {
				t.Errorf("%s: %d %.200s", name, res.StatusCode, b)
			}
		}
	}
	vera := f.account(t, "vera", api.RoleOwner)
	if res := f.get(t, f.signInAs(t, vera), "/platform/nodes/north-1", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("an owner who is no operator: %d", res.StatusCode)
	}
}

// What an offline node said is old, however short it is away.
func TestPlatformNodeJustOffline(t *testing.T) {
	n := fiveNodes()[4]
	n.away = 5 * time.Minute
	f := newBox(t, []boxNode{n})
	wantWords(t, "the volumes", spaceRow(t, okPage(t, f, "/platform/nodes/north-2"), "Volumes of northwind"), "Old:", "min ago")
}

// Where Docker doesn't answer, the node's own page says so first, in the
// words of the Platform page.
func TestPlatformNodeSilentDocker(t *testing.T) {
	n := fiveNodes()[4]
	n.dockerSilent = true
	f := newBox(t, []boxNode{n, fiveNodes()[0]})
	page := okPage(t, f, "/platform/nodes/north-2")
	says := "north-2: Docker doesn't answer Its disks and containers can't be read until it does. The data disk was 96% full when last read, which may be the cause."
	wantWords(t, "the warning", between(t, page, `id="node-warning"`, "</section>"), "Warning "+says)
	wantWords(t, "the Platform page", between(t, okPage(t, f, "/platform"), `id="platform-attention"`, "</section>"), says)
	if strings.Index(page, `id="node-warning"`) > strings.Index(page, "<h1") {
		t.Error("the warning isn't at the top")
	}
	if strings.Contains(okPage(t, f, "/platform/nodes/north-1"), "Docker doesn't answer") {
		t.Error("a node whose Docker answers has the warning")
	}
}

// Opening a node's page is one read in the platform log. The menu and the
// facts come from it together, also in the refresh.
func TestPlatformNodeOneRead(t *testing.T) {
	f := newBox(t, fiveNodes()[:2])
	before := len(f.platformEntries(t, ""))
	page := okPage(t, f, "/platform/nodes/north-1")
	if es := f.platformEntries(t, "")[before:]; len(es) != 1 || es[0].Action != "platform.node" {
		t.Errorf("opening the page wrote %+v, want one platform.node", es)
	}
	const grant = `<option value="atlas">Atlas (atlas)</option>`
	if !strings.Contains(page, grant) {
		t.Fatal("no grant to atlas is offered")
	}
	ctx := context.Background()
	id, err := f.st.NodeIDByName(ctx, "north-1")
	if err != nil {
		t.Fatal(err)
	}
	orgs, err := f.st.Orgs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range orgs {
		if o.Slug == "atlas" {
			if err := f.st.GrantNode(ctx, id, o.ID, "test", f.clock.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	part := body(t, f.get(t, f.client, "/platform/nodes/north-1", map[string]string{"HX-Request": "true"}))
	wantWords(t, "the facts", factOf(t, part, "Organisations"), "atlas, northwind")
	if menu := between(t, part, `id="node-menu"`, `id="node-facts"`); strings.Contains(menu, grant) || !strings.Contains(menu, `<option value="atlas">atlas</option>`) {
		t.Error("the menu doesn't follow the facts")
	}
}

// The minute's refresh is no use of the session: an operator's page left open
// is signed out 12 hours after the person did something last.
func TestPlatformRefreshLetsTheSessionEnd(t *testing.T) {
	for _, path := range []string{"/platform", "/platform/nodes/north-1"} {
		t.Run(path, func(t *testing.T) {
			f := newBox(t, fiveNodes()[:1])
			start := f.now
			okPage(t, f, path)
			hx := map[string]string{"HX-Request": "true"}
			for h := 1; h <= 11; h++ {
				f.now = start.Add(time.Duration(h) * time.Hour)
				if res := f.get(t, f.client, path, hx); res.StatusCode != http.StatusOK {
					t.Fatalf("the refresh after %d h: %d", h, res.StatusCode)
				}
			}
			f.now = start.Add(13 * time.Hour)
			if res := f.get(t, f.client, path, hx); res.StatusCode != http.StatusUnauthorized {
				t.Errorf("the refresh after 13 h: %d, want 401", res.StatusCode)
			}
			// Opening the page is a use.
			f.signIn(t)
			start = f.now
			f.now = start.Add(11 * time.Hour)
			okPage(t, f, path)
			f.now = start.Add(22 * time.Hour)
			okPage(t, f, path)
		})
	}
}

// What the page changes goes to the routes of the lists, and is answered
// with the node's page again.
func TestPlatformNodeWrites(t *testing.T) {
	f := newBox(t, fiveNodes()[:2])
	page := okPage(t, f, "/platform/nodes/north-1")
	for _, want := range []string{`action="/platform/cleanup/north-1"`, `action="/platform/nodes/north-1/grant"`, `action="/platform/nodes/north-1/revoke"`,
		`<option value="atlas">`, `<option value="northwind">`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	ctx := context.Background()
	id, err := f.st.NodeIDByName(ctx, "north-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SetNodeRenames(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path string
		form url.Values
		code int
		says string
	}{
		{"/platform/cleanup/north-1", url.Values{}, 200, "Asked north-1 to clean up now"},
		{"/platform/nodes/north-1/grant", url.Values{"org": {"atlas"}}, 200, "Granted north-1 to atlas."},
		{"/platform/nodes/north-1/revoke", url.Values{"org": {"atlas"}}, 400, "Tick the confirmation"},
		{"/platform/nodes/north-1/revoke", url.Values{"org": {"atlas"}, "confirm": {"yes"}}, 200, "Revoked north-1 from atlas."},
	} {
		c.form.Set("from", "node")
		res := f.post(t, c.path, c.form)
		b := body(t, res)
		if res.StatusCode != c.code || !strings.Contains(b, c.says) || !strings.Contains(b, `id="node-disks"`) {
			t.Errorf("%s %v: %d, says it: %v, on the node's page: %v", c.path, c.form, res.StatusCode, strings.Contains(b, c.says), strings.Contains(b, `id="node-disks"`))
		}
	}
	if pending, err := f.st.PendingCleanupRequests(ctx, id); err != nil || len(pending) != 1 {
		t.Errorf("cleanup requests: %v %v", pending, err)
	}
	// A node that isn't there any more has no page to answer with.
	if res := f.post(t, "/platform/cleanup/gone", url.Values{"from": {"node"}}); res.StatusCode != http.StatusNotFound || !strings.Contains(body(t, res), "Refused") {
		t.Errorf("a cleanup of no node: %d", res.StatusCode)
	}
	if page := okPage(t, f, "/platform/nodes"); !strings.Contains(page, `href="/platform/nodes/north-1"`) {
		t.Error("the list of nodes doesn't link to their pages")
	}
}

// The minute's refresh of a node's page gets its figures alone, and writes
// nothing to the platform log that the first view didn't.
func TestPlatformNodeRefresh(t *testing.T) {
	f := newBox(t, fiveNodes())
	page := okPage(t, f, "/platform/nodes/north-2")
	before := len(f.platformEntries(t, ""))
	part := body(t, f.get(t, f.client, "/platform/nodes/north-2", map[string]string{"HX-Request": "true"}))
	ids := func(html string) (out []string) {
		for _, m := range regexp.MustCompile(`id="([^"]+)"[^>]* data-part`).FindAllStringSubmatch(html, -1) {
			out = append(out, m[1])
		}
		slices.Sort(out)
		return out
	}
	if got, want := ids(part), ids(page); len(want) < 4 || !slices.Equal(got, want) {
		t.Errorf("the refresh has the parts %q, the page %q", got, want)
	}
	if !strings.Contains(page, `data-refresh="/platform/nodes/north-2"`) || strings.Contains(part, "<html") || strings.Contains(part, "<nav") {
		t.Error("the refresh isn't the figures alone")
	}
	if got := len(f.platformEntries(t, "")); got != before {
		t.Errorf("a refresh wrote %d entries", got-before)
	}
	checkStableIDs(t, "a node's figures", part, body(t, f.get(t, f.client, "/platform/nodes/north-2", map[string]string{"HX-Request": "true"})))
}
