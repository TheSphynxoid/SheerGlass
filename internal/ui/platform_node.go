package ui

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The operator's page of one node: its disks and what takes their space,
// what its containers set aside, and its last image cleanup. It names
// organisations, never their content.

// platformNodePage is /platform/nodes/{node}. To app.js, which asks for it
// once a minute, it answers with the parts that show figures alone.
func (u *UI) platformNodePage(w http.ResponseWriter, r *http.Request, q *request) {
	if !isHTMX(r) {
		u.platformNodeWith(w, r, q, http.StatusOK, nil)
		return
	}
	if d, ok := u.nodeDetail(w, r, q); ok {
		render(w, r, http.StatusOK, pages.PlatformNodeParts(u.nodeProps(q, d)))
	}
}

// nodeDetail reads the node the request names. A name that is no node's is
// answered 404, without the name, and ok is false.
func (u *UI) nodeDetail(w http.ResponseWriter, r *http.Request, q *request) (d api.PlatformNodeDetail, ok bool) {
	d, err := u.svc.PlatformNodeDetail(r.Context(), q.actor, r.PathValue("node"))
	if err != nil {
		if code, _ := api.ErrorStatus(err); code == http.StatusNotFound {
			http.NotFound(w, r)
		} else {
			internalError(w, err)
		}
		return d, false
	}
	return d, true
}

// platformNodeWith renders the node's page with a note or a refusal.
func (u *UI) platformNodeWith(w http.ResponseWriter, r *http.Request, q *request, code int, n *pages.Notice) {
	d, ok := u.nodeDetail(w, r, q)
	if !ok {
		return
	}
	p := u.nodeProps(q, d)
	p.Layout, p.Notice = u.platformShell(r, q, d.Node.Name, "platform-nodes"), n
	render(w, r, code, pages.PlatformNode(p))
}

// nodeProps are what the page and its refresh show of d.
func (u *UI) nodeProps(q *request, d api.PlatformNodeDetail) pages.PlatformNodeProps {
	orgs := make([]pages.OrgOption, 0, len(d.OtherOrgs))
	for _, o := range d.OtherOrgs {
		orgs = append(orgs, pages.OrgOption{Slug: o.Slug, Name: o.Name})
	}
	row := platformNodeRow(d.Node, orgs)
	row.Proved = u.proved(q)
	return pages.PlatformNodeProps{CSRF: q.csrf(), Row: row, Node: nodeView(d, u.now())}
}

// answerOn is the page an action on a node answers with: the node's own when
// the form came from there (from), else the list's. A refusal because there
// is no such node is the list's too.
func (u *UI) answerOn(w http.ResponseWriter, r *http.Request, q *request, list func(code int, n *pages.Notice)) func(code int, n *pages.Notice) {
	if formValue(r, "from") != "node" {
		return list
	}
	return func(code int, n *pages.Notice) {
		if code == http.StatusNotFound {
			list(code, n)
			return
		}
		u.platformNodeWith(w, r, q, code, n)
	}
}

// platformReplaceVerifierKey makes a new verifier key for the node when its
// key can't be read or is gone; the service refuses one that can be read.
// The answer is the node's page.
func (u *UI) platformReplaceVerifierKey(w http.ResponseWriter, r *http.Request, q *request) {
	node := r.PathValue("node")
	res, err := u.svc.ReplaceVerifierKey(r.Context(), q.actor, node)
	done := fmt.Sprintf("Replaced the verifier key of %s (it was %s): %d apps, %d token entries made again.", node, res.Was, res.Apps, res.Entries)
	if res.Left > 0 {
		done += fmt.Sprintf(" %d tokens are not set, or are no token: their entries answer 403 until they are set.", res.Left)
	}
	if res.Was == "" { // a retry of a replacement that committed
		done = res.Notice
	} else if res.Notice != "" {
		done += " " + res.Notice
	}
	u.platformAnswer(w, r, q, err, done, func(code int, n *pages.Notice) {
		if code == http.StatusNotFound {
			u.platformNodesWith(w, r, q, code, n)
			return
		}
		u.platformNodeWith(w, r, q, code, n)
	})
}

// nodeView is d as its page shows it at now.
func nodeView(d api.PlatformNodeDetail, now time.Time) pages.NodeView {
	n := d.Node
	state := nodeState(n, now)
	v := pages.NodeView{Now: now, Name: n.Name, State: state.Status, WaitsForIt: !n.Online, Reported: reported(n, now),
		Facts: nodeFacts(n, now), Space: spaceRows(d, now), Machine: machineFacts(n)}
	if n.DockerSilent {
		w := pages.AttentionItem{Status: components.StatusWarning}
		w.Title, w.Detail = dockerSilentWords(n)
		v.Warning = &w
	}
	docker, data := nodeDisks(n)
	if docker != nil && docker == data {
		v.Disks = []pages.DiskPanel{{Title: "One disk for Docker and the data", DiskView: diskView("Disk", data, n, now)}}
	} else {
		v.Disks = []pages.DiskPanel{{Title: "Data disk", DiskView: diskView("Data disk", data, n, now)},
			{Title: "Docker disk", DiskView: diskView("Docker disk", docker, n, now)}}
	}
	v.Cleanup, v.NoCleanup = cleanupFacts(d, now)
	return v
}

// reported is when the disks' figures were reported, or why that says
// nothing of them.
func reported(n api.PlatformNode, now time.Time) pages.Figure {
	if why := noReportWhy(n); why != "" {
		return pages.Figure{Notes: []string{why}}
	}
	if n.DockerSilent {
		return pages.Figure{Notes: []string{"Docker doesn't answer"}}
	}
	return pages.Figure{When: "Reported", At: n.ReportedAt, Now: now}
}

func nodeFacts(n api.PlatformNode, now time.Time) []pages.Fact {
	seen := pages.Figure{Text: "Never"}
	if !n.LastSeen.IsZero() {
		seen = pages.Figure{At: n.LastSeen, Now: now}
	}
	agent := pages.Figure{Text: n.Agent}
	switch {
	case n.Agent == "":
		agent = unknown("Its agent hasn't said")
	case n.Behind:
		agent.Notes = []string{"Older than the server"}
	}
	cores, memory := "Cores not known", "memory not known"
	if n.Cores != nil {
		cores = count(*n.Cores, "core", "cores")
	}
	if n.MemoryMB != nil {
		memory = memoryGB(*n.MemoryMB) + " GB of memory"
	}
	return []pages.Fact{
		{Label: "Last seen", Figure: seen},
		{Label: "Organisations", Figure: pages.Figure{Text: orgsOf(n)}},
		{Label: "Apps", Figure: pages.Figure{Text: strconv.Itoa(n.Apps)}},
		{Label: "Containers", Figure: containersOf(n)},
		{Label: "Agent", Figure: agent},
		{Label: "Machine", Figure: pages.Figure{Text: cores + ", " + memory}},
	}
}

// notMeasured is why a figure that no agent reports yet isn't known.
const notMeasured = "Agents don't measure it"

func machineFacts(n api.PlatformNode) []pages.Fact {
	memory, cores := memorySetAside(n), coresSetAside(n)
	limits := unknown(noAssignmentWhy)
	if n.NoLimit != nil && n.NoCPULimit != nil {
		memory.Notes = []string{"The containers' limits, not their use"}
		limits = pages.Figure{Text: "No container"}
		if *n.NoLimit+*n.NoCPULimit > 0 {
			limits.Text = fmt.Sprintf("%d for memory, %d for processor", *n.NoLimit, *n.NoCPULimit)
		}
	}
	return []pages.Fact{
		{Label: "Memory set aside", Figure: memory},
		{Label: "Memory in use", Figure: unknown(notMeasured)},
		{Label: "Cores set aside", Figure: cores},
		{Label: "Processor in use", Figure: unknown(notMeasured)},
		{Label: "Without a limit", Figure: limits},
	}
}

// spaceRows are what takes the space on d's disks: each organisation's
// volumes, and what is left over of the disk they are on.
func spaceRows(d api.PlatformNodeDetail, now time.Time) []pages.SpaceRow {
	n := d.Node
	docker, data := nodeDisks(n)
	one := docker != nil && docker == data
	where := "Data"
	if one {
		where = "Shared"
	}
	var rows []pages.SpaceRow
	var volumes int64
	measured := map[string]bool{}
	old := false
	for _, v := range d.Volumes {
		volumes += v.UsedBytes
		measured[v.Org] = true
		r := pages.SpaceRow{What: "Volumes of " + v.Org, Disk: where, Size: size(v.UsedBytes), Old: !n.Online || v.Old(now), At: v.At, Now: now}
		old = old || r.Old
		rows = append(rows, r)
	}
	for _, o := range n.Orgs {
		if !measured[o] {
			rows = append(rows, pages.SpaceRow{What: "Volumes of " + o, Disk: where, Size: "None measured"})
		}
	}

	rest := pages.SpaceRow{What: "Everything else on the data disk", Disk: where, Unknown: true, Now: now}
	if one {
		rest.What = "Everything else, images and build cache included"
	}
	switch {
	case data == nil:
		rest.Note = "How full the disk is isn't known"
	case n.DockerSilent:
		rest.Note = "The disk's figure is old"
	case volumes > data.UsedBytes:
		rest.Note = "The volumes and the disk were measured at different times"
	default:
		rest.Unknown, rest.Size, rest.Note = false, size(data.UsedBytes-volumes), "The rest, not broken down"
		if n.Stale {
			rest.Old, rest.At = true, n.ReportedAt
		} else if old {
			rest.Note = "The rest, by old figures of the volumes"
		}
	}
	rows = append(rows, rest)
	if !one {
		rows = append(rows, pages.SpaceRow{What: "Images and build cache", Disk: "Docker", Unknown: true, Note: notMeasured})
	}
	return rows
}

// cleanupFacts are d's last image cleanup; with none, why.
func cleanupFacts(d api.PlatformNodeDetail, now time.Time) (facts []pages.Fact, none string) {
	c := d.Cleanup
	if c == nil {
		if unreadable(d.Node, api.UnreadableCleanup) {
			return []pages.Fact{{Label: "Result", Figure: unknown("Its record can't be read")}}, ""
		}
		return nil, "No cleanup is known of this node."
	}
	finished := pages.Fact{Label: "Finished", Figure: pages.Figure{At: c.FinishedAt, Now: now}}
	if !c.OK {
		return []pages.Fact{finished, {Label: "Result", Figure: pages.Figure{Status: components.StatusFailed, Notes: []string{"All runs has the reason"}}}}, ""
	}
	return []pages.Fact{finished, {Label: "Freed", Figure: pages.Figure{Text: size(c.FreedBytes)}},
		{Label: "Removed", Figure: pages.Figure{Text: count(c.Removed, "image", "images")}},
		{Label: "Result", Figure: pages.Figure{Status: components.StatusDone}}}, ""
}

// platformNodeRow is n for the list and for the Actions menu, with the
// organisations of orgs it could be granted to.
func platformNodeRow(n api.PlatformNode, orgs []pages.OrgOption) pages.PlatformNodeRow {
	row := pages.PlatformNodeRow{Name: n.Name, Orgs: n.Orgs, Apps: n.Apps, LastSeen: stamp(n.LastSeen, "never")}
	for _, o := range orgs {
		if !slices.Contains(n.Orgs, o.Slug) {
			row.Grantable = append(row.Grantable, o)
		}
	}
	return row
}
