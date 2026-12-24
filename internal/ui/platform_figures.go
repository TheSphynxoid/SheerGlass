package ui

import (
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// What the operator's pages say of the box and its nodes, in words. A figure
// that isn't known is Unknown with the reason, never 0 and never a green
// badge; one that is old says so, gives its age when that is known, and has
// no state of its own.

// size is n bytes as a person reads them: "20 GB", "2.3 TB".
func size(n int64) string { return strings.Replace(volume.Human(n), ".0 ", " ", 1) }

// count is n of one thing or of many: "1 app", "3 apps".
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// decimal is f with one digit after the point, or none: 5.5, 24.
func decimal(f float64) string {
	return strconv.FormatFloat(math.Round(f*10)/10, 'f', -1, 64)
}

// memoryGB is mb of memory in gigabytes, as a machine's memory is counted.
func memoryGB(mb int) string {
	if mb > 0 && mb < 52 {
		return "under 0.1"
	}
	return decimal(float64(mb) / 1024)
}

// span is how long d is, in one unit, rounded down: "3 hours".
func span(d time.Duration) string {
	switch {
	case d < time.Hour:
		return count(int(d/time.Minute), "minute", "minutes")
	case d < 48*time.Hour:
		return count(int(d/time.Hour), "hour", "hours")
	}
	return count(int(d/(24*time.Hour)), "day", "days")
}

// unknown is a figure that isn't known, and why.
func unknown(why string) pages.Figure {
	return pages.Figure{Status: components.StatusUnknown, Notes: []string{why}}
}

func unreadable(n api.PlatformNode, what string) bool { return slices.Contains(n.Unreadable, what) }

// noReportWhy is why nothing that the node reports is known, "" when there
// is a report.
func noReportWhy(n api.PlatformNode) string {
	switch {
	case unreadable(n, api.UnreadableReport):
		return "Its report can't be read"
	case n.ReportedAt.IsZero():
		return "It hasn't reported yet"
	}
	return ""
}

const noAssignmentWhy = "What is assigned to it can't be read"

// nodeDisks are Docker's and the data directory's disk of n, the same one for
// both when they share it; nil for one that isn't known.
func nodeDisks(n api.PlatformNode) (docker, data *api.PlatformDisk) {
	for i := range n.Disks {
		d := &n.Disks[i]
		switch d.Name {
		case "docker":
			docker = d
		case "data":
			data = d
		case "docker+data":
			docker, data = d, d
		}
	}
	return docker, data
}

// diskView is d, a disk of n (nil: not known), with name.
func diskView(name string, d *api.PlatformDisk, n api.PlatformNode, now time.Time) pages.DiskView {
	v := pages.DiskView{Name: name + " of " + n.Name, State: pages.DiskUnknown}
	if d == nil {
		switch v.Why = noReportWhy(n); {
		case v.Why != "":
		case n.DockerSilent:
			v.Why = "Docker doesn't answer"
		case len(n.Disks) == 0:
			v.Why = "Its agent doesn't report it"
		default:
			v.Why = "It couldn't be measured"
		}
		return v
	}
	pct, severity := d.Level()
	v.Pct, v.Now = float64(pct), now
	v.Used, v.Free, v.Total = size(d.UsedBytes), size(max(d.TotalBytes-d.UsedBytes, 0)), size(d.TotalBytes)
	if n.Stale {
		v.State = pages.DiskStale
		if !n.DockerSilent { // else it is from before the report, and nobody knows when
			v.At = n.ReportedAt
		}
		return v
	}
	v.State = pages.DiskFresh
	switch severity {
	case "":
	case "warning":
		v.Level = components.StatusNearlyFull
	default:
		v.Level = components.StatusCritical
	}
	return v
}

// diskViews are n's two disks for the table: the second says when it is the
// first.
func diskViews(n api.PlatformNode, now time.Time) (docker, data pages.DiskView) {
	a, b := nodeDisks(n)
	docker, data = diskView("Docker disk", a, n, now), diskView("Data disk", b, n, now)
	if b != nil && a == b {
		docker.Name, data = "Disk of "+n.Name, pages.DiskView{State: pages.DiskSame}
	}
	return docker, data
}

// nodeState is whether n is online, else when it was seen last.
func nodeState(n api.PlatformNode, now time.Time) pages.Figure {
	if !n.Online {
		f := pages.Figure{Status: components.StatusOffline}
		if n.LastSeen.IsZero() {
			f.Notes = []string{"Never seen"}
		} else {
			f.When, f.At, f.Now = "Seen", n.LastSeen, now
		}
		return f
	}
	f := pages.Figure{Status: components.StatusOnline}
	if n.DockerSilent {
		f.Notes = append(f.Notes, "Docker doesn't answer")
	}
	if n.Behind {
		f.Notes = append(f.Notes, "Older agent: "+n.Agent)
	}
	return f
}

// ofTotal is "24 of 32 GB"; a machine's size its agent couldn't tell is said
// to be unknown.
func ofTotal(part, total, unit string) string {
	if total == "" {
		return strings.TrimSpace(part+" "+unit) + " of an unknown size"
	}
	return strings.TrimSpace(part + " of " + total + " " + unit)
}

func memorySetAside(n api.PlatformNode) pages.Figure {
	if n.MemorySetAsideMB == nil {
		return unknown(noAssignmentWhy)
	}
	total := ""
	if n.MemoryMB != nil {
		total = memoryGB(*n.MemoryMB)
	}
	return pages.Figure{Text: ofTotal(memoryGB(*n.MemorySetAsideMB), total, "GB")}
}

func coresSetAside(n api.PlatformNode) pages.Figure {
	if n.CoresSetAside == nil {
		return unknown(noAssignmentWhy)
	}
	f := pages.Figure{Text: ofTotal(decimal(*n.CoresSetAside), "", "cores")}
	if n.Cores != nil {
		f.Text = ofTotal(decimal(*n.CoresSetAside), strconv.Itoa(*n.Cores), "")
	}
	return f
}

// containersOf counts n's containers: those that don't run are named, too.
func containersOf(n api.PlatformNode) pages.Figure {
	c := n.Containers
	if c == nil {
		why := noReportWhy(n)
		switch {
		case !n.Online:
			why = "The node is offline"
		case why != "":
		case n.DockerSilent:
			why = "Docker doesn't answer"
		case n.Stale:
			why = "Its last report is too old"
		default:
			why = noAssignmentWhy
		}
		return unknown(why)
	}
	return pages.Figure{Text: strconv.Itoa(c.Running) + " running", Notes: notRunning(c.Restarting, c.Failed)}
}

// notRunning says how many containers restart and how many failed; nothing
// for none.
func notRunning(restarting, failed int) []string {
	var out []string
	if failed > 0 {
		out = append(out, strconv.Itoa(failed)+" failed")
	}
	if restarting > 0 {
		out = append(out, strconv.Itoa(restarting)+" restarting")
	}
	return out
}

func orgsOf(n api.PlatformNode) string {
	if len(n.Orgs) == 0 {
		return "None"
	}
	return strings.Join(n.Orgs, ", ")
}

// boxLinks are the pages of the box's own organisation that the session may
// open; "" for one it can't.
type boxLinks struct{ Backups, Certificate, Updates, AddNode string }

// boxLinks are the links of q's session.
func (u *UI) boxLinks(q *request) boxLinks {
	var b boxLinks
	o, ok := u.orgReads(q.actor)
	if !ok || q.actor.Org == "" {
		return b // on apps alone, or of no organisation
	}
	b.AddNode = "/nodes"
	if o.isDefault() {
		b.Backups = "/backups"
		if q.actor.Holds(authz.SettingsRead) {
			b.Certificate, b.Updates = "/settings/public", "/settings/updates"
		}
	}
	return b
}

// platformFigures is o as the Platform page shows it at now.
func platformFigures(o api.PlatformOverview, links boxLinks, now time.Time) pages.PlatformFigures {
	p := pages.PlatformFigures{Now: now, Attention: attentionItems(o, links, now), AddNode: links.AddNode,
		Totals: platformTotals(o), Self: selfFacts(o, links, now), Quiet: "Nothing that SheerGlass knows of needs attention."}
	if k := o.Totals.Nodes - o.Totals.NodesCounted; k > 0 {
		p.Quiet += " How full the disks of " + count(k, "node", "nodes") + " are is not known."
	}
	for _, n := range o.Nodes {
		row := pages.NodeFigures{Name: n.Name, State: nodeState(n, now), Memory: memorySetAside(n), Cores: coresSetAside(n),
			Containers: containersOf(n), Orgs: orgsOf(n)}
		row.Docker, row.Data = diskViews(n, now)
		p.Nodes = append(p.Nodes, row)
	}
	p.Counts = []pages.CountLink{
		{ID: "count-orgs", Text: count(o.Orgs, "organisation", "organisations"), Href: "/platform/orgs"},
		{ID: "count-accounts", Text: count(o.Accounts, "account", "accounts"), Href: "/platform/accounts"},
		{ID: "count-invites", Text: count(o.PendingInvites, "pending invite", "pending invites"), Href: "/platform/accounts"},
	}
	return p
}

// counted says how many of all nodes a total is of.
func counted(n, all int) string {
	return fmt.Sprintf("%d of %s counted", n, count(all, "node", "nodes"))
}

// platformTotals are the sums over the nodes, each with the number of nodes
// it is of.
func platformTotals(o api.PlatformOverview) []pages.Total {
	t := o.Totals
	nodes := pages.Total{Label: "Nodes", Value: strconv.Itoa(t.NodesOnline), Unit: "of " + strconv.Itoa(t.Nodes) + " online"}
	shared, running, restarting, failed, known := 0, 0, 0, 0, 0
	for _, n := range o.Nodes {
		if len(n.Orgs) > 1 {
			shared++
		}
		if c := n.Containers; c != nil {
			known++
			running, restarting, failed = running+c.Running, restarting+c.Restarting, failed+c.Failed
		}
	}
	if shared > 0 {
		nodes.Notes = []string{strconv.Itoa(shared) + " shared between organisations"}
	}

	disk := pages.Total{Label: "Disk free", Unknown: true, Notes: []string{"No node has fresh figures of its disks"}}
	if d := t.Disks; d != nil && d.TotalBytes > 0 {
		pct := math.Floor(float64(d.UsedBytes) * 100 / float64(d.TotalBytes))
		disk = pages.Total{Label: disk.Label, Value: size(d.FreeBytes), Unit: "of " + size(d.TotalBytes),
			Meter: &pages.MeterView{Name: "Disks of all nodes counted", Says: decimal(pct) + "% used", Pct: pct},
			Notes: []string{counted(t.NodesCounted, t.Nodes)}}
	}

	memory := pages.Total{Label: "Memory set aside", Unknown: true, Notes: []string{"It isn't known of any node"}}
	if m := t.Memory; m != nil && m.MemoryMB > 0 {
		pct := math.Floor(float64(m.MemorySetAsideMB) * 100 / float64(m.MemoryMB))
		memory = pages.Total{Label: memory.Label, Value: memoryGB(m.MemorySetAsideMB) + " GB", Unit: "of " + memoryGB(m.MemoryMB) + " GB",
			Meter: &pages.MeterView{Name: "Memory of all nodes counted", Says: decimal(pct) + "% set aside", Pct: pct},
			Notes: []string{"The containers' limits, not their use"}}
		if m.NoLimit > 0 {
			memory.Notes = append(memory.Notes, count(m.NoLimit, "container", "containers")+" without a memory limit")
		}
		if m.NodesCounted < t.Nodes {
			memory.Notes = append(memory.Notes, counted(m.NodesCounted, t.Nodes))
		}
	}

	containers := pages.Total{Label: "Containers", Unknown: true, Notes: []string{"No node has fresh figures of its containers"}}
	if known > 0 {
		containers = pages.Total{Label: containers.Label, Value: strconv.Itoa(running), Unit: "running",
			Notes: append(notRunning(restarting, failed), counted(known, t.Nodes))}
	}
	return []pages.Total{nodes, disk, memory, containers}
}

// attentionItems words o's attention list, in its order. The kind and the
// severity are the overview's, which are the notifications'.
func attentionItems(o api.PlatformOverview, links boxLinks, now time.Time) []pages.AttentionItem {
	nodes := map[string]api.PlatformNode{}
	for _, n := range o.Nodes {
		nodes[n.Name] = n
	}
	seen := map[string]int{} // how many items of a node, kind and severity came before
	var out []pages.AttentionItem
	for _, a := range o.Attention {
		it := pages.AttentionItem{Status: pages.SeverityStatus(a.Severity), Title: a.Message}
		key := a.Kind + "-" + a.Node
		n, isNode := nodes[a.Node]
		if a.Node != "" {
			it.Href, it.Action = "/platform/nodes/"+url.PathEscape(a.Node), "Open "+a.Node
		}
		switch a.Kind {
		case api.AttentionDisk:
			k := seen[key+a.Severity]
			seen[key+a.Severity]++
			if d, ok := diskOfLevel(n, a.Severity, k); isNode && ok {
				pct, _ := d.Level()
				it.Title = fmt.Sprintf("%s: the %s is %d%% full", n.Name, diskWord(d), pct)
				it.Detail = fmt.Sprintf("%s free of %s. %s", size(max(d.TotalBytes-d.UsedBytes, 0)), size(d.TotalBytes), appsThere(n)+".")
				key += "-" + d.Name
			} else {
				key += "-" + a.Severity + strconv.Itoa(k)
			}
		case api.AttentionNode:
			switch {
			case !isNode:
			case n.DockerSilent:
				it.Title, it.Detail = dockerSilentWords(n)
			case !n.Online && !n.LastSeen.IsZero():
				it.Title = n.Name + " has not been heard from for " + span(now.Sub(n.LastSeen))
				it.Detail = appsThere(n) + ", and their state is not known."
				if n.Apps == 0 {
					it.Detail = appsThere(n) + "."
				}
			}
		case api.AttentionSelfBackup:
			it.Title, it.Detail = selfBackupWords(o.SelfBackup, now)
			if links.Backups != "" {
				it.Href, it.Action = links.Backups, "Open backups"
			}
		case api.AttentionCertificate:
			it.Title, it.Detail = certificateWords(o.Certificate, now)
			if links.Certificate != "" {
				it.Href, it.Action = links.Certificate, "Open settings"
			}
		case api.AttentionVersion:
			if isNode {
				it.Title, it.Detail = n.Name+" runs an older agent: "+n.Agent, "The server runs "+o.Release.Running+"."
				if len(n.Disks) == 0 && noReportWhy(n) == "" {
					it.Detail += " It doesn't report its disks."
				}
			}
		case api.AttentionInsecure:
			if isNode {
				it.Title = n.Name + " polls over plain HTTP, without a pinned key"
				it.Detail = "Its token and what it is sent cross the network in the clear. Re-join it with a join token from v0.20.0 or later, " +
					"which carries the server's pin: sheerglass join-token --replace " + n.Name + ", then sheerglass-agent join --token <token> on the node."
			}
		case api.AttentionCleanup:
			if isNode {
				it.Title, it.Detail = n.Name+": the last image cleanup failed", "Until one succeeds, unused images stay on its Docker disk."
			}
			it.Href, it.Action = "/platform/cleanup", "Open cleanup"
		case api.AttentionEncryption:
			it.Title = noBackticks(a.Message)
			it.Href, it.Action = "/platform/encryption", "Open encryption"
			n := seen[key]
			seen[key]++
			key += "-" + strconv.Itoa(n)
		case api.AttentionSettings:
			// One for each setting stored loosely: the message names it.
			n := seen[key]
			seen[key]++
			key += "-" + strconv.Itoa(n)
		case api.AttentionAuthenticator:
			k := len(o.NoAuthenticator)
			it.Title = count(k, "account has", "accounts have") + " no authenticator"
			it.Detail = someOf(o.NoAuthenticator) + ". The public hostname stays off until every owner, admin and operator has one."
			it.Href, it.Action = "/platform/accounts", "Open accounts"
		}
		it.ID = "attention-" + key
		out = append(out, it)
	}
	return out
}

// dockerSilentWords says that Docker doesn't answer on n, and how full its
// fullest disk was when that may be the cause.
func dockerSilentWords(n api.PlatformNode) (title, detail string) {
	detail = "Its disks and containers can't be read until it does."
	if d, ok := fullest(n); ok {
		if pct, sev := d.Level(); sev != "" {
			detail += fmt.Sprintf(" The %s was %d%% full when last read, which may be the cause.", diskWord(d), pct)
		}
	}
	return n.Name + ": Docker doesn't answer", detail
}

// diskOfLevel is the k-th of n's disks whose level is severity: which disk
// the k-th such item is about.
func diskOfLevel(n api.PlatformNode, severity string, k int) (api.PlatformDisk, bool) {
	for _, d := range n.Disks {
		if _, s := d.Level(); s == severity {
			if k == 0 {
				return d, true
			}
			k--
		}
	}
	return api.PlatformDisk{}, false
}

// fullest is the fullest of n's disks.
func fullest(n api.PlatformNode) (api.PlatformDisk, bool) {
	if len(n.Disks) == 0 {
		return api.PlatformDisk{}, false
	}
	return slices.MaxFunc(n.Disks, func(a, b api.PlatformDisk) int {
		x, _ := a.Level()
		y, _ := b.Level()
		return x - y
	}), true
}

func diskWord(d api.PlatformDisk) string {
	switch d.Name {
	case "docker":
		return "Docker disk"
	case "data":
		return "data disk"
	}
	return "disk"
}

func appsThere(n api.PlatformNode) string {
	switch n.Apps {
	case 0:
		return "No app is there"
	case 1:
		return "1 app is there"
	}
	return strconv.Itoa(n.Apps) + " apps are there"
}

// someOf names the first few of names, and how many more there are.
func someOf(names []string) string {
	const few = 5
	if len(names) <= few {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:few], ", ") + " and " + strconv.Itoa(len(names)-few) + " more"
}

// selfBackupWords is what is wrong with the backup of SheerGlass's own state.
func selfBackupWords(b api.PlatformSelfBackup, now time.Time) (title, detail string) {
	last := "None has succeeded yet."
	if !b.LastOK.IsZero() {
		last = "The last good one is " + span(now.Sub(b.LastOK)) + " old."
	}
	switch b.State {
	case backup.SelfNone:
		return "SheerGlass's own state is not backed up off-box", "If this machine is lost, so are the settings, the secrets and the list of apps."
	case backup.SelfNever:
		return "The backup of SheerGlass's own state has not run yet", "It goes to " + b.Target + " once it runs."
	case backup.SelfFailed:
		return "The last backup of SheerGlass's own state failed", last
	case backup.SelfStale:
		return "The backup of SheerGlass's own state is overdue", last
	}
	return "It isn't known whether SheerGlass's own state is backed up off-box", ""
}

// expiry is when a certificate expires, as from now: "expires in 9 days".
func expiry(t, now time.Time) string {
	switch d := t.Sub(now); {
	case d <= 0:
		return "expired " + span(-d) + " ago"
	default:
		return "expires in " + span(d)
	}
}

func day(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// certificateWords is what is wrong with the public entry's certificate.
func certificateWords(c api.PlatformCertificate, now time.Time) (title, detail string) {
	const what = "The public entry's certificate "
	if c.State == api.CertExpiring {
		title = what + expiry(c.Expires, now)
		detail = "On " + day(c.Expires) + ". It renews by itself, normally weeks before."
		if c.LastTryFailed {
			detail += " The last try to read it failed, so this may have changed."
		}
		return title, detail
	}
	title = what + "could not be read"
	if c.Expires.IsZero() {
		return title, "When it expires is not known."
	}
	return title, "When last read, it was to expire on " + day(c.Expires) + "."
}

// selfFacts are what is known of SheerGlass itself.
func selfFacts(o api.PlatformOverview, links boxLinks, now time.Time) []pages.Fact {
	return []pages.Fact{selfBackupFact(o.SelfBackup, links, now), certificateFact(o.Certificate, links, now),
		serverFact(o.Release, links, now), agentsFact(o), authenticatorsFact(o.NoAuthenticator)}
}

func selfBackupFact(b api.PlatformSelfBackup, links boxLinks, now time.Time) pages.Fact {
	f := pages.Fact{Label: "Own backup", Figure: pages.Figure{Status: selfStatus(b.State)}, ID: "self-backup"}
	if links.Backups != "" {
		f.Href, f.Action = links.Backups, "Backups"
	}
	switch {
	case f.Status == components.StatusUnknown:
		f.Notes = []string{"It can't be told"}
	case b.State == backup.SelfNone:
	case b.LastOK.IsZero():
		f.Notes = []string{"To " + b.Target, "None has succeeded yet"}
	default:
		f.Notes = []string{"To " + b.Target}
		f.When, f.At, f.Now = "Last good one", b.LastOK, now
	}
	return f
}

func certificateFact(c api.PlatformCertificate, links boxLinks, now time.Time) pages.Fact {
	f := pages.Fact{Label: "Certificate", ID: "self-certificate"}
	if links.Certificate != "" {
		f.Href, f.Action = links.Certificate, "Public entry"
	}
	f.Now = now
	// read is when the date shown was read: an older one says so itself.
	read := func() {
		if c.LastTryFailed {
			f.Notes = append(f.Notes, "The last try to read it failed")
			f.When, f.At = "The date is old: read", c.ReadAt
			return
		}
		f.When, f.At = "Read", c.ReadAt
	}
	switch c.State {
	case api.CertOK:
		f.Status, f.Text = components.StatusValid, "until "+day(c.Expires)
		read()
	case api.CertExpiring:
		f.Status = components.StatusExpiresSoon
		if !c.Expires.After(now) {
			f.Status = components.StatusExpired
		}
		f.Text = day(c.Expires)
		read()
	case api.CertUnreadable:
		f.Status = components.StatusUnknown
		if c.Expires.IsZero() {
			f.Notes = []string{"It could not be read"}
			f.When, f.At = "Tried", c.CheckedAt
			break
		}
		f.Text = "was to expire " + day(c.Expires)
		read()
	case api.CertCloudflare:
		f.Text = "Cloudflare's"
		f.Notes = []string{"The public entry is a tunnel"}
	case api.CertOff:
		f.Status = components.StatusOff
		f.Notes = []string{"There is no public entry"}
	default:
		f.Status, f.Notes = components.StatusUnknown, []string{"Not checked yet"}
	}
	return f
}

// releaseCheckOld is how old the last check for releases may be for the
// newest one it found to count as the newest still. The box looks at least
// once a day.
const releaseCheckOld = 48 * time.Hour

// serverFact is the running release beside the newest one that the box saw,
// with the time of that check, as the Updates page gives it.
func serverFact(r api.PlatformRelease, links boxLinks, now time.Time) pages.Fact {
	f := pages.Fact{Label: "Server", Figure: pages.Figure{Text: r.Running}, ID: "self-server"}
	if r.Newest != "" {
		f.When, f.At, f.Now = "Checked", r.CheckedAt, now
	}
	if r.Running == "" {
		f.Text = "Its version is not known"
	}
	switch {
	case r.Available != "":
		f.Status = components.StatusUpdateAvailable
		f.Text = "runs " + r.Running
		f.Notes = []string{r.Available + " is out"}
		if r.Patch != "" {
			f.Notes = append(f.Notes, "So is the patch "+r.Patch)
		}
		if links.Updates != "" {
			f.Href, f.Action = links.Updates, "Updates"
		} else {
			f.Notes = append(f.Notes, "Upgrade on the box: sheerglass upgrade")
		}
	case r.Newest == "":
		f.Notes = []string{"The newest release is not known", "Not checked yet"}
	case r.Newest == r.Running && now.Sub(r.CheckedAt) > releaseCheckOld:
		f.Status = components.StatusUnknown
		f.Notes = []string{"It was the newest when last checked"}
	case r.Newest == r.Running:
		f.Status = components.StatusNewest
	default:
		f.Notes = []string{"The newest release is " + r.Newest}
	}
	return f
}

// agentsFact is how many of the online nodes' agents run the server's
// version.
func agentsFact(o api.PlatformOverview) pages.Fact {
	f := pages.Fact{Label: "Agents"}
	online, same, older, untold := 0, 0, 0, 0
	for _, n := range o.Nodes {
		if !n.Online {
			continue
		}
		online++
		switch {
		case n.Agent == "":
			untold++
		case n.Agent == o.Release.Running:
			same++
		case n.Behind:
			older++
		}
	}
	if online == 0 {
		f.Text = "No node is online"
		return f
	}
	f.Text = fmt.Sprintf("%d of %s the server's version", same, count(online, "online agent runs", "online agents run"))
	if older > 0 {
		f.Notes = append(f.Notes, count(older, "is older", "are older"))
	}
	if untold > 0 {
		f.Notes = append(f.Notes, "The version of "+strconv.Itoa(untold)+" is not known")
	}
	return f
}

func authenticatorsFact(missing []string) pages.Fact {
	f := pages.Fact{Label: "Authenticators", ID: "self-authenticators"}
	switch {
	case missing == nil:
		f.Figure = unknown("It can't be told who has none")
	case len(missing) == 0:
		f.Status, f.Notes = components.StatusConfirmed, []string{"Every owner, admin and operator has one"}
	default:
		f.Status, f.Notes = components.StatusNotConfirmed, []string{someOf(missing)}
		f.Href, f.Action = "/platform/accounts", "Accounts"
	}
	return f
}
