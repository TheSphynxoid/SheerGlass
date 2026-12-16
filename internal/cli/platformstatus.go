package cli

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
)

// What an operator reads of the box and its nodes. A figure that isn't
// known is the word "unknown", never 0, and a stale one has its age. The
// output keeps to 80 columns and has no colour.

const platformStatusUsage = "platform status [--json]"

// outputWidth is the widest line of these commands.
const outputWidth = 80

// unknownWord stands for a figure that isn't known.
const unknownWord = "unknown"

// serverNow returns what now is for cl's next answer: the server's time, as
// the answer says it, so ages are right when the local clock is not. The
// local clock stands in for an answer that has none.
func (c *CLI) serverNow(cl *api.Client) func() time.Time {
	var at time.Time
	cl.Dated = func(t time.Time) { at = t }
	return func() time.Time {
		if at.IsZero() {
			return c.now()
		}
		return at
	}
}

// platformStatus shows the box at once: what needs attention, its nodes,
// worst first, and the sums (operators only).
func (c *CLI) platformStatus(ctx context.Context, args []string) error {
	f := c.newFlags("platform status", platformStatusUsage)
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	now := c.serverNow(cl)
	o, err := cl.PlatformOverview(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, o)
	}
	printPlatformStatus(c.Stdout, o, now())
	return nil
}

func printPlatformStatus(w io.Writer, o api.PlatformOverview, now time.Time) {
	if len(o.Attention) == 0 {
		fmt.Fprintln(w, "Nothing that SheerGlass knows of needs attention.")
	} else {
		fmt.Fprintln(w, "NEEDS ATTENTION")
		for _, a := range o.Attention {
			labelled(w, a.Severity, 10, a.Message)
		}
	}
	fmt.Fprintln(w)
	if len(o.Nodes) == 0 {
		fmt.Fprintln(w, "No node has joined.")
	} else {
		rows := [][]string{{"NODE", "STATE", "DOCKER DISK", "DATA DISK", "CONTAINERS"}}
		for _, n := range o.Nodes {
			docker, data := diskCells(n, now)
			running := unknownWord
			if n.Containers != nil {
				running = fmt.Sprintf("%d of %d running", n.Containers.Running, n.Containers.Running+n.Containers.Restarting+n.Containers.Failed)
			}
			rows = append(rows, []string{n.Name, nodeState(n, now), docker, data, running})
		}
		narrowTable(w, rows)
	}
	fmt.Fprintln(w)

	t := o.Totals
	counted := func(n int) string { return fmt.Sprintf("(%d of %d nodes counted)", n, t.Nodes) }
	disks := unknownWord
	if d := t.Disks; d != nil {
		disks = fmt.Sprintf("%s of %s used, %s free", humanBytes(d.UsedBytes), humanBytes(d.TotalBytes), humanBytes(d.FreeBytes))
	}
	field(w, "Disks", disks+" "+counted(t.NodesCounted))
	if m := t.Memory; m != nil {
		field(w, "Set aside", fmt.Sprintf("%s of %s of memory, %s of %d cores %s", megabytes(m.MemorySetAsideMB), megabytes(m.MemoryMB),
			cores(m.CoresSetAside), m.Cores, counted(m.NodesCounted)))
		noLimits(w, m.NoLimit, m.NoCPULimit)
	} else {
		field(w, "Set aside", unknownWord+" "+counted(0))
	}
	field(w, "State backup", selfBackupWords(o.SelfBackup, now))
	field(w, "Certificate", certificateWords(o.Certificate, now))
	field(w, "Release", releaseWords(o.Release))
	field(w, "Organisations", strconv.Itoa(o.Orgs))
	accounts := strconv.Itoa(o.Accounts)
	switch {
	case o.NoAuthenticator == nil:
		accounts += "; which have no authenticator is unknown"
	case len(o.NoAuthenticator) == 0:
		accounts += ", all that need an authenticator have one"
	default:
		accounts += "; with no authenticator: " + strings.Join(o.NoAuthenticator, ", ")
	}
	field(w, "Accounts", accounts)
	field(w, "Invites", fmt.Sprintf("%d pending", o.PendingInvites))
}

func selfBackupWords(b api.PlatformSelfBackup, now time.Time) string {
	to := "to " + b.Target + ": "
	last := "none succeeded yet"
	if !b.LastOK.IsZero() {
		last = "last good one " + age(b.LastOK, now) + " ago"
	}
	switch b.State {
	case backup.SelfNone:
		return "none off-box"
	case backup.SelfNever:
		return to + "has not run yet"
	case backup.SelfFailed:
		return to + "the last run failed; " + last
	case backup.SelfStale:
		return to + "overdue, " + last
	case backup.SelfProtected:
		return to + "ok, " + age(b.LastOK, now) + " ago"
	}
	return b.State // unknown, or a state of a newer server
}

func certificateWords(c api.PlatformCertificate, now time.Time) string {
	checked := " (checked " + age(c.CheckedAt, now) + " ago)"
	if c.LastTryFailed {
		checked = " (read " + age(c.ReadAt, now) + " ago; the last try, " + age(c.CheckedAt, now) + " ago, failed)"
	}
	state := c.State
	if state == api.CertUnreadable && !c.Expires.IsZero() {
		state = api.CertOK // the date is known, and that it is old
	}
	switch state {
	case api.CertOK, api.CertExpiring:
		verb := "expires "
		if !c.Expires.After(now) {
			verb = "expired "
		}
		return verb + c.Expires.UTC().Format(time.DateOnly) + checked
	case api.CertUnreadable:
		// Never read.
		return unknownWord + ": it could not be read (tried " + age(c.CheckedAt, now) + " ago)"
	case api.CertCloudflare:
		return "Cloudflare's (tunnel)"
	case api.CertOff:
		return "none: the public entry is off"
	case api.CertUnknown:
		return unknownWord + " (not checked yet)"
	}
	return c.State
}

func releaseWords(r api.PlatformRelease) string {
	running := r.Running
	if running == "" {
		running = unknownWord
	}
	switch {
	case r.Available != "" && r.Patch != "":
		return running + "; " + r.Available + " is available, and the patch " + r.Patch
	case r.Available != "":
		return running + "; " + r.Available + " is available"
	case r.Newest == "":
		return running + "; the newest release is unknown"
	case r.Newest == r.Running:
		return running + ", the newest"
	}
	return running + "; the newest release is " + r.Newest
}

// platformNodeShow shows one node.
func (c *CLI) platformNodeShow(ctx context.Context, f *flags, node string, jsonOut bool) error {
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	now := c.serverNow(cl)
	d, err := cl.PlatformNode(ctx, node)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(c.Stdout, d)
	}
	printPlatformNode(c.Stdout, d, now())
	return nil
}

func printPlatformNode(w io.Writer, d api.PlatformNodeDetail, now time.Time) {
	n := d.Node
	field(w, "Node", n.Name)
	state := nodeState(n, now)
	if strings.HasPrefix(state, "offline") {
		state = "offline, last seen " + stampAge(n.LastSeen, now)
	}
	field(w, "State", state)

	// Why what the node reports isn't known; "" when there is a report.
	noReport := ""
	switch {
	case unreadable(n, api.UnreadableReport):
		noReport = unknownWord + ": its report can't be read"
	case n.ReportedAt.IsZero():
		noReport = unknownWord + ": it has not reported yet"
	}
	const noAssignment = unknownWord + ": what is assigned to it can't be read"

	report := noReport
	if report == "" {
		report = stampAge(n.ReportedAt, now)
		if n.DockerSilent {
			report += ": Docker did not answer"
		} else if n.Stale {
			report += ": its figures may have changed"
		}
	}
	field(w, "Last report", report)
	docker, data := nodeDisks(n)
	disk := func(label string, p *api.PlatformDisk) {
		switch {
		case p != nil:
			field(w, label, fmt.Sprintf("%s full%s: %s of %s, %s free", percent(*p), staleAge(n, now),
				humanBytes(p.UsedBytes), humanBytes(p.TotalBytes), humanBytes(max(p.TotalBytes-p.UsedBytes, 0))))
		case noReport != "":
			field(w, label, noReport)
		default:
			field(w, label, unknownWord+": the node doesn't report it")
		}
	}
	disk("Docker disk", docker)
	if data != nil && data == docker {
		field(w, "Data disk", "the same disk as Docker's")
	} else {
		disk("Data disk", data)
	}

	machine, memory := "cores unknown", "memory unknown"
	if n.Cores != nil {
		machine = fmt.Sprintf("%d cores", *n.Cores)
	}
	if n.MemoryMB != nil {
		memory = megabytes(*n.MemoryMB) + " of memory"
	}
	field(w, "Machine", machine+", "+memory)
	if n.CoresSetAside != nil && n.MemorySetAsideMB != nil && n.NoLimit != nil && n.NoCPULimit != nil {
		field(w, "Set aside", fmt.Sprintf("%s cores, %s of memory", cores(*n.CoresSetAside), megabytes(*n.MemorySetAsideMB)))
		noLimits(w, *n.NoLimit, *n.NoCPULimit)
	} else {
		field(w, "Set aside", noAssignment)
	}
	containers := ""
	switch {
	case n.Containers != nil:
		containers = fmt.Sprintf("%d running, %d restarting, %d failed", n.Containers.Running, n.Containers.Restarting, n.Containers.Failed)
	case noReport != "":
		containers = noReport
	case n.DockerSilent:
		containers = unknownWord + ": Docker did not answer"
	case n.Stale:
		containers = unknownWord + ": its last report is too old"
	default:
		containers = noAssignment
	}
	field(w, "Containers", containers)
	agent := n.Agent
	switch {
	case agent == "":
		agent = unknownWord
	case n.Behind:
		agent += ", older than the server"
	}
	field(w, "Agent", agent)
	cleanup := "none known"
	if unreadable(n, api.UnreadableCleanup) {
		cleanup = unknownWord + ": its record can't be read"
	} else if r := d.Cleanup; r != nil {
		cleanup = age(r.FinishedAt, now) + " ago: failed"
		if r.OK {
			cleanup = fmt.Sprintf("%s ago: %s removed, %s freed", age(r.FinishedAt, now), count(r.Removed, "image", "images"), humanBytes(r.FreedBytes))
		}
	}
	field(w, "Image cleanup", cleanup)
	orgs := "none"
	if len(n.Orgs) > 0 {
		orgs = strings.Join(n.Orgs, ", ")
	}
	field(w, "Organisations", fmt.Sprintf("%s (%s)", orgs, count(n.Apps, "app", "apps")))
	if len(d.Volumes) == 0 {
		field(w, "Volumes", "none measured")
		return
	}
	fmt.Fprintln(w)
	rows := [][]string{{"VOLUMES OF", "USED", "REPORTED"}}
	for _, v := range d.Volumes {
		rows = append(rows, []string{v.Org, humanBytes(v.UsedBytes), age(v.At, now) + " ago"})
	}
	narrowTable(w, rows)
}

// nodeRows are the rows of `platform nodes`.
func nodeRows(ns []api.PlatformNode, now time.Time) [][]string {
	rows := [][]string{{"NODE", "STATE", "DOCKER DISK", "DATA DISK", "APPS", "ORGANISATIONS"}}
	for _, n := range ns {
		docker, data := diskCells(n, now)
		rows = append(rows, []string{n.Name, nodeState(n, now), docker, data, strconv.Itoa(n.Apps), dash(strings.Join(n.Orgs, ", "))})
	}
	return rows
}

// nodeState is whether n is online, or for how long it is not.
func nodeState(n api.PlatformNode, now time.Time) string {
	switch {
	case n.Online:
		return "online"
	case n.LastSeen.IsZero():
		return "never seen"
	case !n.Stale:
		// An offline node is always stale: a server older than these
		// figures answered, and says neither.
		return unknownWord
	}
	return "offline (" + age(n.LastSeen, now) + ")"
}

// nodeDisks are Docker's and the data directory's filesystem of n, the same
// one for both when they share it; nil for one that isn't known.
func nodeDisks(n api.PlatformNode) (docker, data *api.PlatformDisk) {
	for i := range n.Disks {
		d := &n.Disks[i]
		if d.TotalBytes <= 0 {
			continue
		}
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

// diskCells are how full n's disks are, for a table.
func diskCells(n api.PlatformNode, now time.Time) (docker, data string) {
	cell := func(d *api.PlatformDisk) string {
		if d == nil {
			return unknownWord
		}
		return percent(*d) + staleAge(n, now)
	}
	a, b := nodeDisks(n)
	docker, data = cell(a), cell(b)
	if b != nil && a == b {
		data = percent(*b) + " (same disk)"
		if old := staleAge(n, now); old != "" {
			data = percent(*b) + " (same disk, " + strings.Trim(old, " ()") + ")"
		}
	}
	return docker, data
}

// percent is how full d is, cut to whole percent as the alerts do.
func percent(d api.PlatformDisk) string {
	return strconv.Itoa(int(float64(d.UsedBytes)*100/float64(d.TotalBytes))) + "%"
}

// staleAge is " (3h ago)" for n's reported figures when they are stale.
func staleAge(n api.PlatformNode, now time.Time) string {
	switch {
	case !n.Stale:
		return ""
	case n.DockerSilent:
		return " (old)" // from before the report; from when isn't known
	}
	return " (" + age(n.ReportedAt, now) + " ago)"
}

func unreadable(n api.PlatformNode, what string) bool {
	for _, u := range n.Unreadable {
		if u == what {
			return true
		}
	}
	return false
}

// stampAge is t and how long ago that was.
func stampAge(t, now time.Time) string { return when(t) + " (" + age(t, now) + " ago)" }

// age is how long before now t was, in one unit, rounded down. A clock
// behind the server's counts as no time.
func age(t, now time.Time) string {
	switch d := now.Sub(t); {
	case d < time.Minute:
		return "<1m"
	case d < time.Hour:
		return fmt.Sprintf("%dm", d/time.Minute)
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", d/time.Hour)
	default:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
}

func megabytes(mb int) string { return humanBytes(int64(mb) << 20) }

// cores is a number of cores with no more digits than it needs.
func cores(c float64) string { return strconv.FormatFloat(c, 'f', -1, 64) }

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// noLimits says how many containers have no limit, so may use more than is
// set aside; nothing when all have both.
func noLimits(w io.Writer, memory, cpu int) {
	switch {
	case memory > 0 && cpu > 0:
		field(w, "No limit", fmt.Sprintf("%s for memory, %d for CPU", count(memory, "container", "containers"), cpu))
	case memory > 0:
		field(w, "No limit", count(memory, "container", "containers")+" for memory")
	case cpu > 0:
		field(w, "No limit", count(cpu, "container", "containers")+" for CPU")
	}
}

// field prints "label  text", text in lines under one another.
func field(w io.Writer, label, text string) { labelled(w, label, 15, text) }

// labelled prints label in a column of the given width, and text beside it,
// broken between words. Both may hold what a server sent (oneLineCell).
func labelled(w io.Writer, label string, width int, text string) {
	label, text = oneLineCell(label), oneLineCell(text)
	for _, l := range wrap(text, outputWidth-width) {
		fmt.Fprintf(w, "%-*s%s\n", width, label, l)
		label = ""
	}
}

// wrap breaks text between words into lines of at most width; what is in
// brackets stays together where it fits. A longer word has its own line.
func wrap(text string, width int) []string {
	var words []string // a bracket's words are one
	open := false
	for _, f := range strings.Fields(text) {
		if n := len(words) - 1; open && utf8.RuneCountInString(words[n]+" "+f) <= width {
			words[n] += " " + f
		} else {
			words = append(words, f)
		}
		open = (open || strings.HasPrefix(f, "(")) && !strings.Contains(f, ")")
	}
	lines := []string{""}
	for _, f := range words {
		last := &lines[len(lines)-1]
		switch {
		case *last == "":
			*last = f
		case utf8.RuneCountInString(*last)+1+utf8.RuneCountInString(f) <= width:
			*last += " " + f
		default:
			lines = append(lines, f)
		}
	}
	return lines
}

// narrowTable prints rows, the first one the heads, within outputWidth: the
// last column is broken between words, and when a long name leaves it too
// little room, each first cell has a line of its own and the rest is under
// it; the last one too when even that is too little. Cells may hold what a
// server sent (oneLineCell).
func narrowTable(w io.Writer, rows [][]string) {
	const gap = 2
	last := len(rows[0]) - 1
	widths := make([]int, last+1)
	clean := make([][]string, len(rows))
	for i, r := range rows {
		for j, c := range r {
			clean[i] = append(clean[i], oneLineCell(c))
			widths[j] = max(widths[j], utf8.RuneCountInString(clean[i][j]))
		}
	}
	rows = clean
	left := 0
	for _, n := range widths[:last] {
		left += n + gap
	}
	// What the last column needs: its widest word or phrase between commas.
	need := 0
	for _, r := range rows {
		for _, c := range strings.SplitAfter(r[last], ", ") {
			need = max(need, utf8.RuneCountInString(strings.TrimSpace(c)))
		}
	}
	stacked := left+need > outputWidth
	if stacked {
		left += gap - (widths[0] + gap)
	}
	apart := left+need > outputWidth
	if apart {
		left = 2 * gap
	}
	for _, r := range rows {
		var b strings.Builder
		cells := r[:last]
		if stacked {
			fmt.Fprintln(w, r[0])
			b.WriteString(strings.Repeat(" ", gap))
			cells = r[1:last]
		}
		for i, c := range cells {
			if stacked {
				i++
			}
			b.WriteString(c + strings.Repeat(" ", widths[i]-utf8.RuneCountInString(c)+gap))
		}
		if apart {
			fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
			b.Reset()
			b.WriteString(strings.Repeat(" ", left))
		}
		for i, l := range wrap(r[last], max(outputWidth-left, need)) {
			if i > 0 {
				b.Reset()
				b.WriteString(strings.Repeat(" ", left))
			}
			fmt.Fprintln(w, strings.TrimRight(b.String()+l, " "))
		}
	}
}
