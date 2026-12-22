package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The operator's overview: every node's state, disks, memory and
// containers, and what needs attention, as one read.
//
// What isn't known is said to be unknown (null, or a state of its own),
// never 0 and never fine, and a figure that is no longer fresh is in no
// total and raises no item. A node's report is read as the alerts read it
// (nodeOnline, reportFresh, diskLevel, watchView), so the page and the notifications
// agree. One node whose report or stored assignment can't be read has
// unknown figures; the others answer as usual.
//
// An operator sees names of nodes and organisations and counts, never an
// organisation's content: no volume, domain, env, image or container name,
// and no error text of a node's.

// PlatformDisk is one measured filesystem of a node. Name is "docker"
// (Docker's root), "data" (the data root), or "docker+data" when both are
// on one filesystem.
type PlatformDisk struct {
	Name       string `json:"name"`
	UsedBytes  int64  `json:"used_bytes"`
	TotalBytes int64  `json:"total_bytes"`
}

// The parts of a node's records in PlatformNode.Unreadable.
const (
	UnreadableReport     = "report"
	UnreadableAssignment = "assignment"
	UnreadableCleanup    = "cleanup"
)

// The kinds of PlatformAttention.
const (
	AttentionDisk          = "disk"
	AttentionNode          = "node"
	AttentionSelfBackup    = "self-backup"
	AttentionCertificate   = "certificate"
	AttentionVersion       = "version"
	AttentionCleanup       = "cleanup"
	AttentionAuthenticator = "authenticator"
	AttentionEncryption    = "encryption"
	AttentionInsecure      = "insecure"
	AttentionSettings      = "settings"
)

// PlatformAttention is one thing an operator should look at: its kind (an
// Attention constant), its severity (critical or warning), the node it is
// about ("" for the box) and a sentence.
type PlatformAttention struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Node     string `json:"node,omitempty"`
	Message  string `json:"message"`
}

// PlatformDiskTotals adds up the disks of the nodes counted.
type PlatformDiskTotals struct {
	UsedBytes  int64 `json:"used_bytes"`
	FreeBytes  int64 `json:"free_bytes"`
	TotalBytes int64 `json:"total_bytes"`
}

// PlatformMemoryTotals adds up the machines' cores and memory (as of their
// join) and what the containers' limits set aside, over NodesCounted nodes:
// those whose machine is known and whose assignment could be read, online or
// not.
type PlatformMemoryTotals struct {
	NodesCounted     int     `json:"nodes_counted"`
	Cores            int     `json:"cores"`
	MemoryMB         int     `json:"memory_mb"`
	CoresSetAside    float64 `json:"cores_set_aside"`
	MemorySetAsideMB int     `json:"memory_set_aside_mb"`
	NoLimit          int     `json:"no_limit"`
	NoCPULimit       int     `json:"no_cpu_limit"`
}

// PlatformTotals are the box's sums. NodesCounted is how many of the Nodes
// are in Disks: those with fresh figures of both filesystems. Disks and
// Memory are null when no node is counted.
type PlatformTotals struct {
	Nodes        int                   `json:"nodes"`
	NodesOnline  int                   `json:"nodes_online"`
	NodesCounted int                   `json:"nodes_counted"`
	Disks        *PlatformDiskTotals   `json:"disks"`
	Memory       *PlatformMemoryTotals `json:"memory"`
}

// SelfUnknown is PlatformSelfBackup's state when it can't be told; the
// others are backup.SelfState's.
const SelfUnknown = "unknown"

// PlatformSelfBackup is the control plane's own off-box backup: its state,
// its target's name and its latest run that succeeded (zero: none).
type PlatformSelfBackup struct {
	State  string    `json:"state"`
	Target string    `json:"target,omitempty"`
	LastOK time.Time `json:"last_ok,omitzero"`
}

// The states of PlatformCertificate.
const (
	CertOK         = "ok"
	CertExpiring   = "expiring"   // within certWarnBefore, or expired
	CertUnreadable = "unreadable" // the last try failed, and it isn't known to expire soon
	CertCloudflare = "cloudflare" // a tunnel: the certificate is Cloudflare's
	CertOff        = "off"        // no public entry
	CertUnknown    = "unknown"    // not checked yet
)

// PlatformCertificate is the public entry's certificate. It was last tried
// at CheckedAt. Expires is as it was last read, at ReadAt (both zero: never
// read); LastTryFailed says that a later try failed, so it may have changed.
type PlatformCertificate struct {
	State         string    `json:"state"`
	Expires       time.Time `json:"expires,omitzero"`
	CheckedAt     time.Time `json:"checked_at,omitzero"`
	ReadAt        time.Time `json:"read_at,omitzero"`
	LastTryFailed bool      `json:"last_try_failed"`
}

// PlatformRelease is the running version and the newest release the box
// knows ("": none, the release check has not answered), seen at CheckedAt.
// Available is that release when it is newer than the running one, and Patch
// the newest patch of the running minor beside it.
type PlatformRelease struct {
	Running   string    `json:"running"`
	Newest    string    `json:"newest,omitempty"`
	Available string    `json:"available,omitempty"`
	Patch     string    `json:"patch,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitzero"`
}

// PlatformOverview is the answer of GET /v1/platform/overview. Nodes are
// worst first, and Attention critical first. NoAuthenticator names the
// owner, admin and operator accounts with no confirmed authenticator (null:
// it could not be told).
type PlatformOverview struct {
	Nodes           []PlatformNode      `json:"nodes"`
	Totals          PlatformTotals      `json:"totals"`
	Attention       []PlatformAttention `json:"attention"`
	SelfBackup      PlatformSelfBackup  `json:"self_backup"`
	Certificate     PlatformCertificate `json:"certificate"`
	Release         PlatformRelease     `json:"release"`
	NoAuthenticator []string            `json:"no_authenticator"`
	Orgs            int                 `json:"orgs"`
	Accounts        int                 `json:"accounts"`
	PendingInvites  int                 `json:"pending_invites"`
}

// OrgVolumes is the measured use of an organisation's volumes on a node,
// added up, and when the oldest of the figures was reported.
type OrgVolumes struct {
	Org       string    `json:"org"`
	UsedBytes int64     `json:"used_bytes"`
	At        time.Time `json:"at"`
}

// Old is whether v's figures are, at now, as old as a report that is stale.
func (v OrgVolumes) Old(now time.Time) bool { return now.Sub(v.At) >= reportStaleAfter }

// PlatformCleanup is a node's image cleanup run, counted: no image is
// named.
type PlatformCleanup struct {
	OK         bool      `json:"ok"`
	FinishedAt time.Time `json:"finished_at"`
	Removed    int       `json:"removed"`
	FreedBytes int64     `json:"freed_bytes"`
}

// PlatformNodeDetail is the answer of GET /v1/platform/nodes/{node}.
// Volumes are largest first; an organisation of the node that is not among
// them has no measured volume there. Cleanup is the node's last image
// cleanup (null: there was none, or the node's Unreadable has "cleanup").
// OtherOrgs are the organisations it is not granted to, by slug.
type PlatformNodeDetail struct {
	Node      PlatformNode     `json:"node"`
	Volumes   []OrgVolumes     `json:"volumes"`
	Cleanup   *PlatformCleanup `json:"cleanup"`
	OtherOrgs []OrgName        `json:"other_orgs"`
}

// OrgName is an organisation by its slug and name.
type OrgName struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// PlatformOverview is what an operator can know of the box at once: every
// node, worst first, the sums of what is known, and what needs attention.
// It needs PermOperator. Audited as platform.overview in the platform log, at
// most hourly for each credential (auditRead).
func (s *Service) PlatformOverview(ctx context.Context, a Actor) (PlatformOverview, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return PlatformOverview{}, err
	}
	fail := func(err error) (PlatformOverview, error) {
		return PlatformOverview{}, fmt.Errorf("api: platform overview: %w", err)
	}
	now := s.now()
	nodes, err := s.everyNode(ctx, now)
	if err != nil {
		return fail(err)
	}
	slices.SortFunc(nodes, worstFirst)
	out := PlatformOverview{Nodes: nodes, Totals: platformTotals(nodes), Certificate: s.platformCertificate(ctx, now)}
	versions, seen := s.published(ctx, false)
	out.Release = PlatformRelease{Running: s.version, Newest: newestRelease(versions),
		Available: s.UpdateAvailable(""), Patch: s.PatchAvailable("")}
	if out.Release.Newest != "" {
		out.Release.CheckedAt = seen
	}
	out.SelfBackup = PlatformSelfBackup{State: SelfUnknown}
	if target, last, lastOK, err := s.selfBackupRuns(ctx, s.systemScope(s.settings.DefaultOrg())); err == nil {
		out.SelfBackup = PlatformSelfBackup{State: backup.SelfState(target, last, now), Target: target, LastOK: lastOK}
	} else {
		logOnce("sheerglassd: api: platform overview: the state of SheerGlass's own backup can't be read")
	}
	// Not ready with no account missing: it could not be told.
	if ready, missing := s.PublicHostnameReady(ctx); ready || len(missing) > 0 {
		out.NoAuthenticator = append([]string{}, missing...)
	}
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return fail(err)
	}
	accounts, err := s.st.Accounts(ctx)
	if err != nil {
		return fail(err)
	}
	if out.PendingInvites, err = s.st.PendingInvites(ctx, now); err != nil {
		return fail(err)
	}
	out.Orgs, out.Accounts = len(orgs), len(accounts)
	out.Attention = s.platformAttention(out, now)
	out.Attention = append(out.Attention, s.encryptionAttention(ctx, a, now)...)
	out.Attention = append(out.Attention, s.looseSettingsAttention(ctx, orgs)...)
	if err := s.auditRead(ctx, a, audit.Entry{Action: "platform.overview", Target: platformOrg,
		Data: map[string]any{"method": "PlatformOverview", "nodes": len(nodes)}}); err != nil {
		return fail(err)
	}
	return out, nil
}

// PlatformNodeDetail is one node as the operator sees it, with what each
// organisation's volumes use there and its last image cleanup. It needs
// PermOperator; KindNotFound for a name no node has. Audited as
// platform.node in the platform log, at most hourly for each credential
// and node (auditRead).
func (s *Service) PlatformNodeDetail(ctx context.Context, a Actor, node string) (PlatformNodeDetail, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return PlatformNodeDetail{}, err
	}
	fail := func(err error) (PlatformNodeDetail, error) {
		return PlatformNodeDetail{}, fmt.Errorf("api: platform node: %w", err)
	}
	now := s.now()
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return fail(err)
	}
	i := slices.IndexFunc(nodes, func(n store.Node) bool { return n.Name == node })
	if i < 0 {
		return PlatformNodeDetail{}, serviceErr(KindNotFound, "no node named %q", typedName(node))
	}
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return fail(err)
	}
	slugs := make(map[string]string, len(orgs))
	for _, o := range orgs {
		slugs[o.ID] = o.Slug
	}
	out := PlatformNodeDetail{Volumes: []OrgVolumes{}, OtherOrgs: []OrgName{}}
	if out.Node, err = s.platformNode(ctx, nodes[i], slugs, now); err != nil {
		return fail(err)
	}
	grants, err := s.st.NodeGrants(ctx, nodes[i].ID)
	if err != nil {
		return fail(err)
	}
	for _, o := range orgs {
		if !slices.Contains(grants, o.ID) {
			out.OtherOrgs = append(out.OtherOrgs, OrgName{Slug: o.Slug, Name: o.Name})
		}
	}
	slices.SortFunc(out.OtherOrgs, func(a, b OrgName) int { return strings.Compare(a.Slug, b.Slug) })
	for _, o := range grants {
		used, at, err := s.systemScope(o).NodeVolumeUse(ctx, nodes[i].ID)
		if errors.Is(err, store.ErrNotFound) {
			continue // none measured
		}
		if err != nil {
			return fail(err)
		}
		out.Volumes = append(out.Volumes, OrgVolumes{Org: slugOf(slugs, o), UsedBytes: used, At: at})
	}
	slices.SortFunc(out.Volumes, func(a, b OrgVolumes) int {
		return cmp.Or(cmp.Compare(b.UsedBytes, a.UsedBytes), strings.Compare(a.Org, b.Org))
	})
	out.Cleanup = out.Node.cleanup
	if err := s.auditRead(ctx, a, audit.Entry{Action: "platform.node", Target: nodes[i].ID,
		Data: map[string]any{"method": "PlatformNodeDetail", "node": nodes[i].Name}}); err != nil {
		return fail(err)
	}
	return out, nil
}

// readAuditEvery is how often one credential's reads of one thing are written to
// the platform log. A page that refreshes itself would otherwise fill the
// log, which is never pruned.
const readAuditEvery = time.Hour

// auditedReads is when each credential's read was last written (auditRead).
// It is kept in memory: after a restart the next read is written again.
type auditedReads struct {
	mu   sync.Mutex
	last map[auditedRead]time.Time
}

// auditedRead is who read what. Each API token (token is its id) and each UI
// session (session is its hash, kept here alone) counts for itself, also
// while the owner's page reads all the time. A copy of one that its owner uses
// in the same hour can't be told from it.
type auditedRead struct{ account, name, token, session, source, action, target string }

// auditRead writes e, a read of a's, to the platform log with the id of the
// token it came with, unless the same read with the same credential was
// written less than readAuditEvery ago. Of a UI session it names nothing: no
// page lists sessions, so nobody could tell which one it was. A read that
// could not be written is an error and counts for nothing: the next one is
// written. The lock is held while it is, so no read is answered on the
// strength of an entry that then fails; and the time is taken under it, so of
// two reads at once none looks like a clock set back.
func (s *Service) auditRead(ctx context.Context, a Actor, e audit.Entry) error {
	r := &s.audited
	k := auditedRead{a.Account, a.Name, a.TokenID, a.SessionHash, a.Source, e.Action, e.Target}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := s.now()
	// A clock set back makes it due.
	recent := func(at time.Time) bool { return !now.Before(at) && now.Sub(at) < readAuditEvery }
	if at, ok := r.last[k]; ok && recent(at) {
		return nil
	}
	e.OrgID, e.Actor = platformOrg, a.Name
	if a.TokenID != "" {
		e.Data["token"] = a.TokenID
	}
	if _, err := s.log.Append(ctx, e); err != nil {
		return err
	}
	maps.DeleteFunc(r.last, func(_ auditedRead, at time.Time) bool { return !recent(at) })
	if r.last == nil {
		r.last = map[auditedRead]time.Time{}
	}
	r.last[k] = now
	return nil
}

// everyNode is every node of the box at now, by name.
func (s *Service) everyNode(ctx context.Context, now time.Time) ([]PlatformNode, error) {
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return nil, err
	}
	slugs, err := s.orgSlugs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]PlatformNode, 0, len(nodes))
	for _, n := range nodes {
		p, err := s.platformNode(ctx, n, slugs, now)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// platformNode is n at now. A report, an assignment or a cleanup's record
// that can't be read leaves its figures unknown and is named in Unreadable: it fails nothing.
func (s *Service) platformNode(ctx context.Context, n store.Node, slugs map[string]string, now time.Time) (PlatformNode, error) {
	p := PlatformNode{ID: n.ID, Name: n.Name, Orgs: []string{}, LastSeen: n.LastSeen, Online: nodeOnline(n, now),
		PlainHTTP: plainHTTPOf(n), bestEffort: bestEffort(n)}
	if n.CPUs > 0 {
		p.Cores = &n.CPUs
	}
	if n.MemoryMB > 0 {
		p.MemoryMB = &n.MemoryMB
	}
	grants, err := s.st.NodeGrants(ctx, n.ID)
	if err != nil {
		return p, err
	}
	for _, o := range grants {
		apps, err := s.systemScope(o).NodeApps(ctx, n.ID)
		if err != nil {
			return p, err
		}
		p.Apps += apps
		p.Orgs = append(p.Orgs, slugOf(slugs, o))
	}
	slices.Sort(p.Orgs)

	p.Agent = s.follow.versionAt(nodeKey(n.ID), now)
	p.Behind = olderRelease(p.Agent, s.version)

	asg, asgErr := s.setAside(ctx, n.ID)
	if asgErr == nil {
		p.CoresSetAside, p.MemorySetAsideMB, p.NoLimit, p.NoCPULimit = &asg.cores, &asg.memoryMB, &asg.noLimit, &asg.noCPULimit
	}
	cleanup, cleanupErr := s.lastCleanup(ctx, n.ID)
	p.cleanup = cleanup
	rep, at, repErr := s.storedReport(ctx, n.ID)
	// One that is stored but doesn't open counts as none elsewhere (the
	// node sends it again); here it is told as unreadable.
	found := !errors.Is(repErr, store.ErrNotFound) || errors.Is(repErr, atrest.ErrCannotOpen)
	if err := ctx.Err(); err != nil {
		return p, err // the read was given up: that says nothing of the node
	}
	if repErr != nil && found {
		p.unreadable(UnreadableReport)
	}
	if asgErr != nil {
		p.unreadable(UnreadableAssignment)
	}
	if cleanupErr != nil {
		p.unreadable(UnreadableCleanup)
	}
	if repErr != nil {
		p.Stale = !p.Online
		return p, nil
	}
	p.ReportedAt = at
	p.Stale = !p.Online || !reportFresh(at, s.view.startedAt(), now)
	if !p.Stale && rep.ContainersUnknown {
		// The agent asks Docker where its disk is, so it measured none now
		// and sends the last figures again.
		p.DockerSilent, p.Stale = true, true
	}
	p.Disks = platformDisks(rep.Disks)
	// A container error is the apply's: the node's assignment is not all
	// applied, and the changes after the failure wait.
	p.blocked = !p.Stale && slices.ContainsFunc(rep.Containers, func(c ContainerState) bool { return c.Error != "" })
	// What a container does now is known only from a fresh report, and
	// whether one is missing only with the assignment.
	if !p.Stale && asgErr == nil {
		c := asg.count(rep)
		p.Containers = &c
	}
	return p, nil
}

// unreadable notes that n's stored what can't be read, in n and, once an
// hour, in the log: without the error, which may quote the record.
func (n *PlatformNode) unreadable(what string) {
	n.Unreadable = append(n.Unreadable, what)
	logOnce("sheerglassd: api: node " + n.ID + ": its stored " + what + " can't be read; its figures are unknown")
}

// storedReport is node nodeID's latest report and when it was made;
// store.ErrNotFound when it made none.
func (s *Service) storedReport(ctx context.Context, nodeID string) (Report, time.Time, error) {
	var rep Report
	body, at, err := s.st.NodeReportOf(ctx, nodeID)
	if err != nil {
		return rep, time.Time{}, err
	}
	if json.Unmarshal([]byte(body), &rep) != nil {
		return Report{}, time.Time{}, errors.New("the report does not parse")
	}
	return rep, at, nil
}

// nodeSetAside is what a node's stored assignment sets aside: its
// containers' limits added up, and how many have no memory limit, and no
// CPU limit. names are
// its containers, each with its pending rename's prior name.
type nodeSetAside struct {
	generation int64
	cores      float64
	memoryMB   int
	noLimit    int
	noCPULimit int
	names      [][2]string
}

// setAside reads node nodeID's stored assignment; nothing is set aside on a
// node with none. Only names and limits are decoded: the assignment's
// values, files and images are not.
func (s *Service) setAside(ctx context.Context, nodeID string) (nodeSetAside, error) {
	body, gen, err := s.st.Assignment(ctx, nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return nodeSetAside{}, nil
	}
	if err != nil {
		return nodeSetAside{}, err
	}
	var a struct {
		Containers []struct {
			Name      string  `json:"name"`
			PriorName string  `json:"prior_name"`
			CPUs      float64 `json:"cpus"`
			MemoryMB  int     `json:"memory_mb"`
		} `json:"containers"`
	}
	if json.Unmarshal(body, &a) != nil {
		return nodeSetAside{}, errors.New("the assignment does not parse")
	}
	out := nodeSetAside{generation: gen}
	for _, c := range a.Containers {
		out.cores += c.CPUs
		out.memoryMB += c.MemoryMB
		if c.MemoryMB <= 0 {
			out.noLimit++
		}
		if c.CPUs <= 0 {
			out.noCPULimit++
		}
		out.names = append(out.names, [2]string{c.Name, c.PriorName})
	}
	out.cores = roundCores(out.cores)
	return out, nil
}

// roundCores drops what adding fractions leaves behind (0.1 + 0.2).
func roundCores(c float64) float64 { return math.Round(c*1000) / 1000 }

// count counts rep's containers. One that is assigned and that a report of
// the assignment lacks is failed, as it is down for service.down.
func (a nodeSetAside) count(rep Report) ContainerCounts {
	cs := make([]NodeContainer, 0, len(rep.Containers))
	there := map[string]bool{}
	for _, c := range rep.Containers {
		cs = append(cs, NodeContainer{ContainerState: c})
		there[c.Name] = true
	}
	n := CountContainers(cs)
	if rep.Generation < a.generation {
		return n
	}
	for _, name := range a.names {
		if !there[name[0]] && (name[1] == "" || !there[name[1]]) {
			n.Failed++
		}
	}
	return n
}

// platformDisks are ds, the filesystems a node reported, without those that
// say nothing (diskLevel); nil for none. An agent measures Docker's root
// and the data root, and reports one filesystem twice when both are on it.
// The report doesn't say so, so two whose total and used bytes each differ
// by less than 1% are taken as one: the fuller reading, so it says what the
// alerts say. Two disks of one size, equally full, are then counted once.
func platformDisks(ds []DiskUsage) []PlatformDisk {
	var out []PlatformDisk
	for _, d := range ds {
		if _, _, ok := diskLevel(d.UsedBytes, d.TotalBytes); ok {
			out = append(out, PlatformDisk(d))
		}
	}
	near := func(a, b int64) bool {
		return a == b || math.Abs(float64(a)-float64(b)) < 0.01*float64(max(a, b))
	}
	if len(out) == 2 && near(out[0].TotalBytes, out[1].TotalBytes) && near(out[0].UsedBytes, out[1].UsedBytes) {
		one := out[0]
		if out[1].full() > one.full() {
			one = out[1]
		}
		one.Name = oneDisk
		return []PlatformDisk{one}
	}
	return out
}

// oneDisk is the name of a filesystem that holds both roots.
const oneDisk = "docker+data"

// Level is how full d is, in whole percent, and the severity of its alert at
// that: "critical", "warning" or "" for none. It is for a fresh figure: a
// stale one raises no alert.
func (d PlatformDisk) Level() (percent int, severity string) {
	pct, sev, _ := diskLevel(d.UsedBytes, d.TotalBytes)
	return pct, string(sev)
}

// full is how full d is, from 0 to 1.
func (d PlatformDisk) full() float64 { return float64(d.UsedBytes) / float64(d.TotalBytes) }

// disksKnown is whether n has fresh figures of both filesystems.
func (n PlatformNode) disksKnown() bool {
	return !n.Stale && (len(n.Disks) == 2 || len(n.Disks) == 1 && n.Disks[0].Name == oneDisk)
}

// worstFirst orders nodes: a critical disk, offline, a disk at the warning,
// a disk that isn't known, then the rest; within each the fullest first,
// then by name. Only a fresh figure counts.
func worstFirst(a, b PlatformNode) int {
	rank := func(n PlatformNode) (int, float64) {
		var worst notify.Severity
		fullest := -1.0
		if !n.Stale {
			for _, d := range n.Disks {
				_, sev, _ := diskLevel(d.UsedBytes, d.TotalBytes)
				worst, fullest = notify.Max(worst, sev), max(fullest, d.full())
			}
		}
		switch {
		case worst == notify.Critical:
			return 0, fullest
		case !n.Online:
			return 1, fullest
		case worst == notify.Warning:
			return 2, fullest
		case !n.disksKnown():
			return 3, fullest
		}
		return 4, fullest
	}
	ra, fa := rank(a)
	rb, fb := rank(b)
	return cmp.Or(cmp.Compare(ra, rb), cmp.Compare(fb, fa), strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID))
}

// platformTotals adds up what is known of nodes.
func platformTotals(nodes []PlatformNode) PlatformTotals {
	t := PlatformTotals{Nodes: len(nodes)}
	for _, n := range nodes {
		if n.Online {
			t.NodesOnline++
		}
		if n.disksKnown() {
			if t.Disks == nil {
				t.Disks = &PlatformDiskTotals{}
			}
			t.NodesCounted++
			for _, d := range n.Disks {
				t.Disks.UsedBytes += d.UsedBytes
				t.Disks.TotalBytes += d.TotalBytes
				t.Disks.FreeBytes += max(d.TotalBytes-d.UsedBytes, 0)
			}
		}
		if n.Cores != nil && n.MemoryMB != nil && n.MemorySetAsideMB != nil {
			if t.Memory == nil {
				t.Memory = &PlatformMemoryTotals{}
			}
			m := t.Memory
			m.NodesCounted++
			m.Cores += *n.Cores
			m.MemoryMB += *n.MemoryMB
			m.CoresSetAside = roundCores(m.CoresSetAside + *n.CoresSetAside)
			m.MemorySetAsideMB += *n.MemorySetAsideMB
			m.NoLimit += *n.NoLimit
			m.NoCPULimit += *n.NoCPULimit
		}
	}
	return t
}

// lastCleanup is node nodeID's latest image cleanup run; nil for none.
func (s *Service) lastCleanup(ctx context.Context, nodeID string) (*PlatformCleanup, error) {
	rs, err := s.st.CleanupRuns(ctx, nodeID, 1)
	if err != nil || len(rs) == 0 {
		return nil, err
	}
	return &PlatformCleanup{OK: rs[0].OK, FinishedAt: rs[0].Finished, Removed: len(rs[0].Removed), FreedBytes: rs[0].FreedBytes}, nil
}

// platformCertificate is the public entry's certificate at now, from the
// watcher's last reading (watchCert).
func (s *Service) platformCertificate(ctx context.Context, now time.Time) PlatformCertificate {
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	if err != nil {
		logOnce("sheerglassd: api: platform overview: the public entry's settings can't be read")
		return PlatformCertificate{State: CertUnknown}
	}
	host := certHost(snap)
	switch {
	case snap.Public.Mode == settings.PublicTunnel:
		return PlatformCertificate{State: CertCloudflare}
	case host == "":
		return PlatformCertificate{State: CertOff}
	}
	r := s.view.certificate()
	if r.host != host {
		return PlatformCertificate{State: CertUnknown} // another host's reading says nothing of this one
	}
	out := PlatformCertificate{State: CertOK, Expires: r.notAfter, CheckedAt: r.triedAt, ReadAt: r.readAt, LastTryFailed: r.failed()}
	switch {
	case !r.readAt.IsZero() && certExpires(r.notAfter, now):
		out.State = CertExpiring
	case r.failed():
		out.State = CertUnreadable
	}
	return out
}

// platformAttention lists what of o needs an operator, critical first, then
// by kind and in o's order of nodes. An item that has an alert has its
// severity and its words.
func (s *Service) platformAttention(o PlatformOverview, now time.Time) []PlatformAttention {
	out := []PlatformAttention{}
	add := func(kind string, sev notify.Severity, node, message string) {
		out = append(out, PlatformAttention{Kind: kind, Severity: string(sev), Node: node, Message: message})
	}
	for _, n := range o.Nodes {
		if n.Stale {
			continue
		}
		for _, d := range n.Disks {
			if pct, sev, _ := diskLevel(d.UsedBytes, d.TotalBytes); sev != "" {
				add(AttentionDisk, sev, n.Name, notify.Title(notify.Event{Kind: notify.DiskLow, NodeName: n.Name, Subject: d.Name, Percent: pct}))
			}
		}
	}
	for _, n := range o.Nodes {
		if nodeSilent(n.LastSeen, now) && !s.downHeld(n.ID, s.view.worksAt(n.ID), s.view.startedAt(), now) {
			add(AttentionNode, downSeverity(n.bestEffort), n.Name, notify.Title(notify.Event{Kind: notify.NodeDown, NodeName: n.Name}))
		}
		if !nodeSilent(n.LastSeen, now) && s.view.stuckAt(n.ID) {
			add(AttentionNode, notify.NodeApplyStuck.Severity(), n.Name, notify.Title(notify.Event{Kind: notify.NodeApplyStuck, NodeName: n.Name}))
		}
		if n.DockerSilent {
			add(AttentionNode, notify.Warning, n.Name, dockerSilentMessage(n))
		}
		if n.blocked {
			add(AttentionNode, notify.Warning, n.Name, "node "+n.Name+": its assignment is not all applied yet; the deploys to it say why")
		}
	}
	switch o.SelfBackup.State {
	case backup.SelfProtected:
	case backup.SelfNone:
		add(AttentionSelfBackup, notify.Warning, "", "SheerGlass's own state is not backed up off-box")
	case backup.SelfNever:
		add(AttentionSelfBackup, notify.Warning, "", "the off-box backup of SheerGlass's own state has not run yet")
	case backup.SelfFailed:
		add(AttentionSelfBackup, notify.BackupFailed.Severity(), "", "the last off-box backup of SheerGlass's own state failed")
	case backup.SelfStale:
		add(AttentionSelfBackup, notify.Warning, "", "SheerGlass's own state was last backed up off-box over a day ago")
	default:
		add(AttentionSelfBackup, notify.Warning, "", "it is not known whether SheerGlass's own state is backed up off-box")
	}
	switch c := o.Certificate; c.State {
	case CertExpiring:
		verb := "expires "
		if !c.Expires.After(now) {
			verb = "expired "
		}
		m := "the public entry's certificate " + verb + c.Expires.UTC().Format(time.DateOnly)
		if c.LastTryFailed {
			m += "; the last try to read it failed"
		}
		add(AttentionCertificate, notify.CertExpiring.Severity(), "", m)
	case CertUnreadable:
		m := "the public entry's certificate could not be read"
		if !c.Expires.IsZero() {
			m += "; when last read, it was to expire " + c.Expires.UTC().Format(time.DateOnly)
		}
		add(AttentionCertificate, notify.Warning, "", m)
	}
	for _, n := range o.Nodes {
		if n.Online && n.Behind {
			add(AttentionVersion, notify.Warning, n.Name, "node "+n.Name+": its agent is "+n.Agent+", older than the server's "+s.version)
		}
	}
	for _, n := range o.Nodes {
		if n.PlainHTTP {
			add(AttentionInsecure, notify.NodeInsecure.Severity(), n.Name, plainFix(n.Name))
		}
	}
	for _, n := range o.Nodes {
		if n.cleanup != nil && !n.cleanup.OK {
			add(AttentionCleanup, notify.CleanupFailed.Severity(), n.Name, notify.Title(notify.Event{Kind: notify.CleanupFailed, NodeName: n.Name}))
		}
	}
	switch k := len(o.NoAuthenticator); {
	case k == 1:
		add(AttentionAuthenticator, notify.Warning, "", "1 account has no authenticator")
	case k > 1:
		add(AttentionAuthenticator, notify.Warning, "", fmt.Sprintf("%d accounts have no authenticator", k))
	}
	slices.SortStableFunc(out, func(a, b PlatformAttention) int {
		critical := func(x PlatformAttention) int {
			if x.Severity == string(notify.Critical) {
				return 0
			}
			return 1
		}
		return critical(a) - critical(b)
	})
	return out
}

// dockerSilentMessage says that Docker doesn't answer on n, and how full its
// fullest disk was when that was at least at the warning: a full disk stops
// Docker.
func dockerSilentMessage(n PlatformNode) string {
	m := "node " + n.Name + ": Docker does not answer there, so its disks and containers can't be read until it does"
	var worst PlatformDisk
	for _, d := range n.Disks {
		if worst.TotalBytes == 0 || d.full() > worst.full() {
			worst = d
		}
	}
	if pct, sev, _ := diskLevel(worst.UsedBytes, worst.TotalBytes); sev != "" {
		m += fmt.Sprintf("; its %s disk was %d%% full when last read, which may be the cause", worst.Name, pct)
	}
	return m
}

// The HTTP handlers.

// handlePlatformOverview answers GET /v1/platform/overview.
func (s *Server) handlePlatformOverview(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.PlatformOverview(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handlePlatformNode answers GET /v1/platform/nodes/{node}.
func (s *Server) handlePlatformNode(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.PlatformNodeDetail(r.Context(), p.as(r.Context()), r.PathValue("node"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// looseSettingsAttention is an item for each setting of an organisation
// that is stored in a form a save now refuses (settings.Snapshot.Loose):
// it is used as it was read before, and saving it again writes it as a
// save does. It names the organisation and the setting, never the value.
func (s *Service) looseSettingsAttention(ctx context.Context, orgs []store.Org) []PlatformAttention {
	var out []PlatformAttention
	for _, o := range orgs {
		snap, err := s.settings.For(ctx, o.ID)
		if err != nil {
			continue // an organisation whose settings can't be read says so where they are used
		}
		for _, k := range snap.Loose {
			out = append(out, PlatformAttention{Kind: AttentionSettings, Severity: string(notify.Warning),
				Message: "organisation " + o.Slug + ": setting " + k + " is stored in a form a save now refuses (a key in another case, or given twice); it is used as it was read before: save it again"})
		}
	}
	return out
}

// encryptionAttention is an item for each thing left to do for the
// encryption at rest (EncryptionView.Facts), as warnings: the encryption
// page says how. A view that can't be read is one item; the overview goes on.
func (s *Service) encryptionAttention(ctx context.Context, a Actor, now time.Time) []PlatformAttention {
	v, err := s.Encryption(ctx, a)
	if err != nil {
		LogInternal("platform overview: encryption", err)
		return []PlatformAttention{{Kind: AttentionEncryption, Severity: string(notify.Warning),
			Message: "what is left to do for the encryption at rest could not be read"}}
	}
	var out []PlatformAttention
	for _, f := range v.Facts(now) {
		if f.Kind == FactTodo {
			out = append(out, PlatformAttention{Kind: AttentionEncryption, Severity: string(notify.Warning), Message: f.State})
		}
	}
	return out
}
