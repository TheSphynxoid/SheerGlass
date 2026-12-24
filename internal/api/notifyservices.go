package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The service watch reads each online node's latest report (each report
// replaces the stored one) and raises, for each container of the node's
// assignment:
//
//   - service.down when it is not running (nor restarting under its
//     restart policy), or absent from a report that lists the node's
//     containers, for serviceRecheck;
//   - service.restarting when its restart count rose by more than
//     restartLimit within restartWindow;
//   - service.unhealthy when its health check says unhealthy for
//     serviceRecheck while it is not down;
//   - service.recovered once all three clear: running, healthy or with no
//     check, and no restart for restartWindow.
//
// A report that could not list the containers (containers_unknown) says
// nothing about them: no condition is raised, closed or timed from it. A
// report older than reportStaleAfter says nothing either, nor one made before
// SheerGlass started (what changed while it was stopped is in the next, which
// the node is asked for at its first poll), and one of a generation older
// than the node's assignment says nothing about the containers it does not
// list (the agent has not applied the assignment that names them yet). A node
// that is applying an assignment sends no report until it is done, so its
// last one says how it was before: nothing is raised from it, and the down
// and unhealthy timers of all its containers pause. They go on from where
// they were once it is done, unless its next report shows the container up:
// the time reported down between two applies adds up, so a node often at
// work (for another organisation, say) hides nothing for good. The pause
// lasts for nodeWorkMax from when it was given the assignment, or for as
// long as its agent says that it applies it, and never past applyHoldMax
// without a break, whatever the agent says. An app on whose containers work
// is being done on purpose (a deployment running, a rename, a move or the live prefix
// rename) raises nothing, and its timers restart, for onPurposeMax from the
// work's start: work that never ends hides nothing for good. After a failed
// deployment, a container that is not running raises no service.down
// (deploy.failed alerted already) for failedHoldMax, or until a report shows
// it running or a newer deployment is made. Sent after that, service.down
// names the failed deployment, when the container is known to have been down
// since it (downSince). The box's own (_platform)
// containers are not watched. A node that is not online is left to node.down.
//
// A service incident whose container is no longer in its app's fragments
// (the service was removed, the app moved to another node, deleted or
// moved to another organisation) is closed silently, with no recovery:
// nothing recovered, and its people know. Its watch state is dropped.
//
// The disk watch raises disk.low, a box event, for a node's Docker or
// data filesystem at diskWarnPercent (a warning) or diskCritPercent
// (critical), repeated daily while it holds.
//
// Like the other watches, a condition is raised on every check while it
// holds, and a recovery on every check while it is clear, through
// raiseIfDue: notify.Decide alone decides what is sent.

// Service and disk watch values.
const (
	// serviceRecheck is how long a down or unhealthy container must stay
	// so before it is raised.
	serviceRecheck = 2 * time.Minute
	// restartWindow and restartLimit: more than restartLimit restarts
	// within restartWindow is service.restarting.
	restartWindow = 10 * time.Minute
	restartLimit  = 3
	// diskWarnPercent and diskCritPercent are the use of a filesystem at
	// which disk.low is raised as a warning, and as critical.
	diskWarnPercent = 85
	diskCritPercent = 95
	// reportStaleAfter is how old a node's stored report may be and still
	// be read. An agent reports on every change and at least every 10
	// minutes (its heartbeat), so two heartbeats and a margin; a node that
	// stopped polling is node.down's.
	reportStaleAfter = 25 * time.Minute
	// onPurposeMax is how long after it started a deployment, a rename or
	// a move keeps its app's containers from alerting. Longer work is
	// watched as usual. An image pull that takes longer raises nothing by
	// that: the node reports nothing while it applies, and its last report
	// shows the old containers running.
	onPurposeMax = 15 * time.Minute
	// applyHoldMax is how long a node may be at work without a break before
	// its reports are read as usual. The agent itself stops saying that it
	// applies after as long; this bound does not rely on it.
	applyHoldMax = 2 * time.Hour
	// applyStuckAfter is how long a node may be at work without a break
	// before node.apply_stuck is raised: past what an apply takes, a pull
	// of up to an hour included (runtime/docker's DefaultPullMax), while a
	// pull the registry stops sending is given up after 5 minutes
	// (DefaultPullStall). The
	// node polls meanwhile, so it is not down; its organisations' deploys,
	// runs and backups there wait.
	applyStuckAfter = 90 * time.Minute
	// applyStuckBreak is the break between two applies that ends a streak
	// of work: shorter ones do not, so a node whose every apply ends, but
	// that applies again soon after for long, is found stuck too.
	applyStuckBreak = 15 * time.Minute
	// failedHoldMax is how long after it failed a deployment holds back its
	// down containers' service.down. It is deploy.failed's window: a second
	// failure within it is not sent, so what it took down must be.
	failedHoldMax = 15 * time.Minute
)

// svcData is a container's watch state beside its down timer (the state's
// PendingSince), in the Data of its key svc/<app id>/<container>.
//
// Count is the last restart count read, Known whether it was read at all
// (an agent older than the field sends none, and its count is not 0);
// Incs are the increases seen, as [unix seconds, increase], within
// restartWindow; UnhealthySince is when the container was first read
// unhealthy, in unix nanoseconds (0: it is not). DownFor and UnhealthyFor
// are what the two timers had counted, in nanoseconds, when the node's work
// paused them (0: not paused). UpAfter is the failed
// deployment after which the container was seen running: until it is,
// the failure holds its service.down. Node is the node the state was
// read on: the same container name on another node (the app moved)
// starts afresh.
type svcData struct {
	Node           string     `json:"node,omitempty"`
	Count          int        `json:"count"`
	Known          bool       `json:"known,omitempty"`
	Incs           [][2]int64 `json:"incs,omitempty"`
	UnhealthySince int64      `json:"unhealthy_since,omitempty"`
	DownFor        int64      `json:"down_for,omitempty"`
	UnhealthyFor   int64      `json:"unhealthy_for,omitempty"`
	UpAfter        string     `json:"up_after,omitempty"`
	// Up says the container was read running last, and DownSeen when it was
	// first read down after that, in unix nanoseconds (0: it is not down, or
	// was never read running).
	Up       bool  `json:"up,omitempty"`
	DownSeen int64 `json:"down_seen,omitempty"`
}

// downSinceSlack is how long after a deployment failed its container may
// first be read down and still be down since then: two checks.
const downSinceSlack = time.Minute

// downSince reports whether the container of cs, which is down, has been so
// since dep failed: it stopped while dep ran, and was not read running
// after. With no exit time (the container is gone, or its agent sends none)
// it stopped between the check that read it running and the first that did
// not.
func (d svcData) downSince(dep store.Deployment, cs ContainerState) bool {
	if dep.ID == "" || d.UpAfter == dep.ID {
		return false
	}
	if !cs.FinishedAt.IsZero() {
		return !cs.FinishedAt.Before(dep.StartedAt) && !cs.FinishedAt.After(dep.FinishedAt)
	}
	seen := time.Unix(0, d.DownSeen) // long before dep when it is 0
	return !seen.Before(dep.StartedAt) && seen.Sub(dep.FinishedAt) <= downSinceSlack
}

// watchServices is the service and disk watch over every online node.
func (s *Service) watchServices(ctx context.Context, now time.Time) error {
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, n := range nodes {
		if !nodeOnline(n, now) {
			delete(s.watch.applying, n.ID)
			delete(s.watch.busy, n.ID)
			continue // offline: node.down speaks for it
		}
		// On every pass, whatever its report is good for: it counts how long
		// the node has been at work without a break.
		applying, err := s.nodeApplies(ctx, n, now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		body, at, err := s.st.NodeReportOf(ctx, n.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !reportFresh(at, s.watch.started, now) {
			continue // too old to say how the node is now
		}
		var rep Report
		if json.Unmarshal([]byte(body), &rep) != nil {
			continue
		}
		if err := s.watchDisks(ctx, n, rep, now); err != nil {
			errs = append(errs, fmt.Errorf("node %s: disks: %w", n.ID, err))
		}
		if err := s.watchNetworkConflicts(ctx, n, rep, now); err != nil {
			errs = append(errs, fmt.Errorf("node %s: networks: %w", n.ID, err))
		}
		if err := s.watchGivenUpPulls(ctx, n, rep, now); err != nil {
			errs = append(errs, fmt.Errorf("node %s: pulls: %w", n.ID, err))
		}
		if rep.ContainersUnknown {
			continue // no information about its containers
		}
		gen, err := s.st.AssignmentGeneration(ctx, n.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		orgs, err := s.st.NodeGrants(ctx, n.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, org := range orgs {
			if err := s.watchNodeServices(ctx, org, n, rep, rep.Generation >= gen, applying, now); err != nil {
				errs = append(errs, fmt.Errorf("node %s: services: %w", n.ID, err))
			}
		}
	}
	if err := s.closeGoneServices(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// reportFresh reports whether a report made at at still says how its node is
// at now: it is younger than reportStaleAfter and was made after SheerGlass
// started (zero: not known).
func reportFresh(at, started, now time.Time) bool {
	return now.Sub(at) < reportStaleAfter && !at.Before(started)
}

// nodeApplies reports whether n is applying an assignment, so that its
// report says how it was before: it has work it has not reported done
// (nodeWorks) or its agent says so, and that for less than applyHoldMax
// without a break.
func (s *Service) nodeApplies(ctx context.Context, n store.Node, now time.Time) (bool, error) {
	works, err := s.nodeWorks(ctx, n, now)
	if err != nil {
		return false, err
	}
	if _, applying := s.follow.alive(nodeKey(n.ID)); !works && !applying {
		delete(s.watch.applying, n.ID)
		s.noteWork(n.ID, false, now)
		return false, nil
	}
	s.noteWork(n.ID, true, now)
	since, ok := s.watch.applying[n.ID]
	if !ok || since.After(now) {
		if s.watch.applying == nil {
			s.watch.applying = map[string]time.Time{}
		}
		since = now
		s.watch.applying[n.ID] = since
	}
	return now.Sub(since) < applyHoldMax, nil
}

// workStreak is a node's work with no break of applyStuckBreak: how long
// the passes found it at work, the last pass that did, and whether the
// last pass did.
type workStreak struct {
	work     time.Duration
	lastWork time.Time
	lastPass time.Time
	working  bool
}

// noteWork notes a pass at now that found node nodeID at work or not.
func (s *Service) noteWork(nodeID string, working bool, now time.Time) {
	st := s.watch.busy[nodeID]
	if !working {
		if st == nil {
			return
		}
		if now.Sub(st.lastWork) >= applyStuckBreak {
			delete(s.watch.busy, nodeID)
			return
		}
		st.working, st.lastPass = false, now
		return
	}
	// Two passes that found it at work count the time between them, however
	// long: no pass found a break there.
	if st == nil || now.Before(st.lastPass) || !st.working && now.Sub(st.lastWork) >= applyStuckBreak {
		st = &workStreak{}
		if s.watch.busy == nil {
			s.watch.busy = map[string]*workStreak{}
		}
		s.watch.busy[nodeID] = st
	} else if st.working {
		st.work += now.Sub(st.lastPass)
	}
	st.working, st.lastWork, st.lastPass = true, now, now
}

// applyStuck reports whether node nodeID, as the last service watch found
// it, has been at work for applyStuckAfter at now, its applies' short
// breaks aside (noteWork).
func (s *Service) applyStuck(nodeID string, now time.Time) bool {
	st := s.watch.busy[nodeID]
	if st == nil {
		return false
	}
	work := st.work
	if st.working && now.After(st.lastPass) {
		work += now.Sub(st.lastPass) // it is at work still, as last found
	}
	return work >= applyStuckAfter
}

// serviceIncidents are the kinds closeGoneServices closes.
var serviceIncidents = []notify.Kind{notify.ServiceDown, notify.ServiceRestarting, notify.ServiceUnhealthy}

// closeGoneServices closes, in every organisation, the open service
// incidents whose app, node and service no fragment holds any more, with
// no recovery, and drops the watch state of containers no fragment holds
// on the node the state was read on.
// The fragments are read whatever the nodes' state: an offline node's
// services are still its app's.
func (s *Service) closeGoneServices(ctx context.Context) error {
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, o := range orgs {
		if err := closeGoneServicesOf(ctx, s.watchScope(o.ID)); err != nil {
			errs = append(errs, fmt.Errorf("org %s: %w", o.ID, err))
		}
	}
	return errors.Join(errs...)
}

// closeGoneServicesOf is closeGoneServices for sc's organisation. A
// fragment that does not parse holds what it held: nothing of its app is
// closed or dropped.
func closeGoneServicesOf(ctx context.Context, sc *store.Scoped) error {
	frags, err := fragmentRows(ctx, sc) // a damaged one does not parse below
	if err != nil {
		return err
	}
	ids := map[string]string{}
	subjects, containers, unread := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, fr := range frags {
		id, ok := ids[fr.app]
		if !ok {
			id, err = sc.AppIDByName(ctx, fr.app)
			if errors.Is(err, store.ErrNotFound) {
				id, err = "", nil
			}
			if err != nil {
				return err
			}
			ids[fr.app] = id
		}
		if id == "" {
			continue
		}
		var frag fragmentContainers
		if json.Unmarshal([]byte(fr.fragment), &frag) != nil {
			unread[id] = true
			continue
		}
		for _, c := range frag.Containers {
			subjects[id+"/"+fr.node+"/"+serviceOf(c.Name, c.Labels)] = true
			containers[id+"/"+fr.node+"/"+c.Name] = true
		}
	}
	for _, k := range serviceIncidents {
		sts, err := sc.NotifyStates(ctx, string(k)+"/")
		if err != nil {
			return err
		}
		for _, st := range sts {
			// <kind>/<app id>/<node>/<subject>
			parts := strings.SplitN(st.Key, "/", 4)
			if !st.Open || len(parts) != 4 || unread[parts[1]] || subjects[parts[1]+"/"+parts[2]+"/"+parts[3]] {
				continue
			}
			st.Open = false
			if err := sc.PutNotifyState(ctx, st); err != nil {
				return err
			}
		}
	}
	sts, err := sc.NotifyStates(ctx, "svc/")
	if err != nil {
		return err
	}
	for _, st := range sts {
		// svc/<app id>/<container>, read on the node its data names.
		id, name, _ := strings.Cut(strings.TrimPrefix(st.Key, "svc/"), "/")
		var d svcData
		_ = json.Unmarshal(st.Data, &d)
		if containers[id+"/"+d.Node+"/"+name] || unread[id] {
			continue
		}
		if err := sc.DeleteNotifyState(ctx, st.Key); err != nil {
			return err
		}
	}
	return nil
}

// serviceOf is the service (or resource) a fragment's container labelled
// l runs; its name when it has neither label.
func serviceOf(name string, l map[string]string) string {
	if svc := l[resolve.LabelService]; svc != "" {
		return svc
	}
	if res := l[resolve.LabelResource]; res != "" {
		return res
	}
	return name
}

// diskLevel is how full a filesystem is, in whole percent, and the severity
// disk.low has at that ("": none). ok is false for figures that say nothing.
func diskLevel(used, total int64) (pct int, sev notify.Severity, ok bool) {
	if total <= 0 || used < 0 {
		return 0, "", false
	}
	// In floating point: used*100 would overflow past 92 PB.
	pct = int(float64(used) * 100 / float64(total))
	switch {
	case pct >= diskCritPercent:
		sev = notify.Critical
	case pct >= diskWarnPercent:
		sev = notify.Warning
	}
	return pct, sev, true
}

// watchDisks raises disk.low for each of rep's filesystems at
// diskWarnPercent or more. A report with no figures (an older agent, a
// node that cannot measure them) raises nothing.
func (s *Service) watchDisks(ctx context.Context, n store.Node, rep Report, now time.Time) error {
	var errs []error
	for _, d := range rep.Disks {
		pct, sev, _ := diskLevel(d.UsedBytes, d.TotalBytes)
		if sev == "" {
			continue
		}
		e := notify.Event{Kind: notify.DiskLow, Box: true, Severity: sev, Node: n.ID, NodeName: n.Name,
			Subject: d.Name, Percent: pct, Link: "/nodes"}
		if err := s.raiseIfDue(ctx, s.watchScope(s.settings.DefaultOrg()), e, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// watchNetworkConflicts raises node.network_conflict for each network n
// reports in conflict (Report.NetworkConflicts), to the operators, naming
// the app whose network it is and the range. The node keeps the network as
// it is; the app's next deploy that pins the same range is refused
// (checkPinConflicts).
func (s *Service) watchNetworkConflicts(ctx context.Context, n store.Node, rep Report, now time.Time) error {
	if len(rep.NetworkConflicts) == 0 {
		return nil
	}
	whose, err := s.networkApps(ctx, n.ID)
	if err != nil {
		return err
	}
	var errs []error
	for _, c := range rep.NetworkConflicts {
		// A spec that pins nothing: Docker chose the range (a network made
		// before v0.20.0); nobody pinned it.
		w, ok := whose[c.Network]
		verb := " holds "
		if ok && w.pins {
			verb = " pins "
		}
		subject := "network " + c.Network + verb + c.Range
		if ok {
			subject = "app " + w.app + " of organisation " + w.org + ": network " + w.network + verb + c.Range
		}
		way := "with another free range pinned, or with none where it pins one now"
		if !ok || !w.pins {
			way = "with a free range pinned"
		}
		e := notify.Event{Kind: notify.NodeNetworkConflict, Box: true, Node: n.ID, NodeName: n.Name, Subject: subject, Link: "/platform",
			Body: "The node keeps the network as it is, so nothing stops, and sends no login or backup into its range; " +
				"the app's next deploy that pins the same range is refused. To free the range, the app's owner deploys it " +
				way + ": that deploy makes the network again, " +
				"which restarts the app's containers on it once (see \"A pinned range the node uses\" in docs/install.md)."}
		if err := s.raiseIfDue(ctx, s.watchScope(s.settings.DefaultOrg()), e, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// pullGivenUpBody is node.pull_given_up's text.
const pullGivenUpBody = "The node gave up having an image of this app: its registry sent too little of it, or did not answer, " +
	"for too long. The node's other work went on meanwhile; the app's deploy failed, and the app runs as it was. " +
	"The node " + pullRetryWhen + " If it keeps doing so, ask the app's owner to name an image their registry serves."

// imageWaitMax bounds the quiet of an app that waits for its image: a
// pull's own hour (runtime/docker's DefaultPullMax), and as long again for
// its turn among the node's pulls. After it the usual alerts apply, what
// the node says notwithstanding.
const imageWaitMax = 2 * time.Hour

// waitsQuietly reports whether a container of app whose reason is reason
// waits for its image (waitsForImage) under a deployment of app that
// started less than imageWaitMax before now: its being down is no
// incident yet.
func (s *Service) waitsQuietly(ctx context.Context, sc *store.Scoped, app, reason string, now time.Time) (bool, error) {
	if !waitsForImage(reason) {
		return false, nil
	}
	ds, err := sc.Deployments(ctx, app)
	if err != nil {
		return false, err
	}
	for _, d := range ds {
		if d.State == DeployRunning && now.Sub(d.StartedAt) < imageWaitMax {
			return true, nil
		}
	}
	return false, nil
}

// gaveUpImage reports whether reason, a container's in SheerGlass's words,
// is an image the node gave up just now.
func gaveUpImage(reason string) bool {
	for _, r := range []string{reasonPullGivenUp, reasonCheckGivenUp} {
		if _, end, ok := strings.Cut(r, "%s"); ok && strings.HasSuffix(reason, end) {
			return true
		}
	}
	return false
}

// waitsForImage reports whether reason, a container's in SheerGlass's
// words, says its app waits for an image the node is pulling: its deploy
// is under way, and its containers being down is no incident (the pull is
// bounded: runtime/docker's pull.go).
func waitsForImage(reason string) bool {
	rest, ok := strings.CutPrefix(reason, notAppliedYet)
	if !ok {
		return false
	}
	start, end, _ := strings.Cut(reasonPulling, "%s")
	return (strings.HasPrefix(rest, start) && strings.HasSuffix(rest, end)) || rest == reasonAppWaits || rest == reasonNetworkWaits
}

// watchGivenUpPulls raises node.pull_given_up to the operators, once a day
// per node and app, for each app whose containers n reports with a pull
// given up, naming the app and its organisation.
func (s *Service) watchGivenUpPulls(ctx context.Context, n store.Node, rep Report, now time.Time) error {
	var names []string
	for _, c := range rep.Containers {
		if gaveUpImage(c.Error) {
			names = append(names, c.Name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	whose, err := s.containerApps(ctx, n.ID)
	if err != nil {
		return err
	}
	seen := map[networkOwner]bool{}
	var errs []error
	for _, name := range names {
		w, ok := whose[name]
		if !ok || seen[w] {
			continue
		}
		seen[w] = true
		e := notify.Event{Kind: notify.NodePullGivenUp, Box: true, Node: n.ID, NodeName: n.Name,
			Subject: "app " + w.app + " of organisation " + w.org, Link: "/platform", Body: pullGivenUpBody}
		if err := s.raiseIfDue(ctx, s.watchScope(s.settings.DefaultOrg()), e, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// containerApps is, by name on node nodeID, whose each container of an app
// is (its organisation's slug and app), read as networkApps reads networks.
func (s *Service) containerApps(ctx context.Context, nodeID string) (map[string]networkOwner, error) {
	orgs, err := s.st.NodeGrants(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	out := map[string]networkOwner{}
	for _, org := range orgs {
		o, err := s.st.Org(ctx, org)
		if err != nil {
			return nil, err
		}
		rows, err := nodeFragmentRows(ctx, s.watchScope(org), nodeID)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			var f fragmentContainers
			if r.damaged != nil || json.Unmarshal([]byte(r.fragment), &f) != nil {
				continue
			}
			for _, c := range f.Containers {
				for _, name := range []string{c.Name, c.PriorName} {
					if name != "" {
						out[name] = networkOwner{org: o.Slug, app: r.app}
					}
				}
			}
		}
	}
	return out, nil
}

// networkOwner is whose a network on a node is: the organisation's slug,
// the app, the network's name in its spec and whether its spec pins a
// range (networkApps only).
type networkOwner struct {
	org, app, network string
	pins              bool
}

// networkApps is, by name on node nodeID, whose each network of an app is,
// read from every granted organisation's fragments there. A fragment that
// can't be opened names none of its networks.
func (s *Service) networkApps(ctx context.Context, nodeID string) (map[string]networkOwner, error) {
	orgs, err := s.st.NodeGrants(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	out := map[string]networkOwner{}
	for _, org := range orgs {
		o, err := s.st.Org(ctx, org)
		if err != nil {
			return nil, err
		}
		rows, err := nodeFragmentRows(ctx, s.watchScope(org), nodeID)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			var f model.Assignment
			if r.damaged != nil || json.Unmarshal([]byte(r.fragment), &f) != nil {
				continue
			}
			for _, nw := range f.Networks {
				short := nw.Labels[resolve.LabelNetwork]
				if short == "" {
					short = nw.Name
				}
				out[nw.Name] = networkOwner{org: o.Slug, app: r.app, network: short,
					pins: nw.IPv4Subnet != "" || nw.IPv6Subnet != ""}
			}
		}
	}
	return out, nil
}

// fragmentContainers is what the service watch reads of a stored
// fragment: its containers' names and labels (never their env, which may
// hold sealed values).
type fragmentContainers struct {
	Containers []struct {
		Name      string            `json:"name"`
		PriorName string            `json:"prior_name"`
		Labels    map[string]string `json:"labels"`
	} `json:"containers"`
}

// watchNodeServices watches org's containers on node n, as rep lists
// them. current says rep is of the node's assignment's generation or a
// later one: a container it does not list is absent only then. applying says
// that n is applying, so rep is how it was before.
func (s *Service) watchNodeServices(ctx context.Context, org string, n store.Node, rep Report, current, applying bool, now time.Time) error {
	sc := s.watchScope(org)
	frags, err := nodeFragmentRows(ctx, sc, n.ID)
	if err != nil {
		return err
	}
	states := make(map[string]ContainerState, len(rep.Containers))
	for _, c := range rep.Containers {
		states[c.Name] = c
	}
	var errs []error
	for _, fr := range frags {
		if fr.app == resolve.PlatformApp {
			continue
		}
		if fr.damaged != nil {
			s.logDamaged(org, fr)
			continue
		}
		var frag fragmentContainers
		if err := json.Unmarshal([]byte(fr.fragment), &frag); err != nil {
			s.badFragment(org, fr, err)
			continue
		}
		delete(s.watch.badFrags, fragKey(org, fr)) // it parses (again)
		id, err := sc.AppIDByName(ctx, fr.app)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		onPurpose, failed, err := s.appWatchInfo(ctx, sc, id, fr.app, now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, c := range frag.Containers {
			if c.Labels[resolve.LabelRun] != "" || c.Labels[resolve.LabelApp] == resolve.PlatformApp {
				continue
			}
			svc := serviceOf(c.Name, c.Labels)
			cs, present := states[c.Name]
			if !present && c.PriorName != "" {
				cs, present = states[c.PriorName]
			}
			waiting, err := s.waitsQuietly(ctx, sc, fr.app, cs.Error, now)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			w := containerWatch{org: org, appID: id, app: fr.app, node: n, name: c.Name, service: svc,
				state: cs, present: present, current: current, countsKnown: len(rep.Disks) > 0,
				onPurpose: onPurpose || waiting, applying: applying, failedDeploy: failed}
			if err := s.watchContainer(ctx, sc, w, now); err != nil {
				errs = append(errs, fmt.Errorf("%s/%s: %w", fr.app, svc, err))
			}
		}
	}
	return errors.Join(errs...)
}

// appWatchInfo reports whether work is being done on the containers of app
// (with id) on purpose (onPurpose): a deployment running, a rename or a
// move, or the live prefix rename, begun less than onPurposeMax before now.
// Its containers going away or restarting then is no incident. failed is
// app's latest deployment when it failed (none, without an id, otherwise).
func (s *Service) appWatchInfo(ctx context.Context, sc *store.Scoped, id, app string, now time.Time) (onPurpose bool, failed store.Deployment, err error) {
	fresh := func(since time.Time) bool { return now.Sub(since) < onPurposeMax }
	state, since, err := sc.AppState(ctx, app)
	if err != nil {
		return false, store.Deployment{}, err
	}
	b, err := sc.AppBusy(ctx, app, time.Time{})
	if err != nil {
		return false, store.Deployment{}, err
	}
	// When a prefix rename was asked for is not kept: it counts from when
	// it was first seen pending, and one may wait for days.
	if !b.PrefixRename {
		delete(s.watch.renaming, id)
	} else if _, ok := s.watch.renaming[id]; !ok {
		if s.watch.renaming == nil {
			s.watch.renaming = map[string]time.Time{}
		}
		s.watch.renaming[id] = now
	}
	if (state != "" && fresh(since)) || (b.PrefixRename && fresh(s.watch.renaming[id])) {
		return true, store.Deployment{}, nil
	}
	ds, err := sc.DeploymentsLimit(ctx, app, 5) // newest first; a newer one ends a running one
	if err != nil {
		return false, store.Deployment{}, err
	}
	for _, d := range ds {
		if d.State == DeployRunning {
			return fresh(d.StartedAt), store.Deployment{}, nil
		}
	}
	if len(ds) > 0 && ds[0].State == DeployFailed {
		failed = ds[0]
	}
	return false, failed, nil
}

// fragKey is watchState.badFrags' key of org's fragment fr.
func fragKey(org string, fr fragmentRow) string { return org + "/" + fr.app + "/" + fr.node }

// badFragment logs, once per version of the fragment, that org's fragment
// fr does not parse: the watch skips it on every tick.
func (s *Service) badFragment(org string, fr fragmentRow, err error) {
	sum := sha256.Sum256([]byte(fr.fragment))
	key, version := fragKey(org, fr), hex.EncodeToString(sum[:])
	if s.watch.badFrags == nil {
		s.watch.badFrags = map[string]string{}
	}
	if s.watch.badFrags[key] == version {
		return
	}
	s.watch.badFrags[key] = version
	// A parse error names a position and a type, never the fragment's values.
	log.Printf("sheerglassd: notify: the fragment of app %s on node %s does not parse; its services are not watched: %v",
		fr.app, fr.node, err)
}

// containerWatch is one container of the node's assignment, and what the
// node's report says of it.
type containerWatch struct {
	org, appID, app string
	node            store.Node
	name, service   string
	state           ContainerState
	present         bool
	// current says the report is of the node's assignment's generation:
	// a container it does not list is absent only then.
	current bool
	// countsKnown says the report comes from an agent that reports
	// restart counts (it reports disks too), so a count of 0 is 0. From
	// an older agent a 0 is unknown.
	countsKnown bool
	// onPurpose says work is being done on the app's containers, applying
	// that the node is at work, so the state is from before.
	onPurpose, applying bool
	// failedDeploy is the app's latest deployment when it failed.
	failedDeploy store.Deployment
}

// conditionTimer is the timer of a condition after a pass at now: since
// when it counts, and while it is paused, what it had counted in
// nanoseconds. A condition that does not hold has none. One that goes on
// after a pause starts as if it had begun that long ago.
func conditionTimer(since time.Time, counted int64, holds, paused bool, now time.Time) (time.Time, int64) {
	running := !since.IsZero() && !since.After(now)
	switch {
	case !holds:
		return time.Time{}, 0
	case paused && running:
		return time.Time{}, int64(now.Sub(since))
	case paused:
		return time.Time{}, counted
	case running:
		return since, 0
	}
	return now.Add(-time.Duration(counted)), 0
}

// watchContainer updates w's container's state key and raises what holds.
func (s *Service) watchContainer(ctx context.Context, sc *store.Scoped, w containerWatch, now time.Time) error {
	if !w.present && !w.current {
		// Not listed by a report older than the assignment: unknown.
		return nil
	}
	key := "svc/" + w.appID + "/" + w.name
	st, found, err := sc.NotifyStateOf(ctx, key)
	if err != nil {
		return err
	}
	var d svcData
	if found && len(st.Data) > 0 && json.Unmarshal(st.Data, &d) != nil {
		d = svcData{}
	}
	prev := st
	prevData, _ := json.Marshal(d)
	st.Key = key
	if d.Node != w.node.ID {
		// Another node's state, or none yet: start afresh here.
		d, st.PendingSince = svcData{Node: w.node.ID}, time.Time{}
	}

	cs := w.state
	// Restarts: an increase over the last count read is recorded with its
	// time. A count that fell (a new container) only resets the base.
	if w.present && (cs.RestartCount > 0 || w.countsKnown) {
		if d.Known && cs.RestartCount > d.Count && !w.onPurpose && !w.applying {
			d.Incs = append(d.Incs, [2]int64{now.Unix(), int64(cs.RestartCount - d.Count)})
		}
		d.Count, d.Known = cs.RestartCount, true
	}
	cut := now.Add(-restartWindow).Unix()
	d.Incs = slices.DeleteFunc(d.Incs, func(in [2]int64) bool { return in[0] <= cut || in[0] > now.Unix() })
	var restarts int64
	for _, in := range d.Incs {
		restarts += in[1]
	}
	if len(d.Incs) == 0 {
		d.Incs = nil
	}

	down := !w.present || (cs.State != StateRunning && cs.State != "restarting")
	// Docker calls every stopped or paused container with a check unhealthy:
	// that one is down, and alerts as that alone.
	unhealthy := !down && cs.Health == "unhealthy"
	// Lately after a failed deployment, its down containers were alerted as
	// deploy.failed: held until one is seen running.
	up := w.present && cs.State == StateRunning
	heldByFailure := false
	if w.failedDeploy.ID != "" && d.UpAfter != w.failedDeploy.ID {
		if up {
			d.UpAfter = w.failedDeploy.ID
		} else {
			heldByFailure = now.Sub(w.failedDeploy.FinishedAt) < failedHoldMax
		}
	}
	switch {
	case up:
		d.Up, d.DownSeen = true, 0
	case down && d.Up:
		d.Up, d.DownSeen = false, now.UnixNano()
	}
	st.PendingSince, d.DownFor = conditionTimer(st.PendingSince, d.DownFor, down && !w.onPurpose && !heldByFailure, w.applying, now)
	var unhealthySince time.Time
	if d.UnhealthySince != 0 {
		unhealthySince = time.Unix(0, d.UnhealthySince)
	}
	unhealthySince, d.UnhealthyFor = conditionTimer(unhealthySince, d.UnhealthyFor, unhealthy && !w.onPurpose, w.applying, now)
	d.UnhealthySince = 0
	if !unhealthySince.IsZero() {
		d.UnhealthySince = unhealthySince.UnixNano()
	}

	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if !found || !prev.PendingSince.Equal(st.PendingSince) || !bytes.Equal(prevData, data) {
		st.Data = data
		if err := sc.PutNotifyState(ctx, st); err != nil {
			return err
		}
	}
	if w.onPurpose || w.applying {
		return nil
	}

	base := notify.Event{Org: w.org, AppID: w.appID, App: w.app, Node: w.node.ID, NodeName: w.node.Name,
		Subject: w.service, Link: "/apps/" + w.app}
	var raise []notify.Event
	if down && !heldByFailure && now.Sub(st.PendingSince) >= serviceRecheck {
		e := base
		e.Kind = notify.ServiceDown
		var said []string
		if d.downSince(w.failedDeploy, cs) {
			said = append(said, fmt.Sprintf("Down since deployment %s failed.", w.failedDeploy.ID))
		}
		if !cs.FinishedAt.IsZero() {
			// The agent sends the exit code with the time it exited.
			said = append(said, fmt.Sprintf("Last exit: code %d at %s.", cs.ExitCode, cs.FinishedAt.UTC().Format(time.RFC3339)))
		}
		e.Body = strings.Join(said, " ")
		raise = append(raise, e)
	}
	if restarts > restartLimit {
		e := base
		e.Kind = notify.ServiceRestarting
		e.Body = fmt.Sprintf("%d restarts in the last %d minutes.", restarts, int(restartWindow/time.Minute))
		raise = append(raise, e)
	}
	if unhealthy && now.Sub(time.Unix(0, d.UnhealthySince)) >= serviceRecheck {
		e := base
		e.Kind = notify.ServiceUnhealthy
		raise = append(raise, e)
	}
	if !down && (cs.Health == "" || cs.Health == HealthOK) && len(d.Incs) == 0 {
		e := base
		e.Kind = notify.ServiceRecovered // the router sets Clears
		raise = append(raise, e)
	}
	var errs []error
	for _, e := range raise {
		if err := s.raiseIfDue(ctx, sc, e, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
