package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// The watcher raises the events no job raises: a node that stopped
// polling and its return, a service down, restarting or unhealthy and
// its recovery, a disk filling up (notifyservices.go, from the nodes'
// reports), a backup that did not run, a token about to
// expire, the public entry's certificate about to expire, a newer
// release, and a known security problem of the running version
// (security.go). sheerglassd's notification loop calls NotifyWatch every 30
// seconds, before it routes, so what the watcher raises is routed in the
// same pass.
//
// A watcher raises a condition on every check while it holds, and a
// recovery on every check while the condition's key is open: notify.Decide
// alone decides what is sent. To keep the outbox from filling with events
// the router would only suppress, a check asks Decide first, over the
// key's stored state, and raises only what Decide would send now (watchDue);
// the router asks it again when it routes.

// Watch timings.
const (
	// nodeDownAfter is how long a node may go without polling before it is
	// down (plan ruling 11: the 3 minutes are the recheck).
	nodeDownAfter = 3 * time.Minute
	// nodeWorkMax is how long a node that was given work (an assignment
	// newer than the one it last reported) may be silent before it is down,
	// when its agent is not known to poll on while it applies (aliveMark):
	// one older than v0.18.0 does not, and pulling a large image takes it
	// longer than nodeDownAfter. After SheerGlass starts that is every
	// agent, until its first poll.
	nodeWorkMax = 30 * time.Minute
	// nodeAliveWithin is how lately a node that waits for work polled: a
	// poll lasts 30 seconds.
	nodeAliveWithin = 90 * time.Second
	// backupGrace is how long past its schedule's period a backup may go
	// without a run before it is missed (plan ruling 12: the node's time
	// zone is not known, so a day and two hours).
	backupGrace = 26 * time.Hour
	// tokenWarnBefore and certWarnBefore are how long before its expiry a
	// token or the certificate is reported.
	tokenWarnBefore = 7 * 24 * time.Hour
	certWarnBefore  = 14 * 24 * time.Hour

	// How often each periodic watch runs; nodes are watched on every call.
	backupsEvery  = 10 * time.Minute
	tokensEvery   = time.Hour
	certEvery     = 6 * time.Hour
	releasesEvery = time.Hour
	// certRetry is how soon a failed read of the certificate is tried again:
	// after a reboot the entry may start later than SheerGlass.
	certRetry = 10 * time.Minute

	// watchBound bounds each watch, and certDialTimeout the certificate's
	// dial and handshake, so a watch never holds the loop up for long.
	watchBound      = 20 * time.Second
	certDialTimeout = 5 * time.Second

	// defaultCertAddr is where the public entry's Caddy serves in direct
	// mode: the box is the ingress node (plan ruling 13).
	defaultCertAddr = "127.0.0.1:443"
)

// watchState is the watcher's memory: when each periodic watch last ran
// (on the times NotifyWatch was given), kept in memory only, so a restart
// runs them all once. started is its first pass: what was silent while
// SheerGlass itself was not running is not held against a node. mu keeps two calls from running at once; a call
// that finds one running returns at once.
type watchState struct {
	mu      sync.Mutex
	started time.Time
	last    map[string]time.Time
	// working is, per node, since when it has work it has not reported
	// done; renaming, per app id, since when a prefix rename of the app's
	// containers is pending.
	working, renaming map[string]time.Time
	// applying is, per node, since when every pass found it at work
	// (nodeApplies).
	applying map[string]time.Time
	// busy is, per node, its streak of work (nodeApplies): what applyStuck
	// counts, across the short breaks between applies.
	busy map[string]*workStreak
	// certFailing is set after a failed certificate check was logged, so a
	// box whose entry is down logs it once, until a check succeeds.
	certFailing bool
	// certAddr, when set (tests), is where the certificate is read in place
	// of defaultCertAddr.
	certAddr string
	// badFrags is, per org/app/node, the hash of the fragment the service
	// watch last logged as not parsing, so each version is logged once.
	badFrags map[string]string
}

// watchView is what the operator's overview reads of the watcher, so that it
// says what the alerts say. It has a lock of its own: a pass holds
// watchState.mu while it dials and writes.
type watchView struct {
	mu sync.Mutex
	// started is watchState.started.
	started time.Time
	// works are the nodes at work (nodeWorks) in the last pass, and stuck
	// those at work for applyStuckAfter (node.apply_stuck).
	works, stuck map[string]bool
	cert         certReading
}

// certReading is what is known of the certificate the public entry serves
// for host: last tried at triedAt, last read at readAt (zero: never), when it
// was to expire at notAfter. The zero value: nothing.
type certReading struct {
	host                      string
	triedAt, readAt, notAfter time.Time
}

// failed reports whether the last try could not read it.
func (r certReading) failed() bool { return !r.readAt.Equal(r.triedAt) }

// certHost is the host whose certificate the box's own entry serves: ""
// unless the entry is in direct mode.
func certHost(snap *settings.Snapshot) string {
	if snap.Public.Mode != settings.PublicDirect {
		return ""
	}
	return snap.Public.Hostname
}

// certMoved reports whether the last reading is of another host than the
// entry's now: the entry's host or mode changed, so it is read at once.
func (s *Service) certMoved(ctx context.Context) bool {
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	return err == nil && certHost(snap) != s.view.certificate().host
}

func (v *watchView) set(f func(v *watchView)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	f(v)
}

func (v *watchView) startedAt() time.Time {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.started
}

func (v *watchView) worksAt(nodeID string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.works[nodeID]
}

func (v *watchView) stuckAt(nodeID string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.stuck[nodeID]
}

func (v *watchView) certificate() certReading {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.cert
}

// due reports whether the watch name, run every every, is due at now, and
// if so notes that it ran. A clock that went back makes it due.
func (w *watchState) due(name string, every time.Duration, now time.Time) bool {
	if w.last == nil {
		w.last = map[string]time.Time{}
	}
	last, ok := w.last[name]
	if ok && !now.Before(last) && now.Sub(last) < every {
		return false
	}
	w.last[name] = now
	return true
}

// NotifyWatch is one pass of the watcher at now. It is SheerGlass's own
// work, run by sheerglassd's notification loop. Each watch is bounded and
// recovers its own panics; a failed watch does not stop the others, and
// what it raises it raises through raise, which never fails. A call made
// while another runs returns at once.
func (s *Service) NotifyWatch(ctx context.Context, now time.Time) error {
	if !s.watch.mu.TryLock() {
		return nil
	}
	defer s.watch.mu.Unlock()
	if s.watch.started.IsZero() || now.Before(s.watch.started) {
		s.watch.started = now
	}
	s.view.set(func(v *watchView) { v.started = s.watch.started })
	var errs []error
	run := func(name string, every time.Duration, f func(context.Context, time.Time) error) {
		if every > 0 && !s.watch.due(name, every, now) {
			return
		}
		if err := s.watchSafely(ctx, name, now, f); err != nil {
			errs = append(errs, err)
		}
	}
	run("nodes", 0, s.watchNodes)
	run("services", 0, s.watchServices)
	run("backups", backupsEvery, s.watchBackups)
	run("tokens", tokensEvery, s.watchTokens)
	every := certEvery
	if s.watch.certFailing {
		every = certRetry
	}
	if s.certMoved(ctx) {
		delete(s.watch.last, "cert")
	}
	run("cert", every, s.watchCert)
	run("direct", directEvery, s.watchDirect)
	run("releases", releasesEvery, s.watchReleases)
	run("plain-backups", releasesEvery, s.watchPlainBackups)
	run("scrub", releasesEvery, s.watchScrub)
	run("security", securityEvery, s.watchSecurity)
	return errors.Join(errs...)
}

// watchSafely runs one watch, bounded by watchBound, and turns a panic in
// it into an error: the watcher never takes the server down.
func (s *Service) watchSafely(ctx context.Context, name string, now time.Time, f func(context.Context, time.Time) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			// The value may quote what was read: never logged.
			err = fmt.Errorf("notify: watch %s panicked", name)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, watchBound)
	defer cancel()
	if err := f(ctx, now); err != nil {
		return fmt.Errorf("notify: watch %s: %w", name, err)
	}
	return nil
}

// watchScope is the watcher's handle on every app of org: it reads the
// throttle's states, the backup runs of every app on a node and the
// organisation's tokens, as the box itself.
func (s *Service) watchScope(org string) *store.Scoped {
	return s.systemScope(org)
}

// watchDue reports whether e, raised now, would be sent: notify.Decide
// over its key's stored state in sc (for a recovery: whether any key it
// closes is open, and clears, the highest severity among the open ones).
// A watcher raises only what is due, so an open condition checked every
// 30 seconds does not fill the outbox with events the router would
// suppress.
func watchDue(ctx context.Context, sc *store.Scoped, e notify.Event, now time.Time) (due bool, clears notify.Severity, err error) {
	if e.Kind.IsRecovery() {
		for _, k := range e.ClearsKeys() {
			st, found, err := sc.NotifyStateOf(ctx, throttleKey(e, k))
			if err != nil {
				return false, "", err
			}
			if found && st.Open {
				due, clears = true, notify.Max(clears, notify.Severity(st.Severity))
			}
		}
		return due, clears, nil
	}
	st, found, err := sc.NotifyStateOf(ctx, throttleKey(e, e.Key()))
	if err != nil {
		return false, "", err
	}
	send, _ := notify.Decide(notify.State{Open: st.Open, Severity: notify.Severity(st.Severity), LastSentAt: st.LastSentAt}, found, e, now)
	return send, "", nil
}

// raiseIfDue raises e at now, of sc's organisation, when watchDue says
// it would be sent. A recovery raised with no Clears carries the severity
// of the incident it closes (the router sets it again when it routes).
func (s *Service) raiseIfDue(ctx context.Context, sc *store.Scoped, e notify.Event, now time.Time) error {
	if e.Kind.Scope() == notify.ScopeBox {
		e.Box = true
	}
	if e.Severity == "" {
		e.Severity = e.Kind.Severity()
	}
	ok, clears, err := watchDue(ctx, sc, e, now)
	if err != nil || !ok {
		return err
	}
	if e.Clears == "" {
		e.Clears = clears
	}
	e.At = now
	e.Title = notify.Title(e)
	s.raise(ctx, nil, e)
	return nil
}

// nodeWorks reports whether n may be applying what it was given: its assignment is newer than the one it last
// reported (applied or refused), and it was given it, alive, less than
// nodeWorkMax ago. However many assignments follow, the time runs from the
// first. The first pass after a restart cannot tell when that was: the
// node's last poll stands in for it.
func (s *Service) nodeWorks(ctx context.Context, n store.Node, now time.Time) (bool, error) {
	gen, err := s.st.AssignmentGeneration(ctx, n.ID)
	if err != nil {
		return false, err
	}
	var rep struct {
		Generation int64 `json:"generation"`
		Seen       int64 `json:"seen"`
	}
	body, _, err := s.st.NodeReportOf(ctx, n.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) && !unreadable(err) {
		return false, err
	}
	if unreadable(err) || err == nil && json.Unmarshal([]byte(body), &rep) != nil {
		rep.Generation = gen // it says nothing: no reason to wait
	}
	if max(rep.Generation, rep.Seen) >= gen {
		delete(s.watch.working, n.ID)
		return false, nil
	}
	since, ok := s.watch.working[n.ID]
	if !ok {
		switch {
		case now.Sub(n.LastSeen) < nodeAliveWithin:
			since = now
		case now.Equal(s.watch.started):
			since = n.LastSeen
		default:
			return false, nil // it was silent before it was given any
		}
		if s.watch.working == nil {
			s.watch.working = map[string]time.Time{}
		}
		s.watch.working[n.ID] = since
	}
	return now.Sub(since) < nodeWorkMax, nil
}

// applyStuckBody is node.apply_stuck's text.
const applyStuckBody = "The node has spent 90 minutes applying its assignment, with no break of 15 minutes, and polls meanwhile: deploys, runs and backups " +
	"of every organisation on it wait until it is done. A pull that makes no progress is given up on its own. If this goes on, " +
	"an operator reads the agent's journal on the node (journalctl -u sheerglass-agent) and restarts the agent " +
	"(sudo systemctl restart sheerglass-agent), which keeps every container that is as it should be."

// nodeSilent reports whether a node last seen at seen has been silent for so
// long at now that it is down. One that never polled is not watched.
func nodeSilent(seen, now time.Time) bool {
	return !seen.IsZero() && now.Sub(seen) >= nodeDownAfter
}

// downHeld reports whether nothing is said yet of a silent node at now:
// SheerGlass started (started) less than nodeDownAfter ago, or the node is at
// work (works) and its agent doesn't poll meanwhile.
func (s *Service) downHeld(nodeID string, works bool, started, now time.Time) bool {
	pollsOn, _ := s.follow.alive(nodeKey(nodeID))
	return (works && !pollsOn) || now.Sub(started) < nodeDownAfter
}

// bestEffort reports whether n is a node that may sleep.
func bestEffort(n store.Node) bool { return n.Availability == "best-effort" }

// downSeverity is node.down's severity: a best-effort node is down as a
// warning.
func downSeverity(bestEffort bool) notify.Severity {
	if bestEffort {
		return notify.Warning
	}
	return notify.NodeDown.Severity()
}

// watchNodes raises node.down to every organisation granted a node that
// has not polled for nodeDownAfter (critical; a warning for a best-effort
// node), and node.recovered once it polls again. A node that never polled
// is not watched. The time SheerGlass was not running counts for nothing:
// after a start, a node has nodeDownAfter to poll again. Nor does that of
// a node at work (nodeWorks) whose agent does not poll meanwhile. Until either is over nothing is said of a
// silent node, not that it is back either. A node that polls, but has been
// applying its assignment for applyStuckAfter, is node.apply_stuck (a
// warning) instead of back: what its organisations ask of it waits, and
// node.recovered closes it once it is done.
func (s *Service) watchNodes(ctx context.Context, now time.Time) error {
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return err
	}
	var errs []error
	atWork, stuck := map[string]bool{}, map[string]bool{}
	defer func() { s.view.set(func(v *watchView) { v.works, v.stuck = atWork, stuck }) }()
	for _, n := range nodes {
		if n.LastSeen.IsZero() {
			continue
		}
		orgs, err := s.st.NodeGrants(ctx, n.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		works, err := s.nodeWorks(ctx, n, now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		atWork[n.ID] = works
		kind := notify.NodeRecovered
		if nodeSilent(n.LastSeen, now) {
			if s.downHeld(n.ID, works, s.watch.started, now) {
				continue
			}
			kind = notify.NodeDown
		} else if s.applyStuck(n.ID, now) {
			kind = notify.NodeApplyStuck
			stuck[n.ID] = true
		}
		sev := downSeverity(bestEffort(n))
		for _, org := range orgs {
			e := notify.Event{Kind: kind, Org: org, Node: n.ID, NodeName: n.Name, Link: "/nodes"}
			if kind == notify.NodeDown {
				e.Severity = sev
			} else if kind == notify.NodeApplyStuck {
				e.Body = applyStuckBody
			} else {
				// The router sets it to the open alert's severity.
				e.Clears = sev
			}
			if err := s.raiseIfDue(ctx, s.watchScope(org), e, now); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// watchBackups raises backup.missed for each target of each backup job on
// the nodes, of a job that is not turned off, whose last backup run to the
// target is older than its schedule's period and backupGrace (plan ruling
// 12). With no run yet, the first time the watcher saw the job and target
// stands in for the last run, kept in the state key
// seen/<app id>/<resource>@<target>. The subject is <resource>@<target>,
// as backup.failed's, so backup.recovered closes it.
func (s *Service) watchBackups(ctx context.Context, now time.Time) error {
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return err
	}
	var errs []error
	done := map[string]bool{}
	for _, n := range nodes {
		a, err := s.assignment(ctx, n.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if a == nil {
			continue
		}
		for _, j := range a.Backups {
			// A job names its app by its data name.
			k := j.Org + "\x00" + j.App + "\x00" + j.Resource
			if j.Off || done[k] {
				continue
			}
			done[k] = true
			targets := make([]string, 0, len(j.Targets))
			for _, t := range j.Targets {
				targets = append(targets, t.Name)
			}
			if err := s.watchBackupJob(ctx, j.Org, j.App, j.Resource, j.Schedule, targets, now); err != nil {
				errs = append(errs, fmt.Errorf("backup job %s/%s: %w", j.App, j.Resource, err))
			}
		}
	}
	return errors.Join(errs...)
}

// watchBackupJob checks one backup job of org: its app's data name,
// resource, schedule and targets' names.
func (s *Service) watchBackupJob(ctx context.Context, org, dataName, resource, schedule string, targets []string, now time.Time) error {
	if _, ok := schedulePeriod(schedule, now); !ok {
		return nil // a schedule the agent cannot run either
	}
	sc := s.watchScope(org)
	app, err := sc.AppByDataName(ctx, dataName)
	if errors.Is(err, store.ErrNotFound) {
		return nil // the app is gone; its jobs go with the next composition
	}
	if err != nil {
		return err
	}
	id, err := sc.AppIDByName(ctx, app)
	if err != nil {
		return err
	}
	rs, err := runs(ctx, sc, app, resource)
	if err != nil {
		return err
	}
	var errs []error
	for _, target := range targets {
		var last time.Time
		for _, r := range rs {
			if r.Target == target && r.Kind == backup.KindBackup && r.At.After(last) {
				last = r.At
			}
		}
		subject := resource + "@" + target
		if last.IsZero() {
			if last, err = firstSeen(ctx, sc, "seen/"+id+"/"+subject, now); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if !now.After(backupDue(schedule, last).Add(backupGrace)) {
			continue
		}
		e := notify.Event{Kind: notify.BackupMissed, Org: org, AppID: id, App: app, Subject: subject, Link: "/backups"}
		if err := s.raiseIfDue(ctx, sc, e, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// firstSeen is the time kept in sc's state key, stored as now when there
// is none.
func firstSeen(ctx context.Context, sc *store.Scoped, key string, now time.Time) (time.Time, error) {
	st, found, err := sc.NotifyStateOf(ctx, key)
	if err != nil {
		return time.Time{}, err
	}
	if found && !st.PendingSince.IsZero() {
		return st.PendingSince, nil
	}
	if err := sc.PutNotifyState(ctx, store.NotifyState{Key: key, PendingSince: now}); err != nil {
		return time.Time{}, err
	}
	return now, nil
}

// backupDue is when a backup of schedule is due after one at last: its
// period after last (as schedulePeriod measures it there), or its first fire
// after last, whichever is later. A schedule that skips days (weekdays only)
// is due at its next fire, not a day after the last.
func backupDue(schedule string, last time.Time) time.Time {
	period, ok := schedulePeriod(schedule, last)
	if !ok {
		return last
	}
	due := last.Add(period)
	if sched, err := cron.ParseStandard(schedule); err == nil {
		if ss, ok := sched.(*cron.SpecSchedule); ok && ss.Location == time.Local {
			ss.Location = time.UTC
		}
		if next := sched.Next(last.UTC()); next.After(due) {
			due = next
		}
	}
	return due
}

// schedulePeriod is the gap between two consecutive fires of a cron
// schedule after at, computed in UTC unless the schedule names its own
// zone (the node's zone is not known: backupGrace covers it). false for a
// schedule that does not parse or never fires.
func schedulePeriod(schedule string, at time.Time) (time.Duration, bool) {
	sched, err := cron.ParseStandard(schedule)
	if err != nil {
		return 0, false
	}
	if ss, ok := sched.(*cron.SpecSchedule); ok && ss.Location == time.Local {
		ss.Location = time.UTC
	}
	n1 := sched.Next(at.UTC())
	if n1.IsZero() {
		return 0, false
	}
	n2 := sched.Next(n1)
	if n2.IsZero() || !n2.After(n1) {
		return 0, false
	}
	return n2.Sub(n1), true
}

// watchTokens raises token.expiring for each organisation's API token that
// expires within tokenWarnBefore and has not yet expired. An agent's token
// (one of a grant) renews itself and is left out, and so is a token whose
// whole life is tokenWarnBefore or less (a sign-in's): it would be
// reported the moment it is made. The subject names the
// token and its id, so a new token of the same name is warned about too.
func (s *Service) watchTokens(ctx context.Context, now time.Time) error {
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, o := range orgs {
		sc := s.watchScope(o.ID)
		toks, err := sc.APITokens(ctx)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, t := range toks {
			if t.GrantID != "" || t.ExpiresAt.IsZero() || !t.ExpiresAt.After(now) || t.ExpiresAt.Sub(now) > tokenWarnBefore ||
				t.ExpiresAt.Sub(t.CreatedAt) <= tokenWarnBefore {
				continue
			}
			e := notify.Event{Kind: notify.TokenExpiring, Org: o.ID, Subject: t.Name + " (" + t.ID + ")",
				Expires: t.ExpiresAt, Link: "/tokens"}
			if err := s.raiseIfDue(ctx, sc, e, now); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// watchCert raises cert.expiring, a box event, when the public entry is in
// direct mode and the certificate its Caddy serves for public.hostname
// expires within certWarnBefore. The certificate is read over loopback
// without verifying it: only its expiry is wanted. A failed read is
// logged once, until a read succeeds, and tried again after certRetry; until
// then the date last read for the host stands, if any. What was read is kept
// for the operator's overview.
func (s *Service) watchCert(ctx context.Context, now time.Time) error {
	def := s.settings.DefaultOrg()
	snap, err := s.snapshot(ctx, def)
	if err != nil {
		return err
	}
	host := certHost(snap)
	if host == "" {
		s.watch.certFailing = false
		s.view.set(func(v *watchView) { v.cert = certReading{} })
		return nil
	}
	addr := s.watch.certAddr
	if addr == "" {
		addr = defaultCertAddr
	}
	notAfter, err := leafNotAfter(ctx, addr, host)
	s.view.set(func(v *watchView) {
		if v.cert.host != host {
			v.cert = certReading{host: host}
		}
		v.cert.triedAt = now
		if err == nil {
			v.cert.readAt, v.cert.notAfter = now, notAfter
		}
	})
	body := ""
	if err != nil {
		if !s.watch.certFailing {
			log.Printf("sheerglassd: notify: could not read the certificate of %s: %v", host, err)
		}
		known := s.view.certificate()
		if known.readAt.IsZero() {
			s.watch.certFailing = true
			return nil
		}
		notAfter = known.notAfter
		body = "The certificate can't be read now; this is its date when it was last read on " +
			known.readAt.UTC().Format(time.DateOnly) + ". It may have been renewed since."
	}
	s.watch.certFailing = err != nil
	if !certExpires(notAfter, now) {
		return nil
	}
	e := notify.Event{Kind: notify.CertExpiring, Box: true, Subject: host, Expires: notAfter, Body: body, Link: "/platform"}
	return s.raiseIfDue(ctx, s.watchScope(def), e, now)
}

// certExpires reports whether a certificate that ends at notAfter is
// reported at now.
func certExpires(notAfter, now time.Time) bool { return notAfter.Sub(now) < certWarnBefore }

// leafNotAfter dials addr with SNI host and returns the expiry of the
// certificate served, without verifying it.
func leafNotAfter(ctx context.Context, addr, host string) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, certDialTimeout)
	defer cancel()
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: certDialTimeout},
		// Only the expiry is read; nothing is sent over the connection.
		Config: &tls.Config{ServerName: host, InsecureSkipVerify: true}, //nolint:gosec // read for its expiry only
	}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return time.Time{}, err
	}
	defer c.Close()
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return time.Time{}, errors.New("no certificate served")
	}
	return certs[0].NotAfter, nil
}

// watchReleases raises upgrade.available, a box event, once per version:
// for the newest release the box saw, and for the newest patch of the
// running minor beside it. While the root side's files may not show the
// second (patchesUnknown), the watcher reads the list of releases itself,
// once a day; otherwise it fetches nothing.
func (s *Service) watchReleases(ctx context.Context, now time.Time) error {
	def := s.settings.DefaultOrg()
	if _, at := s.cached(); s.patchesUnknown(now) && now.Sub(at) >= patchLookEvery {
		s.published(ctx, true)
	}
	var errs []error
	for _, v := range []string{s.UpdateAvailable(def), s.PatchAvailable(def)} {
		if v == "" {
			continue
		}
		e := notify.Event{Kind: notify.UpgradeAvailable, Box: true, Subject: v, Link: "/platform"}
		errs = append(errs, s.raiseIfDue(ctx, s.watchScope(def), e, now))
	}
	return errors.Join(errs...)
}

// watchPlainBackups raises upgrade.plain_backups, a box event, once, while
// older upgrade backups on the box hold the state database as plain text and
// a copy of the master key (the note the upgrade leaves): until a person runs
// check-recovery-key. Status and the Overview say it as long as they are there.
func (s *Service) watchPlainBackups(ctx context.Context, now time.Time) error {
	def := s.settings.DefaultOrg()
	m := s.oldBackups(def)
	if m == "" {
		return nil
	}
	e := notify.Event{Kind: notify.PlainBackups, Box: true, Body: m, Link: "/platform/encryption"}
	return s.raiseIfDue(ctx, s.watchScope(def), e, now)
}

// watchScrub raises encryption.scrub_pending, a box event, once a day while
// the old plain text from before v0.20.0 is still in the state database: a
// start tries again by itself, and the message says how to do it now and how
// long the control plane then pauses, measured on the state folder's disk as
// the upgrade measures it.
func (s *Service) watchScrub(ctx context.Context, now time.Time) error {
	st, err := s.st.ScrubState(ctx)
	if err != nil || !st.Pending {
		return err
	}
	if due, _, err := watchDue(ctx, s.watchScope(s.settings.DefaultOrg()), notify.Event{Kind: notify.ScrubPending, Box: true,
		Severity: notify.ScrubPending.Severity()}, now); err != nil || !due {
		return err
	}
	e := notify.Event{Kind: notify.ScrubPending, Box: true, Link: "/platform/encryption", Body: s.scrubMessage(st)}
	return s.raiseIfDue(ctx, s.watchScope(s.settings.DefaultOrg()), e, now)
}

// scrubMessage is what encryption.scrub_pending says of st.
func (s *Service) scrubMessage(st store.ScrubState) string {
	when := "The next start of the server tries again by itself."
	if !st.NextTry.IsZero() {
		when = "The first start of the server after " + st.NextTry.Local().Format("2 Jan 15:04") + " tries again by itself."
	}
	pause := ""
	if dir := s.atRest.StateDir; dir != "" {
		if fi, err := os.Stat(filepath.Join(dir, "state.db")); err == nil {
			if d, err := upgrade.ScrubPause(dir, fi.Size()); err == nil {
				pause = " The control plane (its API, web UI and CLI) then pauses for about " + d.Round(time.Second).String() +
					", measured on this disk; apps keep running and serving."
			}
		}
	}
	when += " A start by an upgrade, a rollback or a patch update leaves it to the next."
	return "The state database still holds plain text from before v0.20.0. " + when +
		" To do it now, on the box: `" + scrubCommand(s.atRest.KeyFrom) + "`." + pause
}
