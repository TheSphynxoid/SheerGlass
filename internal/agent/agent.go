// Package agent is the core of sheerglass-agent: it long-polls its node's
// assignment from the control plane, guards it, persists it, applies it
// through a Runtime and reports. When the control plane is unreachable it
// keeps reconciling the last persisted assignment.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/registry"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
)

// Event kinds the agent reports.
const (
	EventRejected    = "assignment.rejected"
	EventApplyFailed = "apply.failed"
	EventRuntime     = "runtime"
)

// Agent runs one node. Set the interval fields before Run; New fills them
// with the production values.
type Agent struct {
	Client   *api.Client
	NodeID   string
	StateDir string
	DataRoot string // volumes live under <DataRoot>/volumes
	Runtime  runtime.Runtime

	Backoff        time.Duration // first wait after a failed poll; doubles
	MaxBackoff     time.Duration // cap on that wait
	ReconcileEvery time.Duration // re-apply period while the server is unreachable
	PollTimeout    time.Duration // upper bound on one long-poll request
	ReportTimeout  time.Duration // upper bound on one report request
	VolumeInterval time.Duration // time between volume measurements (5 minutes when 0)
	VolumeTimeout  time.Duration // upper bound on one volume's measurement (none when 0)
	Logf           func(format string, args ...any)
	// RsyncPath is the host rsync volume imports run (DefaultRsyncPath
	// when empty); Rsync, when set, replaces it (tests).
	RsyncPath string
	Rsync     backup.Runner
	// ImportRoots are the host directories volume imports may read
	// (agent.yaml import_roots); none refuses volume imports.
	ImportRoots []string
	// BackupTimeout bounds each backup, scheduled check and prune
	// (agent.yaml backup_timeout); backup.DefaultJobTimeout when 0.
	BackupTimeout time.Duration
	// BackupLongTimeout bounds each import, restore and full check
	// (agent.yaml backup_long_timeout); backup.DefaultLongJobTimeout when 0.
	BackupLongTimeout time.Duration
	// BackupAllowSymlinkFollow (agent.yaml backup_allow_symlink_follow)
	// runs restic's volume backups and the rsync of imports and restores
	// without the guard against links in a volume where the node can't set
	// it up.
	BackupAllowSymlinkFollow bool
	// RegistryAuthFile is the Docker config.json whose auths hostnames each
	// report carries (agent.yaml registry_auth_file); unset reports none.
	RegistryAuthFile string
	// Version is this agent's version, sent with each poll and written to
	// LastReportFile.
	Version string
	// Follower, when set, acts on the version a poll's answer asks the
	// agent to follow; nil ignores it.
	Follower *Follower

	// keys is the node's key ring (sealed.go), loaded by Run.
	keys   *seal.KeyRing
	keysMu sync.RWMutex // keys is replaced, never changed (setKeys, ring)
	// keyRefused is set once the server refused the key (it is then not
	// sent again until the agent restarts); keyProof is the opened answer to
	// the server's latest challenge, spent by the next report.
	keyRefused bool
	keyAcked   bool // a report carrying the current key succeeded
	// edgeRefused is set once a server older than the field refused
	// edge_gateway: it is not sent again until the agent restarts.
	// edgeErr is the last sg-edge inspect error logged (logged once per
	// change).
	edgeRefused bool
	edgeErr     string
	// buildRefused is set once a server older than the field (a box rolled
	// back from U1) refused build_version: it is not sent again until the
	// agent restarts.
	buildRefused bool
	// startedRefused is set once a server older than the field (a box
	// rolled back from A2b) refused started_at: it is not sent again until
	// the agent restarts.
	startedRefused bool
	// exitRefused is set once a server older than the fields refused
	// restart_count, exit_code or finished_at, and disksRefused once one
	// refused disks: they are not sent again until the agent restarts.
	exitRefused  bool
	disksRefused bool
	// keysRefused is set once a server older than the field refused
	// backup_keys_missing: it is not sent again until the agent restarts.
	keysRefused bool
	// imagesRefused is set once a server older than the field refused
	// images: they are not sent again until the agent restarts. images is
	// what the last apply had of its containers' images, until a report
	// delivers it. Under a.mu.
	imagesRefused bool
	toReport      []api.ImageReport
	// conflictsRefused is set once a server older than the field refused
	// network_conflicts: they are not sent again until the agent restarts.
	// conflicts are the networks the last apply that read them found in
	// conflict (runtime.Report.NetworkConflicts), sent with every report.
	// Under a.mu.
	conflictsRefused bool
	conflicts        []api.NetworkConflict
	// tailnetRefused is set once a server older than the field refused the
	// report's tailnet facts: they are not sent again until the agent
	// restarts.
	tailnetRefused bool
	// verifierRefused is set once a server older than the field refused
	// verifier_not_listening: it is not sent again until the agent restarts.
	verifierRefused bool
	// orgRefused is set once a server older than the field refused a backup
	// result's org: it is not sent again until the agent restarts.
	orgRefused atomic.Bool
	// noChallenge: the last poll asked for a challenge and the server gave
	// none (it holds no key for this node).
	noChallenge bool
	stagedBad   bool // an unusable node.key.next was logged
	// reportAsked: the last poll's answer asked for a report
	// (api.ReportRequestHeader).
	reportAsked bool
	keyProof    string

	current *model.Assignment // last applied (or attempted) assignment
	// failure is the last apply that failed, while no apply of the same
	// assignment has succeeded since: each report marks the containers it
	// left as they were (markFailed). Under a.mu.
	failure applyFailure
	// held is current, for the goroutines that serve log reads and follows
	// (heldAssignment): it decides which containers a read may reach. Set
	// with current (hold), never changed in place.
	held atomic.Pointer[model.Assignment]
	// scrubHeld is the scrubber of the held assignment, kept only while a
	// container has an error and for scrubKeep at most (heldScrubber); under
	// a.mu.
	scrubHeld heldScrub
	// scrubClock dates scrubHeld and pullPWs (clock.Real when nil).
	scrubClock clock.Clock
	// pullPWs are the registry passwords opened for pulls since an apply
	// last took them, for scrubKeep at most (notePullPassword), under
	// pullMu.
	pullMu  sync.Mutex
	pullPWs []pullPW
	applied int64       // its generation
	seen    int64       // highest generation received, applied or rejected
	pending []api.Event // events not yet delivered

	// volumeMeter measures the volumes in its own goroutine (volumes.go),
	// made on first use; volumeClock is its clock (clock.Real when nil)
	// and measureHook replaces volume.Usage (tests).
	meterOnce   sync.Once
	volumeMeter *volumeMeter
	volumeClock clock.Clock
	measureHook func(ctx context.Context, dir string) (int64, error)

	backups *backup.Scheduler // nil unless EnableBackups

	// work is the node's work lock (worklock.go): applies, runs and the
	// backup scheduler's work hold it shared; image cleanup only tries for
	// it exclusively. Taken after a.mu, never before.
	work workLock

	persist func(dir string, a *model.Assignment) error // replaced in tests

	// images is the image record (images.go), loaded on first use
	// (imageRecordBook); imageClock is its clock (clock.Real when nil).
	imagesOnce sync.Once
	images     *imageBook
	imageClock clock.Clock
	// statsClock is the measuring loop's clock (clock.Real when nil), and
	// statsTimeout bounds one round (statsTimeout when 0).
	statsClock   clock.Clock
	statsTimeout time.Duration
	// statsTimeoutClock times a round out (statsClock when nil): a test
	// moves it apart from the rounds' schedule.
	statsTimeoutClock clock.Clock
	// witnessClock is the loop's clock that keeps the audit logs' heads
	// (witness.go; clock.Real when nil), witnessTimeoutClock times a round out
	// (witnessClock when nil), and witnessRand the random part of a wait.
	witnessClock        clock.Clock
	witnessTimeoutClock clock.Clock
	witnessRand         func(time.Duration) time.Duration
	witnessNotes        witnessNotes // what was said once (witness.go)
	// writeHeads writes the heads file (WriteFileAtomic when nil); tests
	// make it fail.
	writeHeads func(path string, b []byte) error
	// imageUptime is the uptime the record checks its clock against
	// (uptime when nil, unless imageClock is set: then none).
	imageUptime func() (boot string, up time.Duration)
	// imageErrKind is the kind of the last failed save logged ("" after a
	// save that worked), so a failing save is not logged every reconcile.
	imageErrMu   sync.Mutex
	imageErrKind string
	// cleanupClock is the image cleaner's clock (cleanup.go; clock.Real
	// when nil).
	cleanupClock clock.Clock
	// aliveClock is showAlive's clock (alive.go; clock.Real when nil).
	aliveClock clock.Clock

	runs      *runWorker    // set by Run
	runClock  clock.Clock   // the run worker's clock (clock.Real when nil); a fake in tests
	runFlush  time.Duration // how often run output is sent (defaultRunFlush when 0)
	heldByRun bool          // the last apply of current was refused, or held an app back: a run holds a network
	// heldAt is when the current assignment, whose last apply held an app
	// back, is applied again (zero: none is due); heldDelay the wait it
	// was given, doubled at each apply that holds one still (heldretry.go).
	// heldClock keeps it (clock.Real when nil).
	heldAt    time.Time
	heldDelay time.Duration
	heldClock clock.Clock
	// heldSaid is the reason last said of each held container (sayHeld);
	// heldLast the containers the last apply held, with why, and
	// timerRetry whether the apply under way is the timer's retry
	// (heldNext).
	heldSaid   map[string]string
	heldLast   map[string]string
	timerRetry bool

	copyMu  sync.Mutex
	copying map[string]bool // copy-outs in progress, by id
	copyWG  sync.WaitGroup  // their goroutines

	logMu     sync.Mutex
	logging   map[string]bool // log reads in progress, by id
	following map[string]bool // log follows in progress, by id
	logWG     sync.WaitGroup  // their goroutines
	// logKeepAlive is how long a follow may write nothing before it writes
	// a keep-alive (defaultLogKeepAlive when 0); logRelist how often it
	// lists the node's containers for new ones (defaultLogRelist when 0).
	logKeepAlive time.Duration
	logRelist    time.Duration
	// mu is held by Run's loop except while it waits (the long poll's
	// request, a back-off): the watcher (watch.go) takes it to report, so
	// its reports never interleave with an apply or another report.
	mu     sync.Mutex
	locked bool // Run's loop holds mu (touched only by mu's holder)
	// reportStarts counts the reports begun; reportOK is the count of the
	// last one that reached the server, and reported its containers'
	// shape (watch.go's backstop compares against it).
	reportStarts, reportOK atomic.Int64
	reported               atomic.Pointer[shape]
	// watchSent counts the watcher's reports that reached the server, and
	// watchSkipped those it left out (a later report carried the change, or
	// the engine did not answer in time).
	watchSent, watchSkipped atomic.Int64
	// watching is the running watcher, which a test reads to know that the
	// changes it made were taken.
	watching atomic.Pointer[watcher]
	// applies counts the applies begun and ended: the watcher re-lists when
	// one ran, or ended, between its listing and the lock.
	applies atomic.Int64
	// disks is the last measured disk use, carried by every report.
	disks atomic.Pointer[[]api.DiskUsage]
	// watchClock is the watcher's clock (clock.Real when nil); a fake in
	// tests. engineTimeout bounds each engine call of a report and of the
	// watcher (defaultEngineTimeout when 0).
	watchClock    clock.Clock
	engineTimeout time.Duration

	// logReadTimeout bounds a log read's engine calls (defaultLogReadTimeout
	// when 0).
	logReadTimeout time.Duration

	// The verifier (verify.go): made on first use (theVerifier), safe from
	// any goroutine. verifyRun is the goroutine that keeps it listening,
	// touched by Run's goroutine only (syncVerifier). verifyClock is its
	// clock (clock.Real when nil); verifyListen, when set (tests), opens
	// its port in place of the system.
	verifierOnce sync.Once
	verifierV    *Verifier
	verifyRun    *verifierRun
	verifySynced *model.VerifyTable // the table syncVerifier gave it last
	verifyClock  clock.Clock
	verifyListen func(ctx context.Context, ap netip.AddrPort) (net.Listener, error)
}

// New returns an Agent with the production intervals.
func New(c *api.Client, nodeID, stateDir string, rt runtime.Runtime) *Agent {
	return &Agent{
		Client: c, NodeID: nodeID, StateDir: stateDir, Runtime: rt,
		Backoff: time.Second, MaxBackoff: 30 * time.Second, ReconcileEvery: 30 * time.Second,
		PollTimeout: 2 * time.Minute, ReportTimeout: 15 * time.Second, VolumeInterval: 5 * time.Minute,
		VolumeTimeout: 10 * time.Minute, Logf: log.Printf, persist: persist,
	}
}

func (a *Agent) logf(format string, args ...any) {
	if a.Logf != nil {
		a.Logf(format, args...)
	}
}

// Run loops until ctx ends: long-poll for an assignment newer than the last
// one seen, guard it, persist it, apply it and report. It first applies the
// persisted assignment, so a crash between persisting and applying is
// finished on the next start.
func (a *Agent) Run(ctx context.Context) error {
	// First: whether the image record goes on is told by last-report, which
	// the first report overwrites; what it found is saved before that.
	a.imageSaved(a.imageRecordBook().save())
	ring, created, err := loadKeys(a.StateDir, a.logf)
	if err != nil {
		return err
	}
	a.setKeys(ring)
	prev, err := loadPersisted(a.StateDir)
	if err != nil {
		return err
	}
	if prev != nil {
		a.applied = prev.Generation
		if _, err := a.openAssignment(prev); err != nil {
			// Sealed to a key this node no longer has. Its containers are
			// left as they are (nothing is applied, nothing removed) and
			// the node waits for an assignment sealed to its key now.
			a.logf("sheerglass-agent: the persisted generation %d: %v; leaving its containers as they are and waiting for a new assignment", prev.Generation, err)
			a.event(EventRejected, fmt.Sprintf("persisted generation %d: %v", prev.Generation, err))
			prev, a.seen = nil, 0
			a.report(ctx, nil) // so the control plane hears of it at once
		} else {
			a.current, a.seen = prev, prev.Generation
			a.hold(prev)
			a.promoteFor(prev)
			a.setBackupJobs(prev)
		}
	}
	// One line so a control plane that lost state (it never answers above
	// after) is easy to spot.
	a.logf("sheerglass-agent: starting with persisted generation %d; first poll after=%d", a.applied, a.seen)
	if created {
		a.logf("sheerglass-agent: made this node's key %s; it is reported with the next report", ring.Current.KeyID())
	}
	// The verifier closes when Run ends, and answers from the persisted
	// table before the first apply, which may take long: Caddy's config is
	// that table's while it does.
	defer a.stopVerifier()
	if prev != nil {
		a.syncVerifier(ctx, prev)
		a.apply(ctx, prev)
		a.dropRetiredKeyFor(prev)
	}

	defer a.runBackups(ctx)()
	defer a.runVolumes(ctx)()
	a.runs = newRunWorker(a)
	defer a.runs.wait()
	defer a.copyWG.Wait()
	defer a.logWG.Wait()
	a.adoptRuns(ctx)
	// The watcher reports container changes between polls. Run's loop
	// holds a.mu from here on except while it waits; the deferred unlock
	// runs before the watcher is stopped, so a watcher waiting for the lock
	// is never left waiting.
	defer a.runWatch(ctx)()
	defer a.runCleanup(ctx)()
	// Beside the work, never in its way (stats.go).
	defer a.runStats(ctx)()
	// Beside the work too: the heads of the audit logs (witness.go).
	defer a.runWitness(ctx)()
	a.mu.Lock()
	a.locked = true
	defer func() { a.locked = false; a.mu.Unlock() }()
	backoff := a.Backoff
	var reconcile *time.Ticker
	defer func() {
		if reconcile != nil {
			reconcile.Stop()
		}
	}()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A key not yet known to the control plane goes first, so nothing
		// is served to this node in the clear once it has one.
		if a.keyUnacked() {
			if a.report(ctx, nil); a.keyUnacked() {
				// Not acknowledged: do not fetch what may be sent in the clear.
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// The reconcile tick keeps re-applying what is held.
				if reconcile == nil {
					reconcile = time.NewTicker(a.ReconcileEvery)
				}
				if err := a.wait(ctx, backoff, reconcile.C); err != nil {
					return err
				}
				backoff = min(backoff*2, a.MaxBackoff)
				continue
			}
		}
		next, target, retry, err := a.poll(ctx)
		if err != nil && retry.fired && ctx.Err() == nil {
			// The poll was cut to apply again (heldretry.go): not a failure.
			a.applyAgain(ctx, retry.byTimer)
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			a.logf("sheerglass-agent: poll: %v (retrying in %s)", err, backoff)
			if reconcile == nil {
				reconcile = time.NewTicker(a.ReconcileEvery)
			}
			if err := a.wait(ctx, backoff, reconcile.C); err != nil {
				return err
			}
			backoff = min(backoff*2, a.MaxBackoff)
			continue
		}
		if reconcile != nil {
			reconcile.Stop()
			reconcile = nil
		}
		a.lastReport()
		// A self-upgrade's outcome is reported at the first poll after
		// it (report sends it); so is a key not yet sent, and the new
		// key with its proof when the server asked for one. A server that
		// asked for a report gets one (a new assignment reports anyway).
		if res, _ := a.upgradeOutcome(); res != nil || a.keyDue() || (a.reportAsked && next == nil) {
			a.report(ctx, nil)
		}
		handled := next == nil || a.handle(ctx, next)
		if retry.fired && next == nil {
			a.applyAgain(ctx, retry.byTimer)
		}
		if a.Follower != nil && target != "" {
			a.Follower.Follow(ctx, target)
		}
		// After handle, so requests find the jobs of a new assignment.
		a.fetchBackupRequests(ctx)
		a.syncRuns(ctx)
		a.afterRunEnded(ctx)
		if handled {
			backoff = a.Backoff
			continue
		}
		// The assignment could not be handled now (runtime or disk
		// trouble). The server will answer at once with it again, so wait.
		if err := a.wait(ctx, backoff, nil); err != nil {
			return err
		}
		backoff = min(backoff*2, a.MaxBackoff)
	}
}

// poll long-polls for an assignment newer than seen; it also returns the
// version the server asks the agent to follow ("" for none), and whether
// the current assignment is to be applied again (retry: the poll is cut
// short for it, heldretry.go).
func (a *Agent) poll(ctx context.Context) (*model.Assignment, string, retried, error) {
	var (
		ans api.PollAnswer
		err error
	)
	pctx, cancel := context.WithTimeout(ctx, a.PollTimeout)
	defer cancel()
	a.refreshStaged()
	seen, next := a.seen, a.keys != nil && a.keys.Next != nil
	stop := a.watchRetry(cancel)
	// The long poll waits without the lock, so the watcher may report.
	a.unlocked(func() { ans, err = a.Client.PollKey(pctx, a.NodeID, seen, a.Version, next) })
	var retry retried
	retry.fired, retry.byTimer = stop()
	if err == nil {
		rotate := a.keys != nil && a.keys.Next != nil
		a.noChallenge = rotate && ans.KeyChallenge == ""
		a.takeChallenge(ans.KeyChallenge)
	}
	a.reportAsked = err == nil && ans.ReportRequested
	return ans.Assignment, ans.TargetVersion, retry, err
}

// retried is whether a wait was cut short to apply the current assignment
// again, and whether by the held timer (heldretry.go).
type retried struct{ fired, byTimer bool }

// wait sleeps d, re-applying the current assignment on every reconcile tick.
// It waits without a.mu, and takes it back for each apply and to return.
func (a *Agent) wait(ctx context.Context, d time.Duration, tick <-chan time.Time) error {
	t := time.NewTimer(d)
	defer t.Stop()
	ended := a.runEnded()
	for {
		var fired int
		due := make(chan struct{})
		stop := a.watchRetry(func() { close(due) })
		a.unlocked(func() {
			select {
			case <-ctx.Done():
			case <-t.C:
				fired = 1
			case <-tick:
				fired = 2
			case <-ended:
				fired = 3
			case <-due:
			}
		})
		// A retry that fired while another case won is not lost: it is
		// applied with that case.
		retry, byTimer := stop()
		retry = retry && ctx.Err() == nil
		switch fired {
		case 0:
			if !retry {
				return ctx.Err()
			}
			a.applyAgain(ctx, byTimer)
		case 1:
			if retry {
				a.applyAgain(ctx, byTimer)
			}
			return nil
		case 2:
			// The reconcile tick: no retry of the hold, unless the timer
			// fired too.
			if a.current != nil {
				a.applyAgain(ctx, retry && byTimer)
			}
		case 3:
			a.reapplyHeld(ctx)
			if retry {
				a.applyAgain(ctx, byTimer)
			}
		}
	}
}

// unlocked runs f with a.mu released, when Run's loop holds it (from the
// watcher's start on), and takes it back after.
func (a *Agent) unlocked(f func()) {
	if !a.locked {
		f()
		return
	}
	a.locked = false
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.locked = true }()
	f()
}

// runEnded fires when a run ends (never before Run starts the worker).
func (a *Agent) runEnded() <-chan struct{} {
	if a.runs == nil {
		return nil
	}
	return a.runs.ended
}

// afterRunEnded re-applies the current assignment if a run ended since
// the last check and that assignment was refused because a run held a
// network.
func (a *Agent) afterRunEnded(ctx context.Context) {
	select {
	case <-a.runEnded():
		a.reapplyHeld(ctx)
	default:
	}
}

// reapplyHeld applies the current assignment again if its last apply was
// refused, or held an app back, because a run held a network: the change it
// holds back lands once the run has ended.
func (a *Agent) reapplyHeld(ctx context.Context) {
	if a.heldByRun && a.current != nil {
		a.logf("sheerglass-agent: a run ended; applying generation %d again", a.current.Generation)
		a.apply(ctx, a.current)
	}
}

// handle guards, persists, applies and reports one received assignment. It
// returns false when the assignment must be fetched again after a back-off
// because the runtime or the disk failed.
func (a *Agent) handle(ctx context.Context, next *model.Assignment) bool {
	if next.Generation <= a.applied {
		// Not fetched again: a server that keeps answering with it (an
		// assignment the node could not open, left behind) is not asked twice.
		a.seen = max(a.seen, next.Generation)
		a.reject(ctx, fmt.Sprintf("generation %d is not newer than applied generation %d", next.Generation, a.applied))
		return true
	}
	if _, err := a.openAssignment(next); err != nil {
		// Never applied, never persisted, and not fetched again: the
		// control plane seals a new one when the node's key changes.
		a.seen = max(a.seen, next.Generation)
		a.reject(ctx, fmt.Sprintf("generation %d: %v", next.Generation, err))
		return true
	}
	if next.RefusesRemoveAll() {
		// Bounded: a wedged engine leaves the assignment unapplied (fetched
		// again after the back-off) rather than holding the loop.
		lctx, lcancel := context.WithTimeout(ctx, a.engineWait())
		running, err := a.Runtime.Running(lctx)
		lcancel()
		if err != nil {
			// Unknown: do not apply. seen is not advanced, so the next
			// poll fetches it again.
			a.logf("sheerglass-agent: list running containers: %v", err)
			a.event(EventRuntime, "cannot list running containers: "+err.Error())
			a.report(ctx, nil)
			return false
		}
		if len(running) > 0 {
			a.seen = max(a.seen, next.Generation)
			a.reject(ctx, fmt.Sprintf("generation %d would remove all %d running containers; redeploy with confirm_remove_all to allow it",
				next.Generation, len(running)))
			return true
		}
	}
	if err := a.persist(a.StateDir, next); err != nil {
		// Applying an assignment that would not survive a restart could
		// leave the node running something it later forgets; keep the old.
		a.logf("sheerglass-agent: persist assignment: %v", err)
		a.event(EventApplyFailed, fmt.Sprintf("generation %d not applied: cannot persist it: %v", next.Generation, err))
		a.report(ctx, nil)
		return false
	}
	a.current, a.applied, a.seen = next, next.Generation, max(a.seen, next.Generation)
	// A new assignment's holds are its own: said again, retried from the
	// shortest wait.
	a.heldAt, a.heldDelay, a.heldSaid, a.heldLast = time.Time{}, 0, nil, nil
	a.hold(next)
	// The persisted copy is sealed to the new key now: the old one is
	// not needed to start again.
	a.promoteFor(next)
	a.setBackupJobs(next)
	a.apply(ctx, next)
	a.dropRetiredKeyFor(next)
	return true
}

// hold makes as the assignment log reads are checked against
// (heldAssignment). It runs wherever current is set.
// A change drops the old one's opened secret values (forgetScrubber).
func (a *Agent) hold(as *model.Assignment) {
	if a.held.Swap(as) != as {
		a.forgetScrubber()
	}
}

// heldAssignment is the assignment the node holds (current, as last set),
// nil before one is; safe from any goroutine. It is never changed in place.
func (a *Agent) heldAssignment() *model.Assignment { return a.held.Load() }

// reject reports a refused assignment; the last applied one stays.
func (a *Agent) reject(ctx context.Context, msg string) {
	a.logf("sheerglass-agent: rejected assignment: %s", msg)
	a.event(EventRejected, msg)
	a.report(ctx, nil)
}

// maxPending bounds undelivered events during a long outage; the oldest go.
// The server takes no more than this from one report (api's maxReportEvents).
const maxPending = 100

func (a *Agent) event(kind, msg string) {
	a.pending = append(a.pending, api.Event{At: time.Now().UTC(), Kind: kind, Message: msg})
	if n := len(a.pending) - maxPending; n > 0 {
		a.pending = append([]api.Event(nil), a.pending[n:]...)
	}
}

// apply runs the runtime on as and reports the outcome. The apply holds the
// work lock shared (taken after a.mu, which Run's loop holds) until the
// runtime returns and the images it had are in the image record, so image
// cleanup never runs during it. An image the runtime pulls beside the apply
// is recorded by the apply after it; until then cleanup keeps every image
// of its repository (the driver's UntagImage refuses), and one the
// assignment names in any case (keepRefs); the
// report after it is not work and holds nothing. The loop does not poll
// meanwhile, so the node is shown alive until the runtime returns
// (showAlive), the wait for the lock included.
func (a *Agent) apply(ctx context.Context, as *model.Assignment) {
	quiet := sync.OnceFunc(a.showAlive(ctx))
	defer quiet()
	release := a.work.shared()
	defer release() // a panic in the runtime never leaves it held
	a.applies.Add(1)
	// The runtime gets an opened copy; as, and the persisted file, stay
	// sealed.
	opened, oerr := a.openAssignment(as)
	if oerr != nil {
		// Not applied, nothing removed: the containers run on as they are.
		release()
		a.logf("sheerglass-agent: apply generation %d: %v", as.Generation, oerr)
		a.event(EventApplyFailed, fmt.Sprintf("generation %d not applied: %v", as.Generation, oerr))
		// Its containers are not applied, and say so (markFailure), in
		// words of the agent's own that the server knows: never the error,
		// which names the values.
		a.failure = applyFailure{as: as, err: unopenedAssignment}
		if as == a.current {
			a.heldNext(nil) // nothing held: no retry is due
		}
		a.report(ctx, nil)
		return
	}
	// The runtime reloads Caddy first: meanwhile the verifier admits what
	// both its tables admit.
	a.verifyDuringApply(ctx, as)
	rep, err := a.Runtime.Apply(ctx, opened)
	// Docker may quote a value it was given: no secret value goes on.
	scrub := newScrubber(opened, a.takePullPasswords()...)
	err = scrub.err(err)
	// Recorded whatever the outcome: a failed apply may have pulled some.
	a.noteImages(rep.Images)
	a.toReport = imageReports(rep.Images)
	if rep.NetworkConflicts != nil {
		next := networkConflicts(rep.NetworkConflicts)
		if !slices.Equal(next, a.conflicts) {
			for _, c := range next {
				a.logf("sheerglass-agent: network %s pins %s, which overlaps what the node uses now; it is kept as it is, and the server is told", c.Network, c.Range)
			}
		}
		a.conflicts = next
	}
	release()
	quiet()
	// Counted again once it returns: a listing the watcher took while it
	// ran is listed again too.
	a.applies.Add(1)
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return
	}
	// The verifier's table is the assignment's, whatever the apply's
	// outcome: Caddy's config and the verifier's go together.
	a.syncVerifier(ctx, as)
	for _, e := range rep.Events {
		a.event(EventRuntime, scrub.text(e))
	}
	states := toStates(rep.Containers, func() scrubber { return scrub })
	// Kept for the reports after it only while a container has an error.
	a.keepScrubber(as, scrub, states)
	// Refused whole, or one app held back, because a run is on a network to
	// be made again: applied again once a run ends.
	a.heldByRun = as == a.current && (rep.RunHolds || (err != nil && errors.Is(err, runtime.ErrRunHoldsNetwork)))
	// The apps the apply held back: it went on with the others. Each held
	// container says why, in this report and the next ones, until an apply
	// of the same assignment holds it no more.
	var held map[string]string
	for _, name := range slices.Sorted(maps.Keys(rep.Held)) {
		if held == nil {
			held = map[string]string{}
		}
		held[name] = scrub.text(rep.Held[name])
		if as != a.current || !a.sayHeld(name, held[name]) {
			continue // said already
		}
		a.logf("sheerglass-agent: apply generation %d: %s", as.Generation, held[name])
		// One that waits (for its image) has not failed.
		if !runtime.Waits(held[name]) {
			a.event(EventApplyFailed, fmt.Sprintf("generation %d: %s", as.Generation, held[name]))
		}
	}
	if as == a.current {
		a.heldNext(held)
		for name := range a.heldSaid {
			if _, ok := held[name]; !ok {
				delete(a.heldSaid, name)
			}
		}
	}
	if err != nil {
		a.logf("sheerglass-agent: apply generation %d: %v", as.Generation, err)
		a.event(EventApplyFailed, fmt.Sprintf("generation %d: %v", as.Generation, err))
		a.failure = applyFailure{as: as, err: err.Error(), held: held}
		states = markFailed(states, rep.Containers, as, a.failure)
	} else if held != nil {
		a.failure = applyFailure{as: as, held: held}
		states = markFailed(states, rep.Containers, as, a.failure)
	} else if as == a.current {
		a.failure = applyFailure{}
	}
	if err == nil && as == a.current {
		// Applied without an error, an app held back or not: the
		// assignments a join set aside, which hold secret values, are
		// needed no more.
		removed, rerr := removeOldAssignments(a.StateDir)
		for _, n := range removed {
			a.logf("sheerglass-agent: removed %s, an assignment a join had set aside", n)
		}
		if rerr != nil {
			a.logf("sheerglass-agent: remove an assignment a join had set aside: %v", rerr)
		}
	}
	a.report(ctx, states)
}

// report sends states (nil: what the runtime observes now; when it cannot
// tell, the report says containers_unknown), the pending events and the
// volume usage, within ReportTimeout. Failure keeps the events for the next
// report. Each engine call it makes (the listing, sg-edge's gateway) has
// its own engineTimeout: a wedged engine makes a report that says
// containers_unknown, never one that holds Run's loop. It reports whether
// the report reached the server.
func (a *Agent) report(ctx context.Context, states []api.ContainerState) bool {
	seq := a.reportStarts.Add(1)
	a.expireScrub()
	r := api.Report{Generation: a.applied, Seen: a.seen, Containers: states, Events: a.pending,
		Volumes: a.volumeUsage(ctx)}
	if !a.disksRefused {
		r.Disks = a.lastDisks()
	}
	if !a.keysRefused {
		r.BackupKeysMissing = a.backupKeysMissing()
	}
	if !a.imagesRefused {
		r.Images = a.toReport
	}
	if !a.conflictsRefused {
		r.NetworkConflicts = a.conflicts
	}
	r.RegistryHosts = a.registryHosts()
	r.EdgeGateway = a.edgeGatewayWithin(ctx)
	if !a.verifierRefused {
		r.VerifierNotListening = a.verifierNotListening()
	}
	if !a.tailnetRefused {
		r.Tailnet = a.tailnetFacts(ctx)
	}
	r.PublicKey, r.KeyProof = a.reportKey()
	outcome, outcomeFile := a.upgradeOutcome()
	if outcome != nil {
		rec := outcome.UpgradeRecord
		r.Upgrade = &rec
	}
	if states == nil {
		// Its own budget: a slow gateway read does not shorten it.
		ectx, ecancel := context.WithTimeout(ctx, a.engineWait())
		obs, err := a.Runtime.Running(ectx)
		ecancel()
		if err != nil {
			a.logf("sheerglass-agent: list running containers: %v", err)
			r.ContainersUnknown = true
		} else {
			r.Containers = a.markFailure(a.statesOf(obs), obs)
		}
	}
	// What the backstop compares against: the containers as observed,
	// before a field an older server refuses is cleared from them.
	var sent shape
	if !r.ContainersUnknown {
		sent = shapeOf(r.Containers)
	}
	if a.buildRefused {
		clearBuild(r.Containers)
	}
	if a.startedRefused {
		clearStarted(r.Containers)
	}
	if a.exitRefused {
		clearExit(r.Containers)
	}
	if r.Events == nil {
		r.Events = []api.Event{}
	}
	if a.ReportTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.ReportTimeout)
		defer cancel()
	}
	err := a.Client.Report(ctx, a.NodeID, r)
	var ae *api.Error
	// A server older than the key fields refuses the report for strict
	// decoding: it knows no key, so this run offers none and the report goes
	// on without it (as with "upgrade" below). Tried before and after that
	// case, since a server reports only the first unknown field.
	dropUnknownKey := func() {
		if err != nil && r.PublicKey != "" && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
			(strings.Contains(ae.Message, `unknown field "public_key"`) || strings.Contains(ae.Message, `unknown field "key_proof"`)) {
			a.keyRefused = true
			a.keyProof = ""
			a.logf("sheerglass-agent: the server is older than node keys and refused this node's key; it is not offered again until the agent restarts (upgrade the server first)")
			r.PublicKey, r.KeyProof = "", ""
			err = a.Client.Report(ctx, a.NodeID, r)
		}
	}
	// A server older than edge_gateway refuses it the same way: this run
	// stops sending it (the server could not use it) and the report goes on.
	dropUnknownGateway := func() {
		if err != nil && r.EdgeGateway != "" && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
			strings.Contains(ae.Message, `unknown field "edge_gateway"`) {
			a.edgeRefused = true
			a.logf("sheerglass-agent: the server is older than edge_gateway and refused it; it is not sent again until the agent restarts")
			r.EdgeGateway = ""
			err = a.Client.Report(ctx, a.NodeID, r)
		}
	}
	// A server older than build_version (a box rolled back from U1 while
	// this node's containers keep the label it stamped) refuses it the same
	// way: this run stops sending it and the report goes on.
	dropUnknownBuild := func() {
		if err != nil && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
			strings.Contains(ae.Message, `unknown field "build_version"`) {
			a.buildRefused = true
			a.logf("sheerglass-agent: the server is older than build_version and refused it; it is not sent again until the agent restarts")
			clearBuild(r.Containers)
			err = a.Client.Report(ctx, a.NodeID, r)
		}
	}
	// A server older than started_at (a box rolled back from A2b) refuses
	// it the same way: this run stops sending it and the report goes on.
	dropUnknownStarted := func() {
		if err != nil && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
			strings.Contains(ae.Message, `unknown field "started_at"`) {
			a.startedRefused = true
			a.logf("sheerglass-agent: the server is older than started_at and refused it; it is not sent again until the agent restarts")
			clearStarted(r.Containers)
			err = a.Client.Report(ctx, a.NodeID, r)
		}
	}
	// A server older than restart_count, exit_code and finished_at (a box
	// rolled back from v0.18) refuses them the same way, all three
	// together; so does one older than disks.
	dropUnknownExit := func() {
		if err != nil && !a.exitRefused && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
			(strings.Contains(ae.Message, `unknown field "restart_count"`) ||
				strings.Contains(ae.Message, `unknown field "exit_code"`) ||
				strings.Contains(ae.Message, `unknown field "finished_at"`)) {
			a.exitRefused = true
			a.logf("sheerglass-agent: the server is older than restart_count, exit_code and finished_at and refused them; they are not sent again until the agent restarts")
			clearExit(r.Containers)
			err = a.Client.Report(ctx, a.NodeID, r)
		}
	}
	dropUnknownDisks := func() {
		if err != nil && !a.disksRefused && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
			strings.Contains(ae.Message, `unknown field "disks"`) {
			a.disksRefused = true
			a.logf("sheerglass-agent: the server is older than disks and refused them; they are not sent again until the agent restarts")
			r.Disks = nil
			err = a.Client.Report(ctx, a.NodeID, r)
		}
	}
	dropUnknownKeys := func() {
		if err != nil && !a.keysRefused && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
			strings.Contains(ae.Message, `unknown field "backup_keys_missing"`) {
			a.keysRefused = true
			a.logf("sheerglass-agent: the server is older than backup_keys_missing and refused it; it is not sent again until the agent restarts")
			r.BackupKeysMissing = nil
			err = a.Client.Report(ctx, a.NodeID, r)
		}
	}
	dropUnknownImages := func() {
		if err != nil && !a.imagesRefused && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
			strings.Contains(ae.Message, `unknown field "images"`) {
			a.imagesRefused = true
			a.logf("sheerglass-agent: the server is older than images and refused them; they are not sent again until the agent restarts")
			r.Images = nil
			err = a.Client.Report(ctx, a.NodeID, r)
		}
	}
	dropUnknownConflicts := func() {
		if err != nil && !a.conflictsRefused && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
			strings.Contains(ae.Message, `unknown field "network_conflicts"`) {
			a.conflictsRefused = true
			a.logf("sheerglass-agent: the server is older than network_conflicts and refused them; they are not sent again until the agent restarts")
			r.NetworkConflicts = nil
			err = a.Client.Report(ctx, a.NodeID, r)
		}
	}
	dropUnknownTailnet := func() {
		if err != nil && !a.tailnetRefused && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
			strings.Contains(ae.Message, `unknown field "tailnet"`) {
			a.tailnetRefused = true
			a.logf("sheerglass-agent: the server is older than tailnet and refused it; it is not sent again until the agent restarts")
			r.Tailnet = nil
			err = a.Client.Report(ctx, a.NodeID, r)
		}
	}
	// A server older than verifier_not_listening (one rolled back below
	// v0.21.0 while this node's table stands) refuses it the same way.
	dropUnknownVerifier := func() {
		if err != nil && r.VerifierNotListening && errors.As(err, &ae) && ae.Status == http.StatusBadRequest &&
			strings.Contains(ae.Message, `unknown field "verifier_not_listening"`) {
			a.verifierRefused = true
			a.logf("sheerglass-agent: the server is older than verifier_not_listening and refused it; it is not sent again until the agent restarts")
			r.VerifierNotListening = false
			err = a.Client.Report(ctx, a.NodeID, r)
		}
	}
	dropUnknown := func() {
		dropUnknownVerifier()
		dropUnknownTailnet()
		dropUnknownConflicts()
		dropUnknownImages()
		dropUnknownKeys()
		dropUnknownKey()
		dropUnknownGateway()
		dropUnknownBuild()
		dropUnknownStarted()
		dropUnknownExit()
		dropUnknownDisks()
	}
	dropUnknown()
	// A server reports only the first unknown field: the newer ones may
	// come out one at a time, in any order.
	dropUnknown()
	if err != nil && outcome != nil && errors.As(err, &ae) && ae.Status == http.StatusBadRequest && !keyProofRequired(ae) {
		// The outcome must never block reports: send the same report
		// without it at once, and offer the outcome again at the next poll,
		// up to maxOutcomeRefusals times or outcomeMaxAge. A server older
		// than the field refuses it for good (strict decoding).
		outcome.Refused++
		if strings.Contains(ae.Message, `unknown field "upgrade"`) || outcome.Refused >= maxOutcomeRefusals ||
			time.Since(outcome.At) > outcomeMaxAge {
			a.logf("sheerglass-agent: the server refused the self-upgrade outcome (%s %s); it stays in %s only", outcome.Event, outcome.To, outcomeFile)
			outcome.Reported = true
		} else {
			a.logf("sheerglass-agent: the server refused the self-upgrade outcome (%s %s); offering it again at the next poll", outcome.Event, outcome.To)
		}
		if werr := WriteUpgradeResult(outcomeFile, *outcome); werr != nil {
			a.logf("sheerglass-agent: writing %s: %v", outcomeFile, werr)
		}
		outcome = nil
		r.Upgrade = nil
		err = a.Client.Report(ctx, a.NodeID, r)
	}
	dropUnknown()
	dropUnknown()
	if err != nil && r.PublicKey != "" && errors.As(err, &ae) && ae.Status == http.StatusBadRequest && keyProofRequired(ae) {
		// The server holds another key for this node and will take a new
		// one only from a node that can prove it holds that key. The
		// node's state must still reach it: send the report without the key.
		a.keyRefused = r.KeyProof == ""
		a.keyProof = ""
		if r.KeyProof == "" {
			a.logf("sheerglass-agent: the server refused this node's key: it holds another for this node; if the old key is lost, re-register with `sheerglass-agent join --token ...` (a join token made with --replace)")
		} else {
			a.logf("sheerglass-agent: the server refused the new node key; it stays staged in %s", KeyNextFile)
		}
		r.PublicKey, r.KeyProof = "", ""
		err = a.Client.Report(ctx, a.NodeID, r)
	}
	if err != nil {
		if ctx.Err() == nil {
			a.logf("sheerglass-agent: report: %v", err)
		}
		return false
	}
	if r.PublicKey != "" {
		a.keyAcked = true
		a.noChallenge = false
		if r.KeyProof != "" {
			// The server holds the new key now: it is the node's key. What
			// is sealed to the old one still opens (the old key stays in
			// the ring until an assignment sealed to the new one is kept).
			a.promoteStaged(r.PublicKey)
		}
	}
	a.keyProof = "" // a proof is good for one report
	a.pending = nil
	if r.Images != nil {
		a.toReport = nil
	}
	if sent != nil {
		a.reported.Store(&sent)
	}
	a.reportOK.Store(seq)
	a.lastReport()
	if outcome != nil {
		outcome.Reported = true
		if err := WriteUpgradeResult(outcomeFile, *outcome); err != nil {
			a.logf("sheerglass-agent: writing %s: %v", outcomeFile, err)
		}
	}
	return true
}

// edgeGatewayWithin is edgeGateway within engineTimeout.
func (a *Agent) edgeGatewayWithin(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, a.engineWait())
	defer cancel()
	return a.edgeGateway(ctx)
}

// defaultEngineTimeout bounds each engine call a report makes.
const defaultEngineTimeout = 30 * time.Second

// engineWait is engineTimeout, or defaultEngineTimeout when unset.
func (a *Agent) engineWait() time.Duration {
	if a.engineTimeout > 0 {
		return a.engineTimeout
	}
	return defaultEngineTimeout
}

// registryHosts lists the registries the node is logged in to: empty, not
// nil, when there are none; nil (left out of the report) when unset or when
// the file cannot be read, which is logged without its contents.
func (a *Agent) registryHosts() []string {
	if a.RegistryAuthFile == "" {
		return nil
	}
	hosts, err := registry.AuthHosts(a.RegistryAuthFile)
	if err != nil {
		a.logf("sheerglass-agent: %v", err)
		return nil
	}
	if hosts == nil {
		hosts = []string{}
	}
	return hosts
}

// toStates converts observed containers. It copies only names, states,
// engine messages, restart counts, exit codes and times, and the build
// version label: nothing from a
// model.Container's Env reaches a report. An engine message may quote one,
// so each goes through the scrubber, made (scrub) only when there is one. A
// container without the label (built before U1, exactly as build 1 builds
// it) is build 1; an unreadable label is 0.
func toStates(obs []runtime.Observed, scrub func() scrubber) []api.ContainerState {
	out := make([]api.ContainerState, 0, len(obs))
	var s *scrubber
	for _, o := range obs {
		if o.Error != "" && s == nil {
			made := scrub()
			s = &made
		}
		bv := 1
		if v, ok := o.Labels[resolve.LabelBuildVersion]; ok {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				n = 0
			}
			bv = n
		}
		st := api.ContainerState{Name: o.Name, State: o.State, Health: o.Health, BuildVersion: bv,
			RestartCount: o.RestartCount, ExitCode: o.ExitCode, FinishedAt: o.FinishedAt}
		if o.Error != "" {
			st.Error = s.text(o.Error)
		}
		if o.State == runtime.StateRunning {
			st.StartedAt = o.StartedAt // zero when the runtime could not read it
		}
		out = append(out, st)
	}
	return out
}

// clearStarted zeroes the start time of every state, so none is sent.
func clearStarted(states []api.ContainerState) {
	for i := range states {
		states[i].StartedAt = time.Time{}
	}
}

// clearExit zeroes the restart count, exit code and finish time of every
// state, so none is sent.
func clearExit(states []api.ContainerState) {
	for i := range states {
		states[i].RestartCount, states[i].ExitCode, states[i].FinishedAt = 0, 0, time.Time{}
	}
}

// clearBuild zeroes the build version of every state, so none is sent.
func clearBuild(states []api.ContainerState) {
	for i := range states {
		states[i].BuildVersion = 0
	}
}

// markFailure marks states, of the containers observed as obs, with the
// last failed apply of the held assignment (markFailed), until an apply of
// it succeeds: what was not applied is never reported as if it were. Callers
// hold a.mu.
func (a *Agent) markFailure(states []api.ContainerState, obs []runtime.Observed) []api.ContainerState {
	if f := a.failure; f.as != nil && f.as == a.current {
		return markFailed(states, obs, f.as, f)
	}
	return states
}

// imageReports is what the server is told of uses, an apply's images: each
// container's image's registry digest, and whether the image carries
// sheerglass.* labels.
// networkConflicts is cs as a report carries them (none: nil).
func networkConflicts(cs []runtime.NetworkConflict) []api.NetworkConflict {
	var out []api.NetworkConflict
	for _, c := range cs {
		out = append(out, api.NetworkConflict{Network: c.Network, Range: c.Range})
	}
	return out
}

func imageReports(uses []runtime.ImageUse) []api.ImageReport {
	var out []api.ImageReport
	for _, u := range uses {
		if u.Container == "" {
			continue
		}
		out = append(out, api.ImageReport{Container: u.Container, Digest: runtime.RepoDigest(u.Ref, u.Digests), Labelled: u.Labelled})
	}
	return out
}

// applyFailure is an apply of as that failed with err (scrubbed; "" when
// it went through but held apps back), and the containers of the apps it
// held back, by name, with why (scrubbed; runtime.Report.Held).
// unopenedAssignment is the error of the containers of an assignment the
// node can't open.
const unopenedAssignment = "cannot open the sealed values of the assignment"

type applyFailure struct {
	as   *model.Assignment
	err  string
	held map[string]string
}

// markFailed gives every container of as that has no reported error the
// apply error f.err (a held container its own reason, f.held): one not
// running, or not there, so the server can fail the deployment instead of
// waiting; and one that runs without as's config (applied), marked
// api.NotAppliedPrefix, so the server never reports a deployment done that
// the node did not apply. A held container that runs is marked so even when
// it carries as's config: what was held may be its network, which the
// config does not hold. With no f.err, only the held are marked. obs is what
// the runtime observed (their config hashes).
func markFailed(states []api.ContainerState, obs []runtime.Observed, as *model.Assignment, f applyFailure) []api.ContainerState {
	idx := map[string]int{}
	for i, s := range states {
		idx[s.Name] = i
	}
	seen := map[string]runtime.Observed{}
	for _, o := range obs {
		seen[o.Name] = o
	}
	for _, c := range as.Containers {
		msg, held := f.held[c.Name]
		if !held {
			msg = f.err
		}
		if msg == "" {
			continue
		}
		i, ok := idx[c.Name]
		if !ok {
			states = append(states, api.ContainerState{Name: c.Name, Error: msg})
			continue
		}
		switch {
		case states[i].Error != "":
		case states[i].State != api.StateRunning:
			states[i].Error = msg
		case held || !applied(c, seen[c.Name]):
			states[i].Error = api.NotAppliedPrefix + msg
		}
	}
	return states
}

// applied reports whether the observed container o runs c's config: it
// carries the config hash c wants, or, built before U1 (no build version),
// c's prior hash, as the runtime's own check has it.
func applied(c model.Container, o runtime.Observed) bool {
	want := c.ConfigHash
	if want == "" {
		want = c.Labels[resolve.LabelConfigHash]
	}
	if o.ConfigHash == want {
		return true
	}
	_, hasBuild := o.Labels[resolve.LabelBuildVersion]
	return !hasBuild && c.PriorHash != "" && o.ConfigHash == c.PriorHash
}

// HTTPClient is the agent's HTTP client: a blackholed or half-open server
// fails fast (5 s dial and TLS handshake), while the response-header wait
// outlasts the server's long-poll. It has no overall timeout; each request
// is bounded by PollTimeout or ReportTimeout through its context.
//
// With pins ("sha256:..."; any one may match) it trusts exactly those server
// keys and speaks https only (api.PinnedHTTPClient); an unusable pin gives a
// client that fails every request. Without pins it is the plain client.
func HTTPClient(pins ...string) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = 5 * time.Second
	tr.ResponseHeaderTimeout = api.DefaultPollTimeout + 30*time.Second
	c := &http.Client{Transport: tr}
	if len(pins) == 0 {
		return c
	}
	pc, err := api.PinnedHTTPClient(c, pins)
	if err != nil {
		return &http.Client{Transport: failingTransport{err}}
	}
	return pc
}

// failingTransport answers every request with err.
type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

// edgeGatewayer is a runtime that can read a managed network's gateway.
type edgeGatewayer interface {
	NetworkGateway(ctx context.Context, name string) (string, error)
}

// edgeGateway is sg-edge's IPv4 gateway as the runtime has it, for the
// report ("" when the runtime cannot tell or the network is not there): the
// control plane routes the public entry only to it.
func (a *Agent) edgeGateway(ctx context.Context) string {
	g, ok := a.Runtime.(edgeGatewayer)
	if !ok || a.edgeRefused {
		return ""
	}
	gw, err := g.NetworkGateway(ctx, ingress.EdgeNetwork)
	if err != nil {
		// Once per change: Docker trouble is also in the runtime's own errors.
		if err.Error() != a.edgeErr {
			a.edgeErr = err.Error()
			a.logf("sheerglass-agent: read %s's gateway: %v", ingress.EdgeNetwork, err)
		}
		return ""
	}
	a.edgeErr = ""
	return gw
}

// keyProofRequired reports whether ae is the server refusing a new node
// key without a proof of the current one: by its code, or, from a server
// older than error codes, by its text.
func keyProofRequired(ae *api.Error) bool {
	if ae.Code != "" {
		return ae.Code == api.CodeKeyProofRequired
	}
	return ae.Message == api.ErrKeyProofRequired
}
