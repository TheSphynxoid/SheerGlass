package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	sgclock "github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
)

// StateFile, in the agent's state dir, keeps each job's last run times so a
// restart knows what it missed. Mode 0600.
const StateFile = "backups.json"

// WeeklyCheck is when each resource's backups are checked (node local
// time), once a successful backup exists.
const WeeklyCheck = "0 4 * * 0"

// MissedAfter: at startup, a job whose last successful backup (or, never
// attempted, its first sight) is older than this runs at once.
const MissedAfter = 25 * time.Hour

// TickEvery is how often the scheduler looks for due work.
const TickEvery = 30 * time.Second

// maxPendingResults bounds results kept while the control plane is
// unreachable; the oldest go.
const maxPendingResults = 200

// maxHandledRequests bounds the remembered request ids.
const maxHandledRequests = 1000

// Request is an on-demand run asked for through the control plane, of
// organisation Org's app (a node may serve several organisations, each
// with an app of the name). A server older than A2b sends no Org: the
// request is then of the node's one organisation.
type Request struct {
	ID       string `json:"id"`
	Org      string `json:"org,omitempty"`
	App      string `json:"app"`
	Resource string `json:"resource"`
	Kind     string `json:"kind"` // KindBackup, KindCheck, KindCheckFull or KindImport
	// Import is what a KindImport request imports.
	Import *ImportSpec `json:"import,omitempty"`
}

// jobState is what the scheduler remembers of one job (keyed by key) or
// one repository (keyed by repoKey) across restarts.
type jobState struct {
	FirstSeen   time.Time `json:"first_seen"`
	LastAttempt time.Time `json:"last_attempt"`
	LastOK      time.Time `json:"last_ok"`
	// LastCheck is, of a job, its last successful check; of a
	// repository, the last slice of its data read without error.
	LastCheck time.Time `json:"last_check"`
	// Sizes, of a job, is its size on each repository it backs up to.
	Sizes map[string]*sizeState `json:"sizes,omitempty"`
	// Of a repository: its last successful prune, and the slice of its
	// data the next check reads (1 to RepoCheckSlices; 0 before the
	// first).
	LastPrune time.Time `json:"last_prune,omitzero"`
	Slice     int       `json:"slice,omitempty"`
}

// WeeklyPrune is when each repository the node backs up to is pruned
// (node local time), once a week, after the weekly checks.
const WeeklyPrune = WeeklyCheck

// due is the next time one kind of work of a job is due, and the schedule
// it was computed from.
type due struct {
	at   time.Time
	spec string
}

// Scheduler runs a node's backup jobs on their schedules, their weekly
// checks and on-demand requests, one at a time, and reports every result.
// The organisations on the node take turns, one piece of work each (turns),
// so one organisation's work holds another's back by one job at most, each
// bounded in time. SetJobs and Request may be called from any goroutine; the
// work runs in Run's (or the caller of Tick's) goroutine.
type Scheduler struct {
	// Secrets returns the held assignment's secret values (its containers'
	// env), which a tool's text may quote. It is asked only when an error's
	// text is to be logged or reported, and nothing it returns is kept
	// beyond that: the scheduler holds no app secret between runs. An
	// error from it withholds the text. Nil: no app secrets.
	Secrets func() ([]string, error)

	Restic   *Restic
	Exec     Execer
	DataRoot string // volume jobs' paths lie under <DataRoot>/volumes
	StateDir string // StateFile and restore scratch directories
	// WriteFile persists the state file (0600); os.WriteFile when nil.
	WriteFile func(path string, data []byte) error
	Now       func() time.Time // time.Now when nil
	Logf      func(format string, args ...any)
	// Export reads import sources (runtime.Runtime); nil refuses postgres
	// imports. Rsync runs the host rsync for volume imports; nil refuses
	// them. OwnTree gives an imported volume directory and everything
	// under it to the volume's owner; ownTree when nil, which never
	// follows a symlink a container swaps in during the walk (a no-op
	// off Linux). ReportImport delivers import results; nil drops them
	// (logged).
	Export       Exporter
	Rsync        Runner
	OwnTree      func(ctx context.Context, dir string, uid, gid int) error
	ReportImport func(ctx context.Context, r ImportResult) error
	// ImportRoots are the host directories volume imports may read
	// (agent.yaml import_roots); none refuses volume imports.
	ImportRoots []string
	// DiskFree tells the free space on a directory's filesystem; the
	// filesystem's own count (statfs on Linux) when nil.
	DiskFree func(dir string) (free int64, ok bool)
	// Hold takes the node's work lock shared and returns its release (the
	// agent's work lock: image cleanup never runs while it is held). It is
	// taken around each backup, check, import, restore and prune, and
	// released before the results are reported; nil holds nothing. A
	// shared hold never waits on another, so work here never waits on
	// other work for it.
	Hold func() (release func())
	// JobTimeout bounds each backup of a resource (to all its targets), each
	// scheduled check and each prune (agent.yaml backup_timeout);
	// DefaultJobTimeout when 0. One that runs longer is stopped and reported
	// as failed, and the work after it goes on. Clock times it; the real
	// clock when nil.
	JobTimeout time.Duration
	// LongJobTimeout bounds each import, restore and full check asked for
	// (agent.yaml backup_long_timeout); DefaultLongJobTimeout when 0. One
	// that runs longer is stopped and reported as failed.
	LongJobTimeout time.Duration
	// BoundDirs lists the directories below the volumes folder that a
	// container on the node binds (the runtime's). An import or a restore
	// writes into a volume's directory only when it neither holds nor lies
	// inside one of them; when it is nil or fails, nothing is written.
	BoundDirs func(ctx context.Context) ([]string, error)
	Clock     sgclock.Clock

	report func(ctx context.Context, r Result) error
	batch  batchLimits // a full check's; zero for the defaults

	mu      sync.Mutex
	jobs    []model.BackupJob
	reqs    []Request
	handled map[string]bool
	order   []string // handled ids, oldest first
	wake    chan struct{}

	// Owned by the goroutine doing the work.
	state          map[string]*jobState
	next           map[string]due
	started        bool
	pending        []Result
	pendingImports []ImportResult
	// repoChecked is each repository's data check done in this round of
	// work (a Tick or a Check), shared by the checks of its resources.
	repoChecked map[string]error
	// namesMigrated: migrateNames has run (once there were jobs).
	namesMigrated bool
	// queues is each organisation's work waiting for its turn, in the
	// order it runs (as enqueue places it); queued names the scheduled
	// work among it (key|backup, key|check), which is never queued twice;
	// turn is the organisation whose turn was the last; seq numbers the
	// work as it is queued.
	queues map[string][]work
	queued map[string]bool
	turn   string
	seq    uint64
	// gathered is seq when the last gather began.
	gathered uint64
}

// work is one piece of an organisation's backup work: a request (req),
// with the ids of the same requests that joined it while it waited (also),
// or a scheduled backup or check of the job keyed job. seq is its place
// in the order work was queued.
type work struct {
	class int
	job   string
	check bool
	req   *Request
	also  []string
	seq   uint64
}

// The classes of work. Scheduled work runs in their order: due dumps, due
// volume backups, then due weekly checks; work asked for runs in the order
// it came, behind the work queued before it, except that imports,
// restores and full checks asked for (classLong), which can take hours,
// let scheduled work queued after them go first.
const (
	classAsked = iota
	classDump
	classVolume
	classCheck
	classLong
)

// NewScheduler returns a Scheduler that reports results through report.
func NewScheduler(r *Restic, exec Execer, dataRoot, stateDir string, report func(context.Context, Result) error) *Scheduler {
	return &Scheduler{Restic: r, Exec: exec, DataRoot: dataRoot, StateDir: stateDir, report: report,
		handled: map[string]bool{}, wake: make(chan struct{}, 1), next: map[string]due{}}
}

func (s *Scheduler) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// hold takes Hold (when set) and returns its release, which is idempotent:
// callers release it explicitly before reporting and defer it too, so a
// panic never leaves it held.
func (s *Scheduler) hold() (release func()) {
	if s.Hold == nil {
		return func() {}
	}
	var once sync.Once
	r := s.Hold()
	return func() { once.Do(r) }
}

func (s *Scheduler) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// SetJobs replaces the jobs (from a newly applied assignment).
func (s *Scheduler) SetJobs(jobs []model.BackupJob) {
	var ok []model.BackupJob
	for _, j := range jobs {
		// A job's names reach root's tools as arguments: one that isn't a
		// plain name is no job of this node's.
		if err := checkJobNames(j); err != nil {
			s.logf("sheerglass-agent: a backup job is refused: %v", err)
			continue
		}
		ok = append(ok, j)
	}
	s.mu.Lock()
	s.jobs = ok
	s.mu.Unlock()
}

// scrubbed is text without the held assignment's secret values (Secrets)
// and the jobs' targets' passwords, in every form (redact.Secrets). The
// values live for this call only. When they can't be told, nothing of the
// text goes on.
func (s *Scheduler) scrubbed(text string) string {
	if text == "" {
		return ""
	}
	var values []string
	if s.Secrets != nil {
		v, err := s.Secrets()
		if err != nil {
			return redact.Marker
		}
		values = v
	}
	s.mu.Lock()
	for _, j := range s.jobs {
		for _, t := range j.Targets {
			values = append(values, t.Password)
		}
	}
	s.mu.Unlock()
	return redact.New(values...).Text(text)
}

// Request queues an on-demand run. A request id already seen is ignored,
// so a request fetched again before its result was delivered runs once.
func (s *Scheduler) Request(r Request) {
	s.mu.Lock()
	if s.handled[r.ID] {
		s.mu.Unlock()
		return
	}
	s.handled[r.ID] = true
	s.order = append(s.order, r.ID)
	if n := len(s.order) - maxHandledRequests; n > 0 {
		for _, id := range s.order[:n] {
			delete(s.handled, id)
		}
		s.order = append([]string(nil), s.order[n:]...)
	}
	s.reqs = append(s.reqs, r)
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run does due work every TickEvery and at once on a request, until ctx
// ends.
func (s *Scheduler) Run(ctx context.Context) error {
	if w := s.Restic.VersionWarning(ctx); w != "" {
		s.logf("sheerglass-agent: %s", w)
	}
	t := time.NewTicker(TickEvery)
	defer t.Stop()
	for {
		s.Tick(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		case <-s.wake:
		}
	}
}

func key(j model.BackupJob) string { return j.Org + "/" + j.App + "/" + j.Resource }

// jobOf is the index in jobs of request r's job (-1 for none): the job of
// r's organisation, app and resource. A request naming no organisation (a
// server older than A2b, whose node serves one) is matched by app and
// resource alone, as before.
func jobOf(jobs []model.BackupJob, r Request) int {
	i := -1
	for k, j := range jobs {
		if j.App == r.App && j.Resource == r.Resource && (r.Org == "" || j.Org == r.Org) {
			i = k
		}
	}
	return i
}

// Tick delivers undelivered results, then runs the work there is, one piece
// at a time, until none is left: each organisation's queued backups and
// quick checks, its due backups (database dumps before volumes), its due
// weekly checks, then its queued imports, restores and full checks. The
// organisations take turns, one piece each (round): what one of them has
// waits for one piece of each other's at most, never for all of it. Work
// that comes due or is asked for meanwhile joins its organisation's queue
// before the next round. The weekly prunes run once no work is left, after
// the checks. At the first tick, what jobs missed while the agent was down runs at once (see
// missed).
func (s *Scheduler) Tick(ctx context.Context) {
	s.load()
	s.repoChecked = nil
	s.flush(ctx)
	startup := !s.started
	s.started = true
	jobs := s.gather(startup)
	begun, missedPrune := s.seq, startup
	for ctx.Err() == nil {
		// Due prunes run between rounds, once the work this tick began
		// with and every scheduled check are done: whatever is asked for
		// meanwhile, they never wait for it.
		if s.mayPrune(begun) {
			s.prune(ctx, jobs, missedPrune)
			missedPrune = false
		}
		if !s.round(ctx) {
			break
		}
		jobs = s.gather(false)
	}
}

// mayPrune reports whether no work queued by the tick's first gather
// (its seq at most begun) and no scheduled check is still queued.
func (s *Scheduler) mayPrune(begun uint64) bool {
	for _, q := range s.queues {
		for _, w := range q {
			if w.seq <= begun || (w.req == nil && w.check) {
				return false
			}
		}
	}
	return true
}

// gather takes the jobs and the requests there are now and queues, each in
// its organisation's queue, the requests and the scheduled work that is
// due (or, at startup, was missed). It returns the jobs.
func (s *Scheduler) gather(startup bool) []model.BackupJob {
	s.mu.Lock()
	jobs, reqs := s.jobs, s.reqs
	s.reqs = nil
	s.mu.Unlock()
	s.gathered = s.seq
	s.migrateNames(jobs)
	missed := s.missed(jobs, startup)
	for _, r := range reqs {
		class := classAsked
		if r.Kind == KindImport || r.Kind == KindCheckFull {
			class = classLong
		}
		org := r.Org
		if i := jobOf(jobs, r); i >= 0 {
			org = jobs[i].Org // a request of a server older than A2b names none
		}
		s.enqueue(org, work{class: class, req: &r})
	}
	for _, j := range jobs {
		if j.Off {
			continue
		}
		k := key(j)
		if due := s.isDue(k+"|backup", j.Schedule, s.now()); due || missed[k].backup {
			class := classVolume
			if j.Kind == model.BackupPostgres {
				class = classDump // small: a large volume never holds the night's dumps back
			}
			s.enqueue(j.Org, work{class: class, job: k})
		}
		if due := s.isDue(k+"|check", WeeklyCheck, s.now()); due || missed[k].check {
			s.enqueue(j.Org, work{class: classCheck, job: k, check: true})
		}
	}
	return jobs
}

// queuedKey names scheduled work w in queued.
func (w work) queuedKey() string {
	if w.check {
		return w.job + "|check"
	}
	return w.job + "|backup"
}

// enqueue puts w in org's queue, behind the work queued before it but as
// ahead says. Scheduled
// work already queued is not queued again, and a request of an app,
// resource and kind already asked for and still waiting (an import
// aside) joins that one: it runs once and answers both.
func (s *Scheduler) enqueue(org string, w work) {
	if s.queues == nil {
		s.queues, s.queued = map[string][]work{}, map[string]bool{}
	}
	q := s.queues[org]
	if w.req == nil {
		if s.queued[w.queuedKey()] {
			return
		}
		s.queued[w.queuedKey()] = true
	} else if w.req.Kind != KindImport {
		for i := range q {
			if o := q[i].req; o != nil && o.App == w.req.App && o.Resource == w.req.Resource && o.Kind == w.req.Kind {
				q[i].also = append(q[i].also, w.req.ID)
				return
			}
		}
	}
	s.seq++
	w.seq = s.seq
	at := len(q)
	for at > 0 && s.ahead(w, q[at-1]) {
		at--
	}
	s.queues[org] = slices.Insert(q, at, w)
}

// ahead reports whether w, being queued, goes ahead of o, queued before
// it. Scheduled work goes ahead of scheduled work of a later class and of
// long work asked for (classLong); a quick request goes ahead of long work
// asked for in the same gather only. Nothing goes ahead of a quick
// request, so work asked for again and again holds back none queued
// before it.
func (s *Scheduler) ahead(w, o work) bool {
	switch {
	case o.req != nil && o.class == classLong:
		return w.req == nil || (w.class == classAsked && o.seq > s.gathered)
	case o.req == nil:
		return w.req == nil && o.class > w.class
	}
	return false
}

// round gives each organisation with work queued its turn, in the order of
// their ids from the one after the last turn's: one piece of its work each.
// It reports whether there was any.
func (s *Scheduler) round(ctx context.Context) bool {
	var orgs []string
	for org, q := range s.queues {
		if len(q) > 0 {
			orgs = append(orgs, org)
		}
	}
	if len(orgs) == 0 {
		return false
	}
	slices.Sort(orgs)
	first, _ := slices.BinarySearch(orgs, s.turn)
	if first < len(orgs) && orgs[first] == s.turn {
		first++
	}
	for i := range orgs {
		if ctx.Err() != nil {
			break
		}
		org := orgs[(first+i)%len(orgs)]
		w := s.queues[org][0]
		s.queues[org] = s.queues[org][1:]
		if len(s.queues[org]) == 0 {
			delete(s.queues, org)
		}
		s.turn = org
		s.do(ctx, w)
	}
	return true
}

// do runs w with the jobs there are now: a job that was dropped or turned
// off meanwhile has no scheduled work, and a weekly check none before the
// job's first successful backup.
func (s *Scheduler) do(ctx context.Context, w work) {
	s.mu.Lock()
	jobs := s.jobs
	s.mu.Unlock()
	if w.req != nil {
		s.request(ctx, jobs, *w.req, w.also)
		return
	}
	delete(s.queued, w.queuedKey())
	i := slices.IndexFunc(jobs, func(j model.BackupJob) bool { return key(j) == w.job })
	switch {
	case i < 0 || jobs[i].Off:
	case !w.check:
		s.backup(ctx, jobs[i])
	case !s.stateOf(w.job).LastOK.IsZero():
		s.check(ctx, jobs[i], false)
	}
}

// request runs one queued request.
func (s *Scheduler) request(ctx context.Context, jobs []model.BackupJob, r Request, also []string) {
	if ctx.Err() != nil {
		return
	}
	i := jobOf(jobs, r)
	switch {
	case r.Kind == KindImport: // whatever the resource's backups
		s.runImport(ctx, jobs, r)
	case i < 0:
		s.logf("sheerglass-agent: backup request %s: no backup job for %s/%s on this node", r.ID, r.App, r.Resource)
	case jobs[i].Off:
		s.logf("sheerglass-agent: backup request %s: backups of %s/%s are off", r.ID, r.App, r.Resource)
	case r.Kind == KindBackup:
		s.backup(ctx, jobs[i], append([]string{r.ID}, also...)...)
	case r.Kind == KindCheck || r.Kind == KindCheckFull:
		s.check(ctx, jobs[i], r.Kind == KindCheckFull, append([]string{r.ID}, also...)...)
	default:
		s.logf("sheerglass-agent: backup request %s: unknown kind %q", r.ID, r.Kind)
	}
}

// prune prunes each repository the node's jobs have backed up to, once a
// week (WeeklyPrune), and at startup one whose last prune is older than
// CheckMaxAge. A repository is pruned once whatever the number of its
// jobs; a failure is logged and the next week's prune tries again.
func (s *Scheduler) prune(ctx context.Context, jobs []model.BackupJob, startup bool) {
	seen := map[string]bool{}
	for _, j := range jobs {
		if j.Off || s.stateOf(key(j)).LastOK.IsZero() {
			continue
		}
		for _, t := range j.Targets {
			rk := s.Restic.keyOf(t)
			if seen[rk] || ctx.Err() != nil {
				continue
			}
			seen[rk] = true
			st := s.stateOf(rk)
			due := s.isDue(rk+"|prune", WeeklyPrune, s.now())
			missed := startup && !st.LastPrune.IsZero() && s.now().Sub(st.LastPrune) > CheckMaxAge
			if !due && !missed {
				continue
			}
			if err := s.pruneHeld(ctx, t); err != nil {
				s.logf("sheerglass-agent: prune of target %s failed: %s", t.Name, s.scrubbed(scrubTargets(err, j)))
				continue
			}
			st.LastPrune = s.now()
			if err := s.save(); err != nil {
				s.logf("sheerglass-agent: save backup state: %v", err)
			}
		}
	}
}

// pruneHeld prunes target t under the work lock's shared hold.
func (s *Scheduler) pruneHeld(ctx context.Context, t model.BackupTarget) error {
	release := s.hold()
	defer release()
	pctx, timedOut, end := s.bounded(ctx, false)
	defer end()
	return timedOut(s.Restic.Prune(pctx, t))
}

// DefaultJobTimeout is how long one backup of a resource, one scheduled
// check or one prune may run on a node when agent.yaml sets no
// backup_timeout.
const DefaultJobTimeout = 6 * time.Hour

// DefaultLongJobTimeout is how long one import, restore or full check asked
// for may run on a node when agent.yaml sets no backup_long_timeout.
const DefaultLongJobTimeout = 24 * time.Hour

// errJobTimeout is the cause of a job's context ended by its time limit.
var errJobTimeout = errors.New("backup job time limit")

// bounded is ctx ended after JobTimeout (LongJobTimeout for long work: an
// import, a restore or a full check), by the scheduler's clock. timedOut
// turns the error of work that ran out of that time into one that says so
// (and leaves any other as it is); end releases the timer.
func (s *Scheduler) bounded(ctx context.Context, long bool) (jctx context.Context, timedOut func(error) error, end func()) {
	d, what, setting := s.JobTimeout, "a backup, check or prune", "backup_timeout"
	if d <= 0 {
		d = DefaultJobTimeout
	}
	if long {
		d, what, setting = s.LongJobTimeout, "an import, a restore or a full check", "backup_long_timeout"
		if d <= 0 {
			d = DefaultLongJobTimeout
		}
	}
	c := s.Clock
	if c == nil {
		c = sgclock.Real
	}
	jctx, cancel := context.WithCancelCause(ctx)
	jctx = context.WithValue(jctx, jobDeadline{}, c.Now().Add(d))
	timer := c.NewTimer(d)
	stop := make(chan struct{})
	go func() {
		select {
		case <-timer.C():
			cancel(errJobTimeout)
		case <-stop:
		}
	}()
	timedOut = func(err error) error {
		if err != nil && ctx.Err() == nil && errors.Is(context.Cause(jctx), errJobTimeout) {
			return fmt.Errorf("stopped after %s, the longest %s may run on this node (agent.yaml %s)", d, what, setting)
		}
		return err
	}
	return jctx, timedOut, func() {
		close(stop)
		timer.Stop()
		cancel(nil)
	}
}

// jobDeadline keys a bounded job's end in its context: what the job starts
// elsewhere (pg_dump in its container) ends there too (jobTimeLeft).
type jobDeadline struct{}

// jobTimeLeft is how long ctx's job may still run, in whole seconds (at
// least 1), and false for a job that isn't bounded.
func (s *Scheduler) jobTimeLeft(ctx context.Context) (int, bool) {
	end, ok := ctx.Value(jobDeadline{}).(time.Time)
	if !ok {
		return 0, false
	}
	c := s.Clock
	if c == nil {
		c = sgclock.Real
	}
	left := int(math.Ceil(end.Sub(c.Now()).Seconds()))
	return max(left, 1), true
}

// catchUp is the work a job missed while the agent was down.
type catchUp struct{ backup, check bool }

// missed records when each job was first seen and, at startup, decides
// (before any request runs) what each job missed: a backup when its last
// successful one (or, never attempted, its first sight) is older than
// MissedAfter; a check when a backup exists or is caught up and the last
// successful check is older than CheckMaxAge.
func (s *Scheduler) missed(jobs []model.BackupJob, startup bool) map[string]catchUp {
	now := s.now()
	out := map[string]catchUp{}
	seen := false
	for _, j := range jobs {
		if j.Off {
			continue
		}
		st := s.stateOf(key(j))
		if st.FirstSeen.IsZero() {
			st.FirstSeen, seen = now, true
		}
		if !startup {
			continue
		}
		since := st.LastOK
		if st.LastAttempt.IsZero() {
			since = st.FirstSeen
		}
		var c catchUp
		c.backup = now.Sub(since) > MissedAfter
		c.check = (c.backup || !st.LastOK.IsZero()) && now.Sub(st.LastCheck) > CheckMaxAge
		out[key(j)] = c
	}
	if seen {
		if err := s.save(); err != nil {
			s.logf("sheerglass-agent: save backup state: %v", err)
		}
	}
	return out
}

// isDue reports whether work k on schedule spec is due at now, and moves
// it to its next time. Work first seen (or whose schedule changed) is only
// scheduled. A schedule with no next time (the 30th of February) is never
// due: its zero time is no time past.
func (s *Scheduler) isDue(k, spec string, now time.Time) bool {
	sched, err := cron.ParseStandard(spec)
	if err != nil {
		s.logf("sheerglass-agent: backup schedule %q of %s: %v", spec, k, err)
		return false
	}
	d, ok := s.next[k]
	if !ok || d.spec != spec {
		s.next[k] = due{at: sched.Next(now), spec: spec}
		return false
	}
	if d.at.IsZero() || now.Before(d.at) {
		return false
	}
	s.next[k] = due{at: sched.Next(now), spec: spec}
	return true
}

// Backup backs j up to each of its targets, reports the results and
// returns them.
func (s *Scheduler) Backup(ctx context.Context, j model.BackupJob) []Result {
	if err := checkJobNames(j); err != nil {
		s.logf("sheerglass-agent: a backup job is refused: %v", err)
		return nil
	}
	s.load()
	s.migrateJobs()
	return s.backup(ctx, j)
}

// Check checks j's backups on each of its targets (fully when full),
// reports the results and returns them.
func (s *Scheduler) Check(ctx context.Context, j model.BackupJob, full bool) []Result {
	s.load()
	s.migrateJobs()
	s.repoChecked = nil
	return s.check(ctx, j, full)
}

// backup backs j up to each of its targets and reports one result for
// each, or, asked for, one for each of the requests ids it answers.
func (s *Scheduler) backup(ctx context.Context, j model.BackupJob, ids ...string) []Result {
	st := s.stateOf(key(j))
	st.LastAttempt = s.now()
	all := true
	var out []Result
	release := s.hold()
	defer release()
	jctx, timedOut, end := s.bounded(ctx, false)
	defer end()
	for _, t := range j.Targets {
		size, err := s.backupTo(jctx, j, t)
		r := s.result(j, t, KindBackup, "", timedOut(err))
		r.SizeBytes = size
		all = all && r.OK
		out = append(out, answers(r, ids)...)
	}
	release() // the report is not work: cleanup need not wait for it
	if all && len(j.Targets) > 0 {
		st.LastOK = s.now()
	}
	s.finish(ctx, out)
	return out
}

// check checks j's backups on each of its targets, as backup reports.
func (s *Scheduler) check(ctx context.Context, j model.BackupJob, full bool, ids ...string) []Result {
	kind := KindCheck
	if full {
		kind = KindCheckFull
	}
	all := true
	var out []Result
	release := s.hold()
	defer release()
	// A full check, asked for, may take longer than a quick one.
	cctx, timedOut, end := s.bounded(ctx, full)
	defer end()
	for _, t := range j.Targets {
		r := s.result(j, t, kind, "", timedOut(s.checkOn(cctx, j, t, full, len(ids) > 0)))
		all = all && r.OK
		out = append(out, answers(r, ids)...)
	}
	release() // the report is not work
	if all && len(j.Targets) > 0 {
		s.stateOf(key(j)).LastCheck = s.now()
	}
	s.finish(ctx, out)
	return out
}

// answers is r as the answer to each request of ids, or r alone for
// scheduled work (no ids).
func answers(r Result, ids []string) []Result {
	if len(ids) == 0 {
		return []Result{r}
	}
	out := make([]Result, 0, len(ids))
	for _, id := range ids {
		r.RequestID = id
		out = append(out, r)
	}
	return out
}

func (s *Scheduler) result(j model.BackupJob, t model.BackupTarget, kind, reqID string, err error) Result {
	r := Result{RequestID: reqID, Org: j.Org, App: j.App, Resource: j.Resource, Target: t.Name, Kind: kind, OK: err == nil, At: s.now().UTC()}
	if err != nil {
		r.Error = s.scrubbed(scrubTargets(err, j))
		s.logf("sheerglass-agent: %s of %s/%s on %s failed: %s", kind, j.App, j.Resource, t.Name, r.Error)
	}
	return r
}

// scrubTargets is err's text with every password of j's targets taken out.
// Restic's errors are scrubbed already; this catches one target's password
// in another's message.
func scrubTargets(err error, j model.BackupJob) string {
	pws := make([]string, 0, len(j.Targets))
	for _, o := range j.Targets {
		pws = append(pws, o.Password)
	}
	return scrub(err, pws...).Error()
}

// finish persists the state and reports out.
func (s *Scheduler) finish(ctx context.Context, out []Result) {
	if err := s.save(); err != nil {
		s.logf("sheerglass-agent: save backup state: %v", err)
	}
	s.pending = append(s.pending, out...)
	if n := len(s.pending) - maxPendingResults; n > 0 {
		s.pending = append([]Result(nil), s.pending[n:]...)
	}
	s.flush(ctx)
}

// ErrRejected marks a report the control plane refused for good (a 4xx
// such as a job no longer in the node's assignment): retrying cannot help.
var ErrRejected = errors.New("result rejected by the control plane")

// flush delivers pending results in order, backups' then imports'. A
// rejected result is logged and dropped; any other failure stops delivery
// until the next try.
func (s *Scheduler) flush(ctx context.Context) {
	s.flushBackups(ctx)
	s.flushImports(ctx)
}

func (s *Scheduler) flushImports(ctx context.Context) {
	for len(s.pendingImports) > 0 {
		r := s.pendingImports[0]
		if s.ReportImport == nil {
			s.logf("sheerglass-agent: dropping import result of %s/%s: no reporter", r.App, r.Resource)
			s.pendingImports = s.pendingImports[1:]
			continue
		}
		if err := s.ReportImport(ctx, r); err != nil {
			if errors.Is(err, ErrRejected) {
				s.logf("sheerglass-agent: dropping import result of %s/%s: %v", r.App, r.Resource, err)
				s.pendingImports = s.pendingImports[1:]
				continue
			}
			if ctx.Err() == nil {
				s.logf("sheerglass-agent: report import result: %v (will retry)", err)
			}
			return
		}
		s.pendingImports = s.pendingImports[1:]
	}
}

func (s *Scheduler) flushBackups(ctx context.Context) {
	for len(s.pending) > 0 {
		r := s.pending[0]
		if err := s.report(ctx, r); err != nil {
			if errors.Is(err, ErrRejected) {
				s.logf("sheerglass-agent: dropping %s result of %s/%s on %s: %v", r.Kind, r.App, r.Resource, r.Target, err)
				s.pending = s.pending[1:]
				continue
			}
			if ctx.Err() == nil {
				s.logf("sheerglass-agent: report backup result: %v (will retry)", err)
			}
			return
		}
		s.pending = s.pending[1:]
	}
}

// migrateJobs is migrateNames of the jobs set now.
func (s *Scheduler) migrateJobs() {
	s.mu.Lock()
	jobs := s.jobs
	s.mu.Unlock()
	s.migrateNames(jobs)
}

func (s *Scheduler) stateOf(k string) *jobState {
	st := s.state[k]
	if st == nil {
		st = &jobState{}
		s.state[k] = st
	}
	return st
}

// load reads the state file once.
func (s *Scheduler) load() {
	if s.state != nil {
		return
	}
	s.state = map[string]*jobState{}
	b, err := os.ReadFile(filepath.Join(s.StateDir, StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		err = json.Unmarshal(b, &s.state)
	}
	if err != nil {
		s.logf("sheerglass-agent: %s unreadable, starting afresh: %v", StateFile, err)
		s.state = map[string]*jobState{}
	}
}

func (s *Scheduler) save() error {
	b, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	path := filepath.Join(s.StateDir, StateFile)
	if s.WriteFile != nil {
		return s.WriteFile(path, b)
	}
	if err := os.MkdirAll(s.StateDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
