package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Jobs. A job is a command a spec runs on a cron schedule in the container
// setup of one of its services. The server's scheduler calls JobTick every
// 30 s; each job fires at most once per tick, for its most recent scheduled
// time since it last fired, and only within its starting_deadline, so a
// server that was down fires at most one catch-up run per job and never a
// burst. Scheduled runs are queued like one-off runs (runs.go) with trigger
// schedule and actor system; they are audited only when they fail.

// ActorSystem is the actor of what SheerGlass does on its own, such as a
// scheduled run.
const ActorSystem = "system"

// jobTimeFormat is how WarnJobFailed writes when a run failed.
const jobTimeFormat = "2006-01-02 15:04 UTC"

// Why a scheduled time did not fire.
const (
	skipDeadline = "missed its starting deadline"
	skipForbid   = "the previous run was still going (concurrency forbid)"
)

// jobSearchWindow bounds how far back a tick looks for scheduled times: a
// time older than this is past any starting_deadline.
const jobSearchWindow = 2 * spec.MaxStartingDeadline

// handleRunJob answers POST /v1/apps/{app}/jobs/{job}/run (Service.RunJob).
func (s *Server) handleRunJob(w http.ResponseWriter, r *http.Request, p principal) {
	app, ok := appName(w, r)
	if !ok {
		return
	}
	info, err := s.RunJob(r.Context(), p.as(r.Context()), app, r.PathValue("job"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// RunJob runs app's job now, as the app's latest spec defines it, with
// trigger job and the actor recorded, and audits run.started. It ignores
// the job's concurrency and leaves its schedule alone. An unknown app or
// job is KindNotFound; otherwise it refuses what StartRun refuses.
func (s *Service) RunJob(ctx context.Context, a Actor, app, job string) (RunInfo, error) {
	if err := s.canRun(ctx, a, app); err != nil {
		return RunInfo{}, err
	}
	if err := checkApp(app); err != nil {
		return RunInfo{}, err
	}
	if !appNameRe.MatchString(job) {
		return RunInfo{}, serviceErr(KindInvalid, "job is not a valid job name")
	}
	sc, err := s.scope(ctx, a, authz.Deploy)
	if err != nil {
		return RunInfo{}, err
	}
	sp, err := storedApp(ctx, sc, app)
	if err != nil {
		return RunInfo{}, err
	}
	if sp == nil {
		return RunInfo{}, s.noSpec(ctx, sc, app)
	}
	j, ok := sp.Jobs[job]
	if !ok {
		return RunInfo{}, serviceErr(KindNotFound, "app %q has no job %q", app, job)
	}
	return s.startRun(ctx, a, app, jobRequest(j), runOpts{job: job, trigger: store.TriggerJob})
}

// jobRequest is the run request of job j.
func jobRequest(j spec.Job) RunRequest {
	req := RunRequest{Service: j.Service, Command: slices.Clone(j.Command), Secrets: slices.Clone(j.Secrets),
		Timeout: j.Timeout.D().String()}
	if len(j.Env) > 0 {
		req.Env = maps.Clone(j.Env)
	}
	return req
}

// JobTick fires the jobs that are due at now, in every org's apps whose
// latest spec has jobs; it first marks each org's lost runs failed,
// judged at now. The state of a job no longer in
// its app's spec is forgotten, so a job added again starts afresh. A job
// with no state, or whose schedule or timezone changed since, is recorded
// as fired at now without firing, so it waits for its next time. A job's
// most recent scheduled time after it last fired and at or before now (in
// the job's timezone, like cron across DST: see nextFire) is due: it fires
// if now is within the job's starting_deadline of it, and is otherwise
// recorded as a skipped run. While a run of the job is queued or running,
// concurrency forbid records a skipped run, replace asks for the old runs
// not yet asked to stop to stop (audited as run.stop by system) and fires,
// allow fires. A skip is not recorded when the job's newest run is already
// a skip for the same reason: one record stands for the streak. A run
// that cannot be started is recorded as failed. The job's new last fire is
// saved in the same transaction as the run or record. A failure in one app
// does not stop the others; the failures are returned together, each
// naming its org, app and job (never an env or secret value).
func (s *Service) JobTick(ctx context.Context, now time.Time) error {
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return fmt.Errorf("jobs: orgs: %w", err)
	}
	var errs []error
	fail := func(err error) { errs = append(errs, err) }
	for _, o := range orgs {
		org := o.ID
		sc := s.systemScope(org)
		if err := s.sweepLostRuns(ctx, sc, now); err != nil {
			fail(fmt.Errorf("jobs: org %s: lost runs: %w", org, err))
		}
		apps, err := specApps(ctx, sc)
		if err != nil {
			fail(fmt.Errorf("jobs: org %s: apps: %w", org, err))
			continue
		}
		for _, app := range apps {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// The app's id before its spec: every write of a tick checks,
			// in its transaction, that the app is still this one.
			appID, err := readAppID(ctx, sc, app)
			if err != nil {
				fail(fmt.Errorf("jobs: %s/%s: %w", org, app, err))
				continue
			}
			if appID == "" {
				continue
			}
			sp, err := storedApp(ctx, sc, app)
			if unreadable(err) {
				s.logDamagedSpec(org, app) // its jobs fire again once it is deployed
				continue
			}
			if err != nil {
				fail(fmt.Errorf("jobs: %s/%s: %w", org, app, err))
				continue
			}
			if sp == nil {
				continue
			}
			// An app being renamed or moved fires nothing and keeps its
			// jobs' state: they fire once it settles, within their
			// starting_deadline.
			if state, _, err := sc.AppState(ctx, app); err != nil && !errors.Is(err, store.ErrNotFound) {
				fail(fmt.Errorf("jobs: %s/%s: %w", org, app, err))
				continue
			} else if state != store.AppStateNone {
				continue
			}
			names := slices.Sorted(maps.Keys(sp.Jobs))
			if err := sc.DeleteJobStates(ctx, app, names); err != nil {
				fail(fmt.Errorf("jobs: %s/%s: %w", org, app, err))
				continue
			}
			for _, name := range names {
				if err := s.tickJob(ctx, sc, app, appID, name, sp.Jobs[name], now); err != nil {
					fail(fmt.Errorf("jobs: %s/%s job %s: %w", org, app, name, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// jobScheduleKey is what a job's last fire is counted under: a change to
// either starts the job afresh.
func jobScheduleKey(j spec.Job) string { return j.Schedule + " " + j.Timezone }

// wallClock is t's minute on the clock of loc.
func wallClock(t time.Time, loc *time.Location) string { return t.In(loc).Format("2006-01-02 15:04") }

// zoneChange is a change of loc's UTC offset at instant at, from before to
// after (seconds east of UTC).
type zoneChange struct {
	at            time.Time
	before, after int
}

// zoneChanges are loc's offset changes in (from, to], found a day at a time
// and then to the second.
func zoneChanges(loc *time.Location, from, to time.Time) []zoneChange {
	var out []zoneChange
	_, off := from.In(loc).Zone()
	for cur := from; cur.Before(to); {
		next := cur.Add(24 * time.Hour)
		if next.After(to) {
			next = to
		}
		if _, o := next.In(loc).Zone(); o != off {
			lo, hi := cur, next // off at lo, o at hi
			for hi.Sub(lo) > time.Second {
				mid := lo.Add(hi.Sub(lo) / 2)
				if _, m := mid.In(loc).Zone(); m == off {
					lo = mid
				} else {
					hi = mid
				}
			}
			out = append(out, zoneChange{at: hi.Truncate(time.Second), before: off, after: o})
			off = o
		}
		cur = next
	}
	return out
}

// nextFire is sched's next time after t, like cron across DST: a time that
// a spring-forward skips (02:30 when 02:00 becomes 03:00) fires once, at
// the change. (A time that a fall-back repeats is seen twice here; dueTime
// fires it once for a fixed-hour job, by its wall-clock time.)
func nextFire(sched cron.Schedule, t time.Time) time.Time {
	n := sched.Next(t)
	ss, ok := sched.(*cron.SpecSchedule)
	if n.IsZero() || !ok || ss.Location == nil {
		return n
	}
	for _, c := range zoneChanges(ss.Location, t, n) {
		gap := time.Duration(c.after-c.before) * time.Second
		if gap <= 0 {
			continue
		}
		// The skipped clock times, as instants of the offset before the change.
		before := *ss
		before.Location = time.FixedZone("", c.before)
		if x := before.Next(c.at.Add(-time.Second)); !x.IsZero() && x.Before(c.at.Add(gap)) {
			return c.at
		}
	}
	return n
}

// fixedHour reports whether sched runs only at some hours of the day (its
// hour field is neither * nor every hour). Like cron, only such a job runs
// once in the hour a fall-back repeats; a job that runs every hour or more
// often runs in both passes.
func fixedHour(sched cron.Schedule) bool {
	ss, ok := sched.(*cron.SpecSchedule)
	if !ok {
		return false
	}
	const starBit = 1 << 63 // robfig/cron's mark of a * field
	const allHours = 1<<24 - 1
	return ss.Hour&starBit == 0 && ss.Hour&allHours != allHours
}

// dueTime looks at sched's times after last and at or before now. latest
// is the most recent of them (zero if none). due is the most recent that
// fires (zero if none): for a fixed-hour job (fixedHour) one whose wall
// clock in loc differs from last's, so the second pass of a clock time a
// fall-back repeats does not fire again; for any other job, latest. Only
// the last jobSearchWindow before now is walked: times before it are
// reported as the window's start, which is past any starting deadline
// and, like the real time, leaves no scheduled time between it and now.
func dueTime(sched cron.Schedule, loc *time.Location, last, now time.Time) (due, latest time.Time) {
	from := last
	if floor := now.Add(-jobSearchWindow); from.Before(floor) {
		if t := nextFire(sched, from); !t.IsZero() && !t.After(floor) {
			due, latest = floor, floor
		}
		from = floor
	}
	dedupe := fixedHour(sched)
	lastWall := wallClock(last, loc)
	for t := nextFire(sched, from); !t.IsZero() && !t.After(now); t = nextFire(sched, t) {
		latest = t
		if !dedupe || wallClock(t, loc) != lastWall {
			due = t
		}
	}
	return due, latest
}

// tickJob fires or skips job name of app if it is due at now. sc is the
// scheduler's handle on the app's organisation; appID is the app's id, read
// before its spec (j).
func (s *Service) tickJob(ctx context.Context, sc *store.Scoped, app, appID, name string, j spec.Job, now time.Time) error {
	key := jobScheduleKey(j)
	// Every write of the tick checks, in its transaction, that the app is
	// still appID and is not being renamed or moved; one that is not
	// (errAppChanging) writes nothing, and the job is ticked again later.
	err := s.tickJobWrites(ctx, sc, app, appID, name, j, key, now)
	var changing *errAppChanging
	if errors.As(err, &changing) {
		return nil
	}
	return err
}

// tickJobWrites is tickJob's work once the app's id (appID) is read.
func (s *Service) tickJobWrites(ctx context.Context, sc *store.Scoped, app, appID, name string, j spec.Job, key string, now time.Time) error {
	sched, err := j.Cron()
	if err != nil {
		return err
	}
	loc, err := j.Location()
	if err != nil {
		return err
	}
	org := sc.Org()
	st, ok, err := sc.JobState(ctx, app, name)
	if err != nil {
		return err
	}
	// A last fire "after now" was written by a clock that was ahead and was
	// put right: the job starts afresh, as a new one, rather than wait for
	// that time.
	if !ok || st.Schedule != key || st.LastFire.After(now) {
		return s.st.Tx(ctx, func(tx *store.Store) error {
			if err := s.refuseChanging(ctx, sc.In(tx), app, appID); err != nil {
				return err
			}
			return sc.In(tx).SetJobState(ctx, app, name, store.JobState{LastFire: now, Schedule: key})
		})
	}
	due, latest := dueTime(sched, loc, st.LastFire, now)
	if latest.IsZero() {
		return nil
	}
	fired := store.JobState{LastFire: latest, Schedule: key}
	save := func(tx *store.Store) error {
		if err := s.refuseChanging(ctx, sc.In(tx), app, appID); err != nil {
			return err
		}
		return sc.In(tx).SetJobState(ctx, app, name, fired)
	}
	if due.IsZero() {
		return s.st.Tx(ctx, save) // a repeated clock time: already fired
	}
	runs, err := sc.Runs(ctx, app, name, 0)
	if err != nil {
		return err
	}
	skip := func(why string) error {
		// A skip right behind another for the same reason adds nothing:
		// one record stands for the streak, so skips do not crowd out the
		// job's history.
		if len(runs) > 0 && runs[0].State == store.RunSkipped && runs[0].Error == why {
			return s.st.Tx(ctx, save)
		}
		return s.recordJobRun(ctx, sc, app, name, j, store.RunSkipped, why, now, save)
	}
	if now.Sub(due) > j.StartingDeadline.D() {
		return skip(skipDeadline)
	}
	var active, toStop []store.Run
	for _, r := range runs {
		if !runFinished(r.State) {
			active = append(active, r)
			if !r.StopRequested {
				toStop = append(toStop, r)
			}
		}
	}
	if len(active) > 0 {
		switch j.Concurrency {
		case spec.ConcurrencyForbid:
			return skip(skipForbid)
		case spec.ConcurrencyReplace:
			// A run already asked to stop is not asked (or audited) again.
			if err := s.stopJobRuns(ctx, sc, name, toStop, now); err != nil {
				return err
			}
		}
	}
	sys := Actor{Org: org, Name: ActorSystem, Source: audit.SourceSystem}
	_, err = s.startRun(ctx, sys, app, jobRequest(j), runOpts{job: name, trigger: store.TriggerSchedule, at: now, inTx: save})
	var changing *errAppChanging
	if errors.As(err, &changing) {
		// Renamed or moved since the tick looked: nothing is saved, and
		// the job fires at a later tick, within its deadline.
		return err
	}
	var se *ServiceError
	if errors.As(err, &se) {
		// The run cannot start (no live image, a missing secret, ...): it
		// is recorded as failed, so Status warns, and not retried.
		why := truncateText(s.redactError(ctx, sc, app, "could not start: "+se.Message), maxRunError)
		return s.recordJobRun(ctx, sc, app, name, j, store.RunFailed, why, now, save)
	}
	return err // another failure saved nothing: retried at the next tick, within the deadline
}

// stopJobRuns asks for job's runs to stop (concurrency replace) and audits
// each stop as run.stop by system. sc is the scheduler's handle on the
// runs' organisation.
func (s *Service) stopJobRuns(ctx context.Context, sc *store.Scoped, job string, runs []store.Run, now time.Time) error {
	ctx = audit.WithSource(ctx, audit.SourceSystem)
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		for _, r := range runs {
			if err := requestRunStop(ctx, sc.In(tx), r, now); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: r.Org, Actor: ActorSystem, Action: "run.stop",
				Target: r.App + "/" + r.Service, App: r.App, Data: map[string]any{"run": r.ID, "state": r.State, "job": job,
					"reason": "replaced by a new run (concurrency replace)"}})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, r := range runs {
		s.wake.notify(runKey(r.Org, r.ID))
		s.wake.notify(nodeKey(r.NodeID))
	}
	return nil
}

// recordJobRun records a scheduled run of job name that never reached a
// node, finished at once in state with error why, and calls inTx in the
// same transaction. A skipped run is not audited; a failed one is, as
// run.finished, and raises job.failed in the same transaction.
func (s *Service) recordJobRun(ctx context.Context, sc *store.Scoped, app, name string, j spec.Job, state, why string, now time.Time,
	inTx func(*store.Store) error) error {
	org := sc.Org()
	id, err := newRunID()
	if err != nil {
		return err
	}
	envNames := slices.Sorted(maps.Keys(j.Env))
	secretNames := slices.Clone(j.Secrets)
	slices.Sort(secretNames)
	secretNames = slices.Compact(secretNames)
	r := store.Run{Org: org, ID: id, App: app, Service: j.Service, Job: name, Trigger: store.TriggerSchedule,
		Actor: ActorSystem, Command: slices.Clone(j.Command), EnvNames: envNames, SecretNames: secretNames,
		Timeout: j.Timeout.D(), State: state, Error: why, CreatedAt: now, FinishedAt: now}
	ctx = audit.WithSource(ctx, audit.SourceSystem)
	return s.st.Tx(ctx, func(tx *store.Store) error {
		if err := sc.In(tx).InsertRun(ctx, r); err != nil {
			return err
		}
		if err := inTx(tx); err != nil {
			return err
		}
		if state == store.RunSkipped {
			return nil
		}
		if _, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: ActorSystem, Action: "run.finished",
			Target: app + "/" + j.Service, App: app, Data: map[string]any{"run": id, "state": state, "trigger": store.TriggerSchedule,
				"job": name, "error": why}}); err != nil {
			return err
		}
		if state == store.RunFailed {
			s.raiseJobFailed(ctx, tx, sc.In(tx), app, name, id, why)
		}
		return nil
	})
}

// jobWarnings are the WarnJobFailed warnings of sc's apps: one for each
// job, in the latest spec of an app, whose latest finished run failed or
// timed out. Skipped runs do not count.
func (s *Service) jobWarnings(ctx context.Context, sc *store.Scoped) ([]Warning, error) {
	apps, err := specApps(ctx, sc)
	if err != nil {
		return nil, err
	}
	var out []Warning
	for _, app := range apps {
		sp, err := storedApp(ctx, sc, app)
		if err != nil || sp == nil {
			continue // a spec that no longer parses has no jobs to warn of
		}
		for _, name := range slices.Sorted(maps.Keys(sp.Jobs)) {
			runs, err := sc.Runs(ctx, app, name, 0)
			if err != nil {
				return nil, err
			}
			i := slices.IndexFunc(runs, func(r store.Run) bool {
				return runFinished(r.State) && r.State != store.RunSkipped
			})
			if i < 0 {
				continue
			}
			if w, ok := jobFailedWarning(runs[i]); ok {
				out = append(out, w)
			}
		}
	}
	return out, nil
}

// jobFailedWarning is the warning for r, a job's latest finished run, if it
// failed or timed out.
func jobFailedWarning(r store.Run) (Warning, bool) {
	var how string
	switch {
	case r.State == store.RunTimedOut:
		how = "timed out"
	case r.State != store.RunFailed:
		return Warning{}, false
	case r.ExitCode != nil:
		how = fmt.Sprintf("exit %d", *r.ExitCode)
	default:
		how = "did not run"
	}
	at := r.FinishedAt
	if at.IsZero() {
		at = r.CreatedAt
	}
	return Warning{Kind: WarnJobFailed, Message: fmt.Sprintf("job %s/%s failed at %s (%s): sheerglass runs logs %s",
		r.App, r.Job, at.UTC().Format(jobTimeFormat), how, r.ID)}, true
}
