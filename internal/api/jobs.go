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
// time older than this is past any starting_deadline (at most 24h).
const jobSearchWindow = 2 * spec.MaxRunTimeout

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
	if err := canRun(a); err != nil {
		return RunInfo{}, err
	}
	if err := checkApp(app); err != nil {
		return RunInfo{}, err
	}
	if !appNameRe.MatchString(job) {
		return RunInfo{}, serviceErr(KindInvalid, "job is not a valid job name")
	}
	sp, err := s.storedApp(ctx, a.Org, app)
	if err != nil {
		return RunInfo{}, err
	}
	if sp == nil {
		return RunInfo{}, serviceErr(KindNotFound, "app %q has no spec", app)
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

// JobTick fires the jobs that are due at now, in every org with a stored
// spec and every app whose latest spec has jobs; it first marks each
// org's lost runs failed. A job with no record of firing is recorded as
// fired at now without firing, so a new job waits for its first time. A
// job's most recent scheduled time after it last fired and at or before
// now (in the job's timezone) is due: it fires if now is within the job's
// starting_deadline of it, and is otherwise recorded as a skipped run.
// While a run of the job is queued or running, concurrency forbid records
// a skipped run, replace asks for the old run to stop and fires, allow
// fires. A run that cannot be started is recorded as failed. A failure in
// one app does not stop the others; the failures are returned together,
// each naming its org, app and job (never an env or secret value).
func (s *Service) JobTick(ctx context.Context, now time.Time) error {
	orgs, err := s.distinct(ctx, `SELECT DISTINCT org_id FROM specs ORDER BY org_id`)
	if err != nil {
		return fmt.Errorf("jobs: orgs: %w", err)
	}
	var errs []error
	fail := func(err error) { errs = append(errs, err) }
	for _, org := range orgs {
		if err := s.sweepLostRuns(ctx, org); err != nil {
			fail(fmt.Errorf("jobs: org %s: lost runs: %w", org, err))
		}
		apps, err := s.distinct(ctx, `SELECT DISTINCT app FROM specs WHERE org_id=? ORDER BY app`, org)
		if err != nil {
			fail(fmt.Errorf("jobs: org %s: apps: %w", org, err))
			continue
		}
		for _, app := range apps {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			sp, err := s.storedApp(ctx, org, app)
			if err != nil {
				fail(fmt.Errorf("jobs: %s/%s: %w", org, app, err))
				continue
			}
			if sp == nil {
				continue
			}
			for _, name := range slices.Sorted(maps.Keys(sp.Jobs)) {
				if err := s.tickJob(ctx, org, app, name, sp.Jobs[name], now); err != nil {
					fail(fmt.Errorf("jobs: %s/%s job %s: %w", org, app, name, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// distinct runs q, which selects one text column.
func (s *Service) distinct(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.st.Q().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// dueTime is sched's most recent time after last and at or before now, and
// whether there is one. Only the last jobSearchWindow before now is
// walked; a time before that is reported as the window's start, which is
// past any starting deadline and, like the real time, leaves no scheduled
// time between it and now.
func dueTime(sched cron.Schedule, last, now time.Time) (time.Time, bool) {
	from := last
	var due time.Time
	if floor := now.Add(-jobSearchWindow); from.Before(floor) {
		if t := sched.Next(from); !t.IsZero() && !t.After(floor) {
			due = floor
		}
		from = floor
	}
	for t := sched.Next(from); !t.IsZero() && !t.After(now); t = sched.Next(t) {
		due = t
	}
	return due, !due.IsZero()
}

// tickJob fires or skips job name of app if it is due at now.
func (s *Service) tickJob(ctx context.Context, org, app, name string, j spec.Job, now time.Time) error {
	sched, err := j.Cron()
	if err != nil {
		return err
	}
	last, ok, err := s.st.JobLastFire(ctx, org, app, name)
	if err != nil {
		return err
	}
	if !ok {
		return s.st.SetJobLastFire(ctx, org, app, name, now)
	}
	due, ok := dueTime(sched, last, now)
	if !ok {
		return nil
	}
	if now.Sub(due) > j.StartingDeadline.D() {
		if err := s.recordJobRun(ctx, org, app, name, j, store.RunSkipped, skipDeadline, now); err != nil {
			return err
		}
		return s.st.SetJobLastFire(ctx, org, app, name, due)
	}
	runs, err := s.st.Runs(ctx, org, app, name, 0)
	if err != nil {
		return err
	}
	var active []store.Run
	for _, r := range runs {
		if !runFinished(r.State) {
			active = append(active, r)
		}
	}
	if len(active) > 0 {
		switch j.Concurrency {
		case spec.ConcurrencyForbid:
			if err := s.recordJobRun(ctx, org, app, name, j, store.RunSkipped, skipForbid, now); err != nil {
				return err
			}
			return s.st.SetJobLastFire(ctx, org, app, name, due)
		case spec.ConcurrencyReplace:
			if err := s.stopJobRuns(ctx, active, now); err != nil {
				return err
			}
		}
	}
	sys := Actor{Org: org, Name: ActorSystem, Source: audit.SourceSystem}
	_, err = s.startRun(ctx, sys, app, jobRequest(j), runOpts{job: name, trigger: store.TriggerSchedule, at: now})
	var se *ServiceError
	switch {
	case errors.As(err, &se):
		// The run cannot start (no live image, a missing secret, ...): it
		// is recorded as failed, so Status warns, and not retried.
		if err := s.recordJobRun(ctx, org, app, name, j, store.RunFailed, "could not start: "+se.Message, now); err != nil {
			return err
		}
	case err != nil:
		return err // retried at the next tick, while within the deadline
	}
	return s.st.SetJobLastFire(ctx, org, app, name, due)
}

// stopJobRuns asks for the runs to stop (concurrency replace).
func (s *Service) stopJobRuns(ctx context.Context, runs []store.Run, now time.Time) error {
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		for _, r := range runs {
			if err := requestRunStop(ctx, tx, r, now); err != nil && !errors.Is(err, store.ErrNotFound) {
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
		s.wake.notify(nodeKey(r.Org, r.NodeID))
	}
	return nil
}

// recordJobRun records a scheduled run of job name that never reached a
// node, finished at once in state with error why. A skipped run is not
// audited; a failed one is, as run.finished.
func (s *Service) recordJobRun(ctx context.Context, org, app, name string, j spec.Job, state, why string, now time.Time) error {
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
		if err := tx.InsertRun(ctx, r); err != nil {
			return err
		}
		if state == store.RunSkipped {
			return nil
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: ActorSystem, Action: "run.finished",
			Target: app + "/" + j.Service, Data: map[string]any{"run": id, "state": state, "trigger": store.TriggerSchedule,
				"job": name, "error": why}})
		return err
	})
}

// jobWarnings are org's WarnJobFailed warnings: one for each job, in the
// latest spec of an app, whose latest finished run failed or timed out.
// Skipped runs do not count.
func (s *Service) jobWarnings(ctx context.Context, org string) ([]Warning, error) {
	apps, err := s.distinct(ctx, `SELECT DISTINCT app FROM specs WHERE org_id=? ORDER BY app`, org)
	if err != nil {
		return nil, err
	}
	var out []Warning
	for _, app := range apps {
		sp, err := s.storedApp(ctx, org, app)
		if err != nil || sp == nil {
			continue // a spec that no longer parses has no jobs to warn of
		}
		for _, name := range slices.Sorted(maps.Keys(sp.Jobs)) {
			runs, err := s.st.Runs(ctx, org, app, name, 0)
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
