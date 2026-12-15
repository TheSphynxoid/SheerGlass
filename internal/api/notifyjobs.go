package api

import (
	"context"
	"log"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Events raised by jobs: a deployment's end, a backup run, a scheduled
// job run that failed. Each is raised from inside the job's own
// transaction (tx) where it has one, so the event is written with the
// job's state; raise's savepoint keeps a broken or locked outbox from
// failing the job. Nothing here returns an error: a failure is logged as
// "notify: event dropped: <kind>" and the job goes on.
//
// An app's event names the app by its id, read in the same transaction:
// a new app on a freed name never inherits an old app's state. An error
// text copied into a body is redacted of the app's secret values and of
// its organisation's _platform secrets (a backup target's password among
// them); when those cannot be read, the body is left out.

// eventScope is the handle a job's raiser reads its app's id and secrets
// through: every app of org, bound to tx when it is not nil.
func (s *Service) eventScope(org string, tx *store.Store) *store.Scoped {
	sc := s.systemScope(org)
	if tx != nil {
		sc = sc.In(tx)
	}
	return sc
}

// raiseApp raises e about app, of sc's organisation, in tx. An app whose
// id cannot be read is not raised: an app's event is never sent as its
// organisation's.
func (s *Service) raiseApp(ctx context.Context, tx *store.Store, sc *store.Scoped, app string, e notify.Event) {
	defer dropOnPanic(&e.Kind)
	id, err := sc.AppIDByName(context.WithoutCancel(ctx), app)
	if err != nil {
		log.Printf("notify: event dropped: %s: the app's id: %v", e.Kind, err)
		return
	}
	e.Org, e.AppID, e.App = sc.Org(), id, app
	s.raise(ctx, tx, e)
}

// dropOnPanic, deferred by a raiser, keeps a panic in it from reaching
// the job: the event of kind *k is dropped and logged.
func dropOnPanic(k *notify.Kind) {
	if r := recover(); r != nil {
		log.Printf("notify: event dropped: %s: a panic", *k)
	}
}

// redactedBody is text, a job's error, fit for a message body: cut to
// maxRunError, with every secret value of app and of the organisation's
// _platform removed (a secret pipe's copy and a resource's password are
// the app's own secrets, so they are among them). It is "" when those
// values cannot be read, or there is no vault to read them from. text
// must be the uncut error: it is cut only after it is redacted, so a cut
// never leaves a secret's prefix that no longer matches.
func (s *Service) redactedBody(ctx context.Context, sc *store.Scoped, app, text string) string {
	if text == "" {
		return ""
	}
	if s.vault == nil {
		return ""
	}
	ctx = context.WithoutCancel(ctx)
	var vals []string
	for _, a := range []string{app, backup.PlatformApp} {
		if a == "" {
			continue
		}
		list, err := s.vault.List(ctx, sc, a)
		if err != nil {
			return ""
		}
		for _, m := range list {
			v, err := s.vault.Resolve(ctx, sc, a, m.Name)
			if err != nil {
				return ""
			}
			vals = append(vals, v)
		}
	}
	return truncateText(redact.Values(text, vals...), maxRunError)
}

// raiseDeploy raises deploy.failed or deploy.succeeded for d, a deployment
// of sc's organisation that just ended, in tx. Any other state raises
// nothing (a superseded deployment is failed by supersede, which does not
// come here).
func (s *Service) raiseDeploy(ctx context.Context, tx *store.Store, sc *store.Scoped, d store.Deployment) {
	e := notify.Event{Subject: d.ID, Link: "/apps/" + d.App}
	defer dropOnPanic(&e.Kind)
	switch d.State {
	case DeployFailed:
		e.Kind = notify.DeployFailed
		e.Body = s.redactedBody(ctx, sc, d.App, d.Error)
	case DeployDone:
		e.Kind = notify.DeploySucceeded
	default:
		return
	}
	s.raiseApp(ctx, tx, sc, d.App, e)
}

// raiseBackup raises the event of r, a backup run of org recorded in tx:
// backup.failed for a failed run of any kind, backup.recovered for a
// backup that succeeded (the throttle sends it only after an alert), none
// for a check that passed. The subject is <resource>@<target>, as
// backup.missed's, so a recovery closes either. The control plane's own
// run (self) is the box's, to its operators, never an app's. why is the
// run's uncut error (r.Error may be cut).
func (s *Service) raiseBackup(ctx context.Context, tx *store.Store, org string, r BackupResult, why string, self bool) {
	e := notify.Event{Subject: r.Resource + "@" + r.Target, Link: "/backups"}
	defer dropOnPanic(&e.Kind)
	switch {
	case !r.OK:
		e.Kind = notify.BackupFailed
	case r.Kind == backup.KindBackup:
		e.Kind, e.Clears = notify.BackupRecovered, notify.Critical
	default:
		return
	}
	sc := s.eventScope(org, tx)
	if self {
		e.Box, e.Subject = true, "control plane@"+r.Target
		if !r.OK {
			e.Body = s.redactedBody(ctx, sc, "", why)
		}
		s.raise(ctx, tx, e)
		return
	}
	if !r.OK {
		e.Body = s.redactedBody(ctx, sc, r.App, why)
	}
	s.raiseApp(ctx, tx, sc, r.App, e)
}

// raiseJobFailed raises job.failed for run id of job, a scheduled job of
// app (of sc's organisation), that failed with why, in tx (nil: on its
// own). A run a person started raises nothing: they see it end.
func (s *Service) raiseJobFailed(ctx context.Context, tx *store.Store, sc *store.Scoped, app, job, id, why string) {
	k := notify.JobFailed
	defer dropOnPanic(&k)
	e := notify.Event{Kind: k, Subject: job, Link: "/apps/" + app + "/runs/" + id,
		Body: s.redactedBody(ctx, sc, app, why)}
	s.raiseApp(ctx, tx, sc, app, e)
}
