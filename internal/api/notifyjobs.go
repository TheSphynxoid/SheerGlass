package api

import (
	"context"
	"log"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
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
// text that becomes a body is the stored one, already redacted where it
// arrived (redactError); the raisers do not redact it again.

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

// raiseDeploy raises deploy.failed or deploy.succeeded for d, a deployment
// of sc's organisation that just ended, in tx. Any other state raises
// nothing (a superseded deployment is failed by supersede, which does not
// come here). The event is the app's, with no subject: the deployment's id
// is in the body, since a subject that is new each time would be a new
// throttle key each time, and an app that fails to deploy over and over
// would alert on every try.
func (s *Service) raiseDeploy(ctx context.Context, tx *store.Store, sc *store.Scoped, d store.Deployment) {
	e := notify.Event{Link: "/apps/" + d.App, Body: "Deployment " + d.ID + "."}
	defer dropOnPanic(&e.Kind)
	switch d.State {
	case DeployFailed:
		e.Kind = notify.DeployFailed
		if d.Error != "" {
			e.Body = truncateText(d.Error, maxRunError) + "\n\n" + e.Body
		}
	case DeployDone:
		e.Kind = notify.DeploySucceeded
	default:
		return
	}
	s.raiseApp(ctx, tx, sc, d.App, e)
}

// checkSubject marks the subject of a restore check's events: a check that
// failed is closed by a check that passes, never by a backup.
const checkSubject = " (restore check)"

// raiseBackup raises the event of r, a backup run of org recorded in tx:
// backup.failed for a failed run of any kind, backup.recovered for a
// backup or a check that succeeded (the throttle sends it only after an
// alert), none for another kind that succeeded. The subject is
// <resource>@<target>, as backup.missed's, so a backup's recovery closes
// either; a check's adds checkSubject, so only a check closes it. The
// control plane's own run (self) is the box's, to its operators, never an
// app's. r.Error is redacted already.
func (s *Service) raiseBackup(ctx context.Context, tx *store.Store, org string, r BackupResult, self bool) {
	e := notify.Event{Subject: r.Resource + "@" + r.Target, Link: "/backups"}
	defer dropOnPanic(&e.Kind)
	check := r.Kind == backup.KindCheck || r.Kind == backup.KindCheckFull
	switch {
	case !r.OK:
		e.Kind = notify.BackupFailed
	case r.Kind == backup.KindBackup || check:
		e.Kind, e.Clears = notify.BackupRecovered, notify.Critical
	default:
		return
	}
	if !r.OK {
		e.Body = r.Error
	}
	if self {
		e.Box, e.Subject = true, "control plane@"+r.Target
	}
	if check {
		e.Subject += checkSubject
	}
	if self {
		s.raise(ctx, tx, e)
		return
	}
	s.raiseApp(ctx, tx, s.eventScope(org, tx), r.App, e)
}

// raiseJobFailed raises job.failed for run id of job, a scheduled job of
// app (of sc's organisation), that failed with why (redacted already, or
// the server's own words), in tx (nil: on its own). A run a person started
// raises nothing: they see it end.
func (s *Service) raiseJobFailed(ctx context.Context, tx *store.Store, sc *store.Scoped, app, job, id, why string) {
	k := notify.JobFailed
	defer dropOnPanic(&k)
	e := notify.Event{Kind: k, Subject: job, Link: "/apps/" + app + "/runs/" + id,
		Body: why}
	s.raiseApp(ctx, tx, sc, app, e)
}
