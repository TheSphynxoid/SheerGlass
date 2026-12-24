package api

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Backup runs and requests. Agents report each run of a job in their
// assignment; the control plane records the run, audits it and derives
// each resource's status from the runs. The owner asks for on-demand runs,
// which the node holding the resource fetches on its next poll.

// maxRunError bounds the stored error text of a run.
const maxRunError = 2000

// runAhead is how far ahead of the server's clock a run's time is taken as
// the node gives it: a node's clock a little ahead. A later time is the
// server's now.
const runAhead = 5 * time.Minute

// requestTTL is how long an on-demand request waits for its node.
const requestTTL = 24 * time.Hour

// auditSelfActor is the actor of the control plane's own state backups.
const auditSelfActor = "sheerglass"

// recordRun stores r through put, in the transaction tx it is given (a
// node's run through its handle, marking done the on-demand request r
// names; the control plane's own through an all-apps handle) and audits
// it: backup.failed for any failed run, else backup.ok for backups and
// backup.check for checks. It raises the run's event in the same
// transaction (raiseBackup). The run's error, why, goes through
// takeToolText before any of that, outside the transaction: reading and
// redacting it takes time, and the transaction holds the store's writer for
// every organisation. self marks the control plane's own run, whose event
// is the box's.
func (s *Service) recordRun(ctx context.Context, org, actor string, r BackupResult, why outsideText, self bool,
	put func(tx *store.Store, run store.BackupRun, requestID string) error) error {
	// A run is never later than now, give or take a node's clock: one dated
	// ahead would stand for the newest run until that date, and silence
	// backup.missed and hide later failures till then.
	if now := s.now(); r.At.IsZero() || r.At.After(now.Add(runAhead)) {
		r.At = now
	}
	about := r.App
	if self {
		about = "" // the box's own: no app's secrets
	}
	r.Error = s.takeToolText(ctx, s.eventScope(org, nil), about, why)
	return s.st.Tx(ctx, func(tx *store.Store) error {
		run := store.BackupRun{App: r.App, Resource: r.Resource, Target: r.Target, Kind: r.Kind,
			OK: r.OK, Error: r.Error, SizeBytes: r.SizeBytes, At: r.At}
		if err := put(tx, run, r.RequestID); err != nil {
			return err
		}
		action := "backup.failed" // any failed run, checks included
		switch {
		case r.OK && r.Kind == backup.KindBackup:
			action = "backup.ok"
		case r.OK:
			action = "backup.check"
		}
		data := map[string]any{"target": r.Target, "kind": r.Kind, "ok": r.OK, "size_bytes": r.SizeBytes}
		if r.Error != "" {
			data["error"] = r.Error
		}
		if r.RequestID != "" {
			data["request"] = r.RequestID
		}
		if _, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: actor, Action: action,
			Target: r.App + "/" + r.Resource, App: r.App, Data: data}); err != nil {
			return err
		}
		s.raiseBackup(ctx, tx, org, r, self)
		return nil
	})
}

// handleBackupResult records one run the node reports. The node may report
// only jobs and targets of its current assignment.
func (s *Server) handleBackupResult(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	var in backupResultIn
	if !readJSON(w, r, &in) {
		return
	}
	res := in.BackupResult
	switch res.Kind {
	case backup.KindBackup, backup.KindCheck, backup.KindCheckFull:
	default:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("kind %q must be %s, %s or %s", res.Kind,
			backup.KindBackup, backup.KindCheck, backup.KindCheckFull))
		return
	}
	a, err := s.assignment(ctx, p.nodeID)
	if err != nil {
		internalError(w, err)
		return
	}
	nc := s.nodeScope(p)
	orgs, err := nc.Orgs(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	job, org, ok := resultJob(a, orgs, res)
	switch {
	case ok && job == nil:
		// An older agent's result (no Org) on a node several organisations
		// share: which one it is of cannot be told. It is dropped, logged
		// without its values, and the agent is answered as for an unknown
		// job so it does not retry it.
		log.Printf("sheerglassd: node %s: a backup result naming no organisation dropped: the node serves %d", p.nodeID, len(orgs))
		writeError(w, http.StatusBadRequest, fmt.Sprintf("this node has no backup job for %s/%s", res.App, res.Resource))
		return
	case job == nil:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("this node has no backup job for %s/%s", res.App, res.Resource))
		return
	}
	if !slices.ContainsFunc(job.Targets, func(t model.BackupTarget) bool { return t.Name == res.Target }) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("%s/%s has no backup target %q", res.App, res.Resource, res.Target))
		return
	}
	// The job names the app by its data name; the run is the app's, filed
	// under its name now.
	byData, err := nc.AppDataNames(ctx, org)
	if err != nil {
		internalError(w, err)
		return
	}
	app, ok := byData[res.App]
	if !ok {
		// No app of the organisation holds the data name (deleted since
		// the job was sent): the run is no app's. Dropped, logged by
		// names, and answered as an unknown job so the agent does not
		// retry it.
		log.Printf("sheerglassd: node %s: a backup result of %s/%s dropped: no app's data is named so", p.nodeID, res.App, res.Resource)
		writeError(w, http.StatusBadRequest, fmt.Sprintf("this node has no backup job for %s/%s", res.App, res.Resource))
		return
	}
	res.App, res.RequestID = app, formed(res.RequestID, requestForm)
	err = s.recordRun(ctx, org, p.actor(), res, in.Error, false, func(tx *store.Store, run store.BackupRun, requestID string) error {
		n := nc.In(tx)
		if err := n.PutBackupRun(ctx, org, run); err != nil {
			return err
		}
		if requestID == "" {
			return nil
		}
		return n.FinishBackupRequest(ctx, org, requestID, time.Now())
	})
	if err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// resultJob is the job of a, a node's assignment, that backup result res
// is of (both name the app by its data name), and its organisation, one
// of orgs (those the node is granted to).
// A result naming its organisation (Org, from an A2b agent) is of that
// organisation's job alone; one naming none (an older agent) is of the
// node's one organisation's, and when the node serves several, ambiguous
// is true and job nil. job is nil for a result of no job the node holds:
// of another organisation, unknown, or with no assignment.
func resultJob(a *model.Assignment, orgs []string, res BackupResult) (job *model.BackupJob, org string, ambiguous bool) {
	if a == nil {
		return nil, "", false
	}
	org = res.Org
	if org == "" {
		if len(orgs) != 1 {
			return nil, "", len(orgs) > 1
		}
		org = orgs[0]
	}
	if !slices.Contains(orgs, org) {
		return nil, "", false
	}
	for i := range a.Backups {
		j := &a.Backups[i]
		if j.Org == org && j.App == res.App && j.Resource == res.Resource {
			return j, org, false
		}
	}
	return nil, "", false
}

// RecordSelfBackup stores and audits a run of the control plane's own
// state backup. A failure raises backup.failed to the box's operators,
// and a backup that succeeds again its recovery; no app's event.
func (s *Service) RecordSelfBackup(ctx context.Context, org string, r backup.Result) error {
	all := s.systemScope(org)
	return s.recordRun(ctx, org, auditSelfActor, r, fromOutside(r.Error), true, func(tx *store.Store, run store.BackupRun, _ string) error {
		return all.In(tx).PutBackupRun(ctx, run)
	})
}

// SelfBackupTarget returns the off-box target the control plane's state
// is backed up to, with its password; nil, nil when backup.self_target
// names no off-box target. Errors name the secret, never its value.
func (s *Service) SelfBackupTarget(ctx context.Context, org string) (*model.BackupTarget, error) {
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return nil, err
	}
	t, ok := backup.SelfTargetConf(snap.Backup)
	if !ok {
		return nil, nil
	}
	pw, err := s.vault.Resolve(ctx, s.systemScope(org), backup.PlatformApp, t.PasswordSecret)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("backup target %q has no password: set the secret %s/%s", t.Name, backup.PlatformApp, t.PasswordSecret)
	}
	if err != nil {
		return nil, fmt.Errorf("backup target %q: password %s: %w", t.Name, t.PasswordSecret, err)
	}
	return &model.BackupTarget{Name: t.Name, Repo: t.Repo, Password: pw, Offbox: t.Offbox}, nil
}

// ownRepo is the condition on backup_runs "the run's snapshot is in its
// organisation's own repository": a run from before the app was moved
// here records the source organisation as its repo_org.
const ownRepo = `(repo_org='' OR repo_org=org_id)`

// runs returns app/resource's runs whose snapshots are in the
// organisation's own repositories, oldest first; none when app is not one
// of sc's. The runs of a moved app from before its move are not among
// them (preMoveRuns).
func runs(ctx context.Context, sc *store.Scoped, app, resource string) ([]backup.Result, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT seq, target, kind, ok, error_enc, size_bytes, at FROM backup_runs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
		AND app=@app AND resource=@resource AND `+ownRepo+` ORDER BY at, seq`, sql.Named("app", app), sql.Named("resource", resource))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []backup.Result
	for rows.Next() {
		r := backup.Result{App: app, Resource: resource}
		var seq, at int64
		var sealed atrest.Sealed
		if err := rows.Scan(&seq, &r.Target, &r.Kind, &r.OK, &sealed, &r.SizeBytes, &at); err != nil {
			return nil, err
		}
		row, err := store.RowKey(seq)
		if err != nil {
			return nil, err
		}
		text, err := sc.Unseal(ctx, "backup_runs", "error_enc", row, sealed)
		if unreadable(err) {
			text, err = []byte(store.Unreadable), nil
		}
		if err != nil {
			return nil, err
		}
		r.Error = string(text)
		r.At = time.Unix(0, at).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// preMoveRuns counts app/resource's successful backups whose snapshots are
// in another organisation's repository (taken before the app was moved
// here), and the latest one's time; none when app is not one of sc's.
func preMoveRuns(ctx context.Context, sc *store.Scoped, app, resource string) (int, time.Time, error) {
	var n int
	var last int64
	err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(at), 0) FROM backup_runs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
		AND app=@app AND resource=@resource AND kind=@kind AND ok=1 AND NOT `+ownRepo,
		sql.Named("app", app), sql.Named("resource", resource), sql.Named("kind", backup.KindBackup)).Scan(&n, &last)
	if err != nil || n == 0 {
		return 0, time.Time{}, err
	}
	return n, time.Unix(0, last).UTC(), nil
}

// backupStatuses computes the status of every backup job of sc's apps in
// the organisation's assignments, sorted by resource. A shared node also
// holds other organisations' jobs, of apps of the same names too: they are
// left out.
func (s *Service) backupStatuses(ctx context.Context, sc *store.Scoped) ([]BackupStatus, error) {
	org := sc.Org()
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return nil, err
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return nil, err
	}
	byData, err := appsByData(ctx, sc)
	if err != nil {
		return nil, err
	}
	missing, err := s.nodeKeysMissing(ctx, org)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := []BackupStatus{}
	for _, n := range nodes {
		a, err := s.assignment(ctx, n.ID)
		if err != nil {
			return nil, err
		}
		if a == nil {
			continue
		}
		for _, j := range a.Backups {
			app, ok := byData[j.App]
			if j.Org != org || !ok {
				continue
			}
			j.App = app
			var targets []backup.TargetInfo
			for _, t := range j.Targets {
				ti := backup.TargetInfo{Name: t.Name, Offbox: t.Offbox}
				if c, ok := targetConf(snap, t.Name); ok {
					ti.PricePerGBMonth = c.PricePerGBMonth
				}
				if sch := backup.KeyedScheme(t.Repo); sch != "" && slices.Contains(missing[n.ID], sch) {
					ti.NoKeys = backup.NoKeysReason(t.Name, sch, backup.SchemeKeys(sch), backup.AgentUnit)
				}
				targets = append(targets, ti)
			}
			runs, err := runs(ctx, sc, j.App, j.Resource)
			if err != nil {
				return nil, err
			}
			st := backup.Compute(j.App+"/"+j.Resource, j.Off, targets, runs, now)
			if st.PreMoveSnapshots, st.PreMoveLastOK, err = preMoveRuns(ctx, sc, j.App, j.Resource); err != nil {
				return nil, err
			}
			for _, t := range targets {
				st.Targets = append(st.Targets, t.Name)
			}
			out = append(out, st)
		}
	}
	slices.SortFunc(out, func(a, b BackupStatus) int { return strings.Compare(a.Resource, b.Resource) })
	return out, nil
}

// appsByData maps the data name of each of sc's apps to its name: a
// backup job names its app by its data name. An app outside sc is absent.
func appsByData(ctx context.Context, sc *store.Scoped) (map[string]string, error) {
	apps, err := sc.Apps(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(apps))
	for _, a := range apps {
		out[a.DataName] = a.Name
	}
	return out, nil
}

// selfBackupStatus is the status line of the control plane's own backup,
// its state (backup.SelfState, from the same inputs as the line), and its
// off-box target's name ("" when none). The state is not backed up off-box
// unless the state is backup.SelfProtected. Its runs are the platform's
// own (backup.SelfApp): sc must be a handle on every app.
func (s *Service) selfBackupStatus(ctx context.Context, sc *store.Scoped) (line, state, target string, err error) {
	target, last, _, err := s.selfBackupRuns(ctx, sc)
	if err != nil {
		return "", "", "", err
	}
	now := time.Now()
	line = backup.SelfStatus(target, last, now)
	if target != "" {
		noKeys, err := s.selfNoKeys(ctx, sc, last)
		if err != nil {
			return "", "", "", err
		}
		if noKeys != "" {
			line += ". " + noKeys
		}
	}
	return line, backup.SelfState(target, last, now), target, nil
}

// selfBackupRuns is the control plane's off-box target's name ("" when
// none), its latest backup run there (nil: none yet) and when the latest
// one that succeeded ran (zero: none did). sc is selfBackupStatus's.
func (s *Service) selfBackupRuns(ctx context.Context, sc *store.Scoped) (target string, last *backup.Result, lastOK time.Time, err error) {
	snap, err := s.snapshot(ctx, sc.Org())
	if err != nil {
		return "", nil, time.Time{}, err
	}
	t, ok := backup.SelfTargetConf(snap.Backup)
	if !ok {
		return "", nil, time.Time{}, nil
	}
	runs, err := runs(ctx, sc, backup.SelfApp, backup.SelfResource)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	for i := range runs {
		if runs[i].Target != t.Name || runs[i].Kind != backup.KindBackup {
			continue
		}
		last = &runs[i]
		if last.OK {
			lastOK = last.At
		}
	}
	return t.Name, last, lastOK, nil
}

// selfNoKeys says that the server's environment lacks the access keys of the
// control plane's off-box target, "" when it has them, the target needs none,
// or the latest backup there succeeded (restic found them another way).
func (s *Service) selfNoKeys(ctx context.Context, sc *store.Scoped, last *backup.Result) (string, error) {
	if last != nil && last.OK {
		return "", nil
	}
	snap, err := s.snapshot(ctx, sc.Org())
	if err != nil {
		return "", err
	}
	t, ok := backup.SelfTargetConf(snap.Backup)
	if !ok {
		return "", nil
	}
	vars := backup.MissingKeys(t.Repo, s.getenv)
	if vars == nil {
		return "", nil
	}
	return backup.NoKeysReason(t.Name, backup.KeyedScheme(t.Repo), vars, backup.ServerUnit), nil
}

// nodeKeysMissing is, by node, the backends whose access keys the agent's
// environment lacks, as each of org's nodes last reported (Report's
// BackupKeysMissing). Of a report it reads that field alone.
func (s *Service) nodeKeysMissing(ctx context.Context, org string) (map[string][]string, error) {
	reports, err := s.st.NodeReports(ctx, org)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, r := range reports {
		var rep struct {
			Missing []string `json:"backup_keys_missing"`
		}
		if json.Unmarshal([]byte(r.Body), &rep) == nil {
			out[r.NodeID] = rep.Missing
		}
	}
	return out, nil
}

// backupWarnings are the warnings of org's backups: the state not backed
// up off-box (its line, selfLine), then each failed job.
func backupWarnings(selfLine string, notBackedUp bool, bs []BackupStatus) []Warning {
	var out []Warning
	if notBackedUp {
		out = append(out, Warning{Kind: WarnSelfBackup, Message: selfLine})
	}
	for _, b := range bs {
		if b.State != backup.StateFailed {
			if b.NoKeys != "" {
				out = append(out, Warning{Kind: WarnBackupKeys, Message: "backup of " + b.Resource + ": " + b.NoKeys})
			}
			continue
		}
		msg := "backup of " + b.Resource + " failed"
		if b.LastError != "" {
			msg += ": " + b.LastError
		}
		out = append(out, Warning{Kind: WarnBackupFailed, Message: msg})
	}
	return out
}

// handleBackups answers GET /v1/backups (Service.Backups).
func (s *Server) handleBackups(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.Backups(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// Backups lists the backup status of every resource of the apps a may
// read (app.read), sorted by resource.
func (s *Service) Backups(ctx context.Context, a Actor) ([]BackupStatus, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	return s.backupStatuses(ctx, sc)
}

// handleBackupRun answers POST /v1/backups/run (Service.RunBackup).
func (s *Server) handleBackupRun(w http.ResponseWriter, r *http.Request, p principal) {
	var req BackupRunRequest
	if !readJSON(w, r, &req) {
		return
	}
	res, err := s.RunBackup(r.Context(), p.as(r.Context()), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleBackupCheck answers POST /v1/backups/check (Service.CheckBackup).
func (s *Server) handleBackupCheck(w http.ResponseWriter, r *http.Request, p principal) {
	var req BackupRunRequest
	if !readJSON(w, r, &req) {
		return
	}
	res, err := s.CheckBackup(r.Context(), p.as(r.Context()), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func newBackupRequestID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "br-" + hex.EncodeToString(b), nil
}

// RunBackup queues an on-demand backup of req's resource for the node
// holding it and audits backup.request. Full is KindInvalid (it applies to
// checks only); no job for the resource is KindNotFound, backups off in
// its spec KindConflict.
func (s *Service) RunBackup(ctx context.Context, a Actor, req BackupRunRequest) (BackupRunResponse, error) {
	if req.Full {
		return BackupRunResponse{}, serviceErr(KindInvalid, "full applies to checks only")
	}
	res, err := s.queueBackup(a.with(ctx), a, req, backup.KindBackup)
	return res, s.orOldName(ctx, a, req.App, err)
}

// CheckBackup queues an on-demand check (a full one with req.Full) of req's
// resource, as RunBackup does.
func (s *Service) CheckBackup(ctx context.Context, a Actor, req BackupRunRequest) (BackupRunResponse, error) {
	kind := backup.KindCheck
	if req.Full {
		kind = backup.KindCheckFull
	}
	res, err := s.queueBackup(a.with(ctx), a, req, kind)
	return res, s.orOldName(ctx, a, req.App, err)
}

// queueBackup queues an on-demand run of kind for the node holding the
// resource, audits backup.request and wakes the node. It needs deploy on
// the app req names (at organisation scope when it names none), checked
// before any job is looked for: an app outside a's scope answers as an
// unknown one does, never telling whether it has a backup job. A refusal
// there is audited as auth.refuse, as the route's own refusals are
// (refuseBackup).
func (s *Service) queueBackup(ctx context.Context, a Actor, req BackupRunRequest, kind string) (BackupRunResponse, error) {
	if err := s.can(ctx, a, authz.Deploy, req.App); err != nil {
		return BackupRunResponse{}, s.refuseBackup(ctx, a, req, kind, err)
	}
	sc, err := s.scope(ctx, a, authz.Deploy)
	if err != nil {
		return BackupRunResponse{}, err
	}
	// The app's id first (see refuseChanging).
	appID, err := readAppID(ctx, sc, req.App)
	if err != nil {
		return BackupRunResponse{}, err
	}
	s.heldHook(heldRead, req.App)
	nodeID, job, err := s.findJob(ctx, sc, req.App, req.Resource)
	if err != nil {
		return BackupRunResponse{}, err
	}
	switch {
	case job == nil:
		return BackupRunResponse{}, serviceErr(KindNotFound, "no backup job for %s/%s on any node", req.App, req.Resource)
	case job.Off:
		return BackupRunResponse{}, serviceErr(KindConflict, "backups of %s/%s are off in its spec", req.App, req.Resource)
	}
	id, err := newBackupRequestID()
	if err != nil {
		return BackupRunResponse{}, err
	}
	s.heldHook(heldTx, req.App)
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		txs := sc.In(tx)
		if err := s.refuseChanging(ctx, txs, req.App, appID); err != nil {
			return err
		}
		if _, err := txs.Q().ExecContext(ctx, `INSERT INTO backup_requests(org_id, id, node_id, app, resource, kind, actor, created_at)
			VALUES(@sg_org, @id, @node, @app, @resource, @kind, @actor, @at)`,
			sql.Named("id", id), sql.Named("node", nodeID), sql.Named("app", req.App), sql.Named("resource", req.Resource),
			sql.Named("kind", kind), sql.Named("actor", a.Name), sql.Named("at", time.Now().UnixNano())); err != nil {
			return err
		}
		_, err := s.log.In(tx).With(txs).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "backup.request",
			Target: req.App + "/" + req.Resource, App: req.App, Data: map[string]any{"request": id, "kind": kind, "node": nodeID}})
		return err
	})
	if err != nil {
		return BackupRunResponse{}, err
	}
	s.wake.notify(nodeKey(nodeID)) // the node fetches it now, not at its next poll
	return BackupRunResponse{RequestID: id}, nil
}

// refuseBackup records queueBackup's refusal err of a's on-demand run of
// kind: auth.refuse naming the route the API serves it on, the deploy
// permission and req.App (in Data only, as perm records it: the entry's
// app is empty, so an app outside a's scope and an unknown one write the
// same row). It returns err, or the audit's failure.
func (s *Service) refuseBackup(ctx context.Context, a Actor, req BackupRunRequest, kind string, err error) error {
	var se *ServiceError
	if a.Org == "" || !errors.As(err, &se) || se.Kind != KindForbidden && se.Kind != KindNotFound {
		return err
	}
	route := "POST /v1/backups/run"
	if kind != backup.KindBackup {
		route = "POST /v1/backups/check"
	}
	if aerr := s.auditRefusal(ctx, a.Org, a.Name, route, string(authz.Deploy), req.App); aerr != nil {
		return aerr
	}
	return err
}

// findJob returns the node whose assignment has the backup job of sc's
// app/resource, and the job; a nil job when none has, or app is not one
// of sc's. Jobs name the app by its data name. A node may hold another
// organisation's job of the same data name and resource: it is not sc's.
func (s *Service) findJob(ctx context.Context, sc *store.Scoped, app, resource string) (string, *model.BackupJob, error) {
	org := sc.Org()
	id, err := sc.AppData(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return "", nil, err
	}
	for _, n := range nodes {
		a, err := s.assignment(ctx, n.ID)
		if err != nil {
			return "", nil, err
		}
		if a == nil {
			continue
		}
		for i, j := range a.Backups {
			if j.Org == org && j.App == id.Name && j.Resource == resource {
				return n.ID, &a.Backups[i], nil
			}
		}
	}
	return "", nil, nil
}

// handleBackupRequests lists the node's pending on-demand runs (at most
// requestTTL old), oldest first, then its pending imports.
func (s *Server) handleBackupRequests(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	nc := s.nodeScope(p)
	reqs, err := nc.PendingBackupRequests(ctx, time.Now().Add(-requestTTL))
	if err != nil {
		internalError(w, err)
		return
	}
	// Nor of an organisation whose approval of the node's key is awaited
	// (unheldOrgs): they wait, and run out with requestTTL.
	_, held, err := s.unheldOrgs(ctx, p.nodeID, distinctOrgs(reqs))
	if err != nil {
		internalError(w, err)
		return
	}
	// A request is stored under the app's name; the node's jobs name the
	// app by its data name, and so does what it is sent.
	dataNames := nodeDataNames(nc)
	out := BackupRequestsResponse{Requests: []BackupRequest{}}
	for _, q := range reqs {
		if held[q.Org] {
			continue
		}
		dn, ok, err := dataNames(ctx, q.Org, q.App)
		if err != nil {
			internalError(w, err)
			return
		}
		if !ok {
			continue // the app is gone: no job of its is the node's
		}
		out.Requests = append(out.Requests, BackupRequest{ID: q.ID, Org: q.Org, App: dn, Resource: q.Resource, Kind: q.Kind})
	}
	imports, err := s.pendingImports(ctx, dataNames, nc, p.nodeID)
	if err != nil {
		internalError(w, err)
		return
	}
	out.Requests = append(out.Requests, imports...)
	writeJSON(w, http.StatusOK, out)
}

// distinctOrgs is the organisations of reqs, each once.
func distinctOrgs(reqs []store.NodeRequest) []string {
	var out []string
	for _, r := range reqs {
		if !slices.Contains(out, r.Org) {
			out = append(out, r.Org)
		}
	}
	return out
}

// nodeDataNames returns a lookup of an app's data name by its organisation
// and name, through nc (the organisations its node is granted to), each
// organisation read once. ok is false for an app that does not exist.
func nodeDataNames(nc *store.NodeScoped) func(ctx context.Context, org, app string) (string, bool, error) {
	byOrg := map[string]map[string]string{} // org -> app -> data name
	return func(ctx context.Context, org, app string) (string, bool, error) {
		m, ok := byOrg[org]
		if !ok {
			byData, err := nc.AppDataNames(ctx, org)
			if err != nil {
				return "", false, err
			}
			m = make(map[string]string, len(byData))
			for d, a := range byData {
				m[a] = d
			}
			byOrg[org] = m
		}
		d, ok := m[app]
		return d, ok, nil
	}
}
