package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

func toDeployment(d store.Deployment) *Deployment {
	return &Deployment{ID: d.ID, App: d.App, SpecVersion: d.SpecVersion, Images: d.Images, State: d.State,
		Error: d.Error, Actor: d.Actor, Commit: d.Commit, StartedAt: d.StartedAt, FinishedAt: d.FinishedAt,
		Digests: d.Digests, Warnings: d.Warnings}
}

// recoveryKeyWarning is Status's warning until the recovery key is confirmed.
const recoveryKeyWarning = "Recovery key not confirmed as stored off this box"

// recoveryKeySetting is the read-only setting ConfirmRecoveryKey sets.
const recoveryKeySetting = "backup.recovery_key_confirmed"

// handleStatus answers GET /v1/status (Service.Status).
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.Status(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// Status lists apps with their latest deployment and volume use, nodes
// with last seen, every resource's backup state and, first, the state of
// the control plane's own off-box backup; then the warnings: the running
// version's known security problems (to an operator and the default
// organisation's readers, never on the public listener), the state not
// backed up off-box, each failed backup job, each settings group whose
// latest apply failed, an update available, each job whose latest finished
// run failed or timed out, each app with a container built by an older
// SheerGlass (WarnOlderBuild), each Docker name two of the organisation's
// apps share on a node (WarnSharedName) and, until ConfirmRecoveryKey, the recovery
// key not confirmed.
//
// A principal that may read (app.read) only some apps sees only theirs:
// their apps, backups and warnings, and the nodes holding them; not the
// organisation's own state (the control plane's backup, settings,
// updates, the recovery key, sealing and the public entry), whose
// warnings are the organisation's.
func (s *Service) Status(ctx context.Context, a Actor) (Status, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return Status{}, err
	}
	all := sc.AppSet().All
	read := s.appsStatus
	if all {
		read = s.orgStatus
	}
	out, err := read(ctx, sc)
	if err != nil {
		return Status{}, err
	}
	sec, err := s.securityWarnings(ctx, a, all)
	if err != nil {
		return Status{}, err
	}
	atRest, err := s.atRestWarnings(ctx, a)
	if err != nil {
		return Status{}, err
	}
	if !a.Operator || IsPublic(ctx) {
		// Only an operator can act on a node's agent.
		out.Warnings = slices.DeleteFunc(out.Warnings, func(w Warning) bool { return w.Kind == WarnPlaintextSecrets })
	}
	out.Warnings = append(append(sec, atRest...), out.Warnings...)
	return out, nil
}

// statusApps is Status's apps: sc's, with their latest deployment and
// volume use.
func (s *Service) statusApps(ctx context.Context, sc *store.Scoped) ([]AppStatus, error) {
	out := []AppStatus{}
	rows, err := sc.Q().QueryContext(ctx, `SELECT app, MAX(version) FROM specs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) GROUP BY app ORDER BY app`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a AppStatus
		if err := rows.Scan(&a.Name, &a.SpecVersion); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		ds, err := sc.DeploymentsLimit(ctx, out[i].Name, 1)
		if err != nil {
			return nil, err
		}
		if len(ds) > 0 {
			out[i].LatestDeployment = toDeployment(ds[0])
		}
		if out[i].Volumes, err = s.appVolumes(ctx, sc, out[i].Name); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// appsStatus is Status for a handle on some apps: theirs alone.
func (s *Service) appsStatus(ctx context.Context, sc *store.Scoped) (Status, error) {
	org := sc.Org()
	out := Status{Apps: []AppStatus{}, Nodes: []NodeStatus{}, Warnings: []Warning{}}
	var err error
	if out.Backups, err = s.backupStatuses(ctx, sc); err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, backupWarnings("", false, out.Backups)...)
	jobs, err := s.jobWarnings(ctx, sc)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, jobs...)
	if out.Apps, err = s.statusApps(ctx, sc); err != nil {
		return Status{}, err
	}
	frags, err := fragmentRows(ctx, sc) // their places only
	if err != nil {
		return Status{}, err
	}
	held := map[string]bool{}
	for _, f := range frags {
		held[f.node] = true
	}
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return Status{}, err
	}
	nodes = slices.DeleteFunc(nodes, func(n store.Node) bool { return !held[n.ID] })
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return Status{}, err
	}
	if out.Nodes, err = s.nodeStatuses(ctx, org, snap.Registry, nodes); err != nil {
		return Status{}, err
	}
	legacy, err := s.legacyWarnings(ctx, sc)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, legacy...)
	older, err := olderBuildWarnings(ctx, s.st, sc)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, older...)
	shared, err := s.sharedNames(ctx, sc, out.Nodes)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, shared...)
	gate, err := s.gateClosedWarnings(ctx, sc, "", out.Nodes)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, gate...)
	pending, err := s.gatePendingWarnings(ctx, sc, out.Nodes)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, pending...)
	closedRoutes, err := s.routeClosedWarnings(ctx, sc, "")
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, closedRoutes...)
	unreadAccess, err := accessUnreadableWarnings(ctx, sc, "")
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, unreadAccess...)
	direct, err := s.directWarnings(ctx, sc, "")
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, direct...)
	s.tailnetStatus(ctx, sc, &out)
	return out, nil
}

// sharedNames is Status's WarnSharedName warnings of sc's apps, naming
// nodes as in nodes.
func (s *Service) sharedNames(ctx context.Context, sc *store.Scoped, nodes []NodeStatus) ([]Warning, error) {
	rows, err := readableRows(fragmentRows(ctx, sc))
	if err != nil {
		return nil, err
	}
	return sharedNameWarnings(rows, func(id string) string {
		if i := slices.IndexFunc(nodes, func(n NodeStatus) bool { return n.ID == id }); i >= 0 {
			return nodes[i].Name
		}
		return ""
	}), nil
}

// orgStatus is Status for a handle on every app: the organisation's.
func (s *Service) orgStatus(ctx context.Context, sc *store.Scoped) (Status, error) {
	org := sc.Org()
	out := Status{Apps: []AppStatus{}, Nodes: []NodeStatus{}, Warnings: []Warning{}}
	var err error
	if out.SelfBackup, out.SelfBackupState, out.SelfBackupTarget, err = s.selfBackupStatus(ctx, sc); err != nil {
		return Status{}, err
	}
	notBackedUp := out.SelfBackupState != backup.SelfProtected
	if out.Backups, err = s.backupStatuses(ctx, sc); err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, backupWarnings(out.SelfBackup, notBackedUp, out.Backups)...)
	out.Warnings = append(out.Warnings, s.applyWarnings(org)...)
	out.Warnings = append(out.Warnings, s.updateWarning(org)...)
	jobs, err := s.jobWarnings(ctx, sc)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, jobs...)
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return Status{}, err
	}
	if m := s.autoPatchPaused(org, snap.AutoPatchUpdates); m != "" {
		out.Warnings = append(out.Warnings, Warning{Kind: WarnAutoPatchPaused, Message: m})
	}
	if m := s.oldBackups(org); m != "" {
		out.Warnings = append(out.Warnings, Warning{Kind: WarnOldBackups, Message: m})
	}
	if !snap.RecoveryKeyConfirmed {
		out.Warnings = append(out.Warnings, Warning{Kind: WarnRecoveryKey, Message: recoveryKeyWarning,
			Key: recoveryKeySetting})
	}
	if out.Apps, err = s.statusApps(ctx, sc); err != nil {
		return Status{}, err
	}
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return Status{}, err
	}
	if out.Nodes, err = s.nodeStatuses(ctx, org, snap.Registry, nodes); err != nil {
		return Status{}, err
	}
	var unkeyed []string
	for _, n := range out.Nodes {
		if !n.Sealing {
			unkeyed = append(unkeyed, n.Name)
		}
	}
	held, err := s.heldNodeWarnings(ctx, org, out.Nodes)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, held...)
	out.Warnings = append(out.Warnings, plainNodeWarnings(out.Nodes)...)
	if len(unkeyed) > 0 {
		out.Warnings = append(out.Warnings, Warning{Kind: WarnPlaintextSecrets,
			Message: "Secrets bound for " + strings.Join(unkeyed, ", ") + " are not sealed: upgrade the agent on each; a later release will send them no new secrets"})
	}
	if kind, msg, err := s.publicGatewayProblem(ctx, org, snap); err != nil {
		return Status{}, err
	} else if kind != "" {
		out.Warnings = append(out.Warnings, Warning{Kind: kind, Message: msg})
	}
	if kind, msg, err := s.publicQuietProblem(ctx, org, snap); err != nil {
		return Status{}, err
	} else if kind != "" {
		out.Warnings = append(out.Warnings, Warning{Kind: kind, Message: msg})
	}
	legacy, err := s.legacyWarnings(ctx, sc)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, legacy...)
	older, err := olderBuildWarnings(ctx, s.st, sc)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, older...)
	shared, err := s.sharedNames(ctx, sc, out.Nodes)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, shared...)
	gate, err := s.gateClosedWarnings(ctx, sc, "", out.Nodes)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, gate...)
	pending, err := s.gatePendingWarnings(ctx, sc, out.Nodes)
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, pending...)
	closedRoutes, err := s.routeClosedWarnings(ctx, sc, "")
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, closedRoutes...)
	unreadAccess, err := accessUnreadableWarnings(ctx, sc, "")
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, unreadAccess...)
	direct, err := s.directWarnings(ctx, sc, "")
	if err != nil {
		return Status{}, err
	}
	out.Warnings = append(out.Warnings, direct...)
	s.tailnetStatus(ctx, sc, &out)
	// A node's key is the box's: its node.key_rotate entries are in the
	// platform log, and only those of the organisation's nodes are read.
	rot, err := s.keyRotations(ctx, time.Now().Add(-keyChangeWindow))
	if err != nil {
		return Status{}, err
	}
	names := map[string]string{}
	for _, n := range out.Nodes {
		names[n.ID] = n.Name
	}
	var changed []string
	for _, e := range rot {
		if nm, ok := names[e.Target]; ok && !slices.Contains(changed, nm) {
			changed = append(changed, nm)
		}
	}
	for _, nm := range changed {
		out.Warnings = append(out.Warnings, Warning{Kind: WarnNodeKeyChanged,
			Message: "The sealing key of node " + nm + " changed in the last 7 days; check that the change was yours"})
	}
	return out, nil
}

// keyRotations are the platform log's node.key_rotate and node.key_replace
// entries since since. Each names a node and key ids only; the caller keeps
// its own nodes'.
func (s *Service) keyRotations(ctx context.Context, since time.Time) ([]audit.Entry, error) {
	var out []audit.Entry
	for _, action := range []string{"node.key_rotate", "node.key_replace"} {
		es, err := s.log.List(ctx, s.systemScope(platformOrg), audit.Filter{Action: action, Since: since})
		if err != nil {
			return nil, err
		}
		out = append(out, es...)
	}
	return out, nil
}

// keyChangeWindow is how long a recorded key rotation is a warning.
const keyChangeWindow = 7 * 24 * time.Hour

// checkAuditApp checks an audit query's app filter.
func checkAuditApp(app string) error {
	if app != "" && !appNameRe.MatchString(app) {
		return serviceErr(KindInvalid, "app is not a valid app name")
	}
	return nil
}

// handleAudit answers GET /v1/audit (Service.Audit, Service.VerifyAudit),
// filtered by ?action, ?target, ?actor, ?source, ?app and ?limit;
// ?order=desc lists newest first and ?before=<seq> keeps only older
// entries; ?verify=1 also checks the chain.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	q := r.URL.Query()
	aq := AuditQuery{Action: q.Get("action"), Target: q.Get("target"), Actor: q.Get("actor"),
		Source: q.Get("source"), App: q.Get("app")}
	if err := checkAuditApp(aq.App); err != nil {
		serviceError(w, err)
		return
	}
	switch q.Get("order") {
	case "", "asc":
	case "desc":
		aq.Newest = true
	default:
		writeError(w, http.StatusBadRequest, "order must be asc or desc")
		return
	}
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "before must be a non-negative number")
			return
		}
		aq.Before = n
	}
	if v := q.Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "after must be a non-negative number")
			return
		}
		aq.After = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "limit must be a non-negative number")
			return
		}
		aq.Limit = n
	}
	aq.Limit = auditPage(aq.Limit)
	es, err := s.Audit(ctx, p.as(ctx), aq)
	if err != nil {
		serviceError(w, err)
		return
	}
	more, err := auditMore(es, aq, func(q AuditQuery) ([]AuditEntry, error) { return s.Audit(ctx, p.as(ctx), q) })
	if err != nil {
		serviceError(w, err)
		return
	}
	out := AuditResponse{Entries: es, More: more}
	if v := q.Get("verify"); v == "1" || v == "true" {
		res, err := s.VerifyAudit(ctx, p.as(ctx))
		if err != nil {
			serviceError(w, err)
			return
		}
		ok := res.FirstBad == 0
		out.Verified, out.FirstBad, out.State, out.Breaks = &ok, res.FirstBad, string(res.State), auditBreaks(res.Breaks)
	}
	writeJSON(w, http.StatusOK, out)
}

// handleAuditVerify answers GET /v1/audit/verify. It walks the whole chain on
// every call and caches nothing: an edit to an old row leaves the head's seq
// and hash unchanged, so no cheap fingerprint could tell it from a clean chain.
func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := s.VerifyAudit(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	out := AuditVerifyResponse{Verified: res.FirstBad == 0, FirstBad: res.FirstBad, Reason: res.Reason, OldEntries: res.OldTo,
		State: string(res.State), LogID: res.LogID, SignedTo: res.SignedTo, CheckedAt: s.now().UTC()}
	out.Breaks = auditBreaks(res.Breaks)
	writeJSON(w, http.StatusOK, out)
}

// auditBreaks is what an organisation reads of the breaks an operator
// accepted: when, and its log's first bad entry then.
func auditBreaks(bs []audit.LogBreak) []AuditBreak {
	var out []AuditBreak
	for _, b := range bs {
		out = append(out, AuditBreak{At: b.At, FirstBad: b.FirstBad})
	}
	return out
}

// Audit lists the org's audit chain filtered by q (q.Verify is ignored:
// see VerifyAudit). A malformed app, a negative limit or before is
// KindInvalid. It is member-only: an operator who is not a member of a's
// org reads the platform log (PlatformAudit), not the org's. A principal
// holding audit.read on some apps only reads the entries about them
// (audit.Log.List); an app filter outside them lists nothing, as an
// unknown app's does, and a former name of an app is refused (oldName).
// With q.more set (TellingMore), it also says there whether entries follow
// the page.
func (s *Service) Audit(ctx context.Context, a Actor, q AuditQuery) ([]AuditEntry, error) {
	ctx = a.with(ctx)
	if err := s.requireMember(ctx, a, "Audit"); err != nil {
		return nil, err
	}
	sc, err := s.scope(ctx, a, authz.AuditRead)
	if err != nil {
		return nil, err
	}
	if err := s.oldName(ctx, s.st, a, q.App); err != nil {
		return nil, err
	}
	es, err := s.auditList(ctx, sc, q)
	if err != nil || q.more == nil {
		return es, err
	}
	more := q.more
	q.more = nil
	if *more, err = auditMore(es, q, func(q AuditQuery) ([]AuditEntry, error) { return s.auditList(ctx, sc, q) }); err != nil {
		return nil, err
	}
	return es, nil
}

// auditList lists the handle's audit chain filtered by q. An app filter
// lists the app's entries by its id (audit.Filter.AppID): those from
// before a rename or a move included, none of another app that held its
// name before.
func (s *Service) auditList(ctx context.Context, sc *store.Scoped, q AuditQuery) ([]AuditEntry, error) {
	if err := checkAuditApp(q.App); err != nil {
		return nil, err
	}
	if q.Before < 0 {
		return nil, serviceErr(KindInvalid, "before must be a non-negative number")
	}
	if q.Limit < 0 || q.After < 0 {
		return nil, serviceErr(KindInvalid, "limit and after must be non-negative numbers")
	}
	f := audit.Filter{Action: q.Action, Target: q.Target, Actor: q.Actor,
		Source: q.Source, Newest: q.Newest, Before: q.Before, After: q.After, Limit: auditPage(q.Limit), MaxBytes: maxAuditPageBytes}
	out := []AuditEntry{}
	if q.App != "" {
		// The app's history is found by its id, whatever it was called
		// then; an app the handle does not hold matches nothing.
		id, err := sc.AppIDByName(ctx, q.App)
		if errors.Is(err, store.ErrNotFound) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		f.App, f.AppID = q.App, id
	}
	es, err := s.log.List(ctx, sc, f)
	if err != nil {
		return nil, err
	}
	shown, err := entryReadFilter(ctx, sc, es)
	if err != nil {
		return nil, err
	}
	for _, e := range es {
		ae := AuditEntry{Seq: e.Seq, Actor: cutShown(e.Actor), Action: cutShown(e.Action), Target: cutShown(e.Target), Source: e.Source,
			Data: cutData(shown.data(e)), At: e.At, Unreadable: e.Unreadable}
		// The list leaves out every hash without a salt (audit.Entry): with one,
		// a reader could test a guess of what it isn't shown, the reason of an
		// entry from before v0.18.0. The chain is the organisation's, so a
		// reader of some apps gets no hash at all.
		if sc.AppSet().All {
			ae.PrevHash, ae.Hash = e.PrevHash, e.Hash
		}
		out = append(out, ae)
	}
	return out, nil
}

// MaxAuditPage is the most entries one read of an audit log answers; a
// read that asks for more, or names no limit, gets that many, and More when
// more follow.
const MaxAuditPage = 500

// maxAuditPageBytes is the most of the stored entries one read of an audit
// log loads: a page of large entries ends sooner (audit.Filter.MaxBytes).
const maxAuditPageBytes = 4 << 20

// auditMore reports whether entries matching q follow es, a page read with
// q: read, one at most, after its last (a full page too: the log may end
// with it).
func auditMore(es []AuditEntry, q AuditQuery, read func(AuditQuery) ([]AuditEntry, error)) (bool, error) {
	if len(es) == 0 {
		return false, nil
	}
	next := q
	next.Limit, next.Verify = 1, false
	if last := es[len(es)-1].Seq; q.Newest {
		next.Before, next.After = last, 0
	} else {
		next.After = last
	}
	more, err := read(next)
	return len(more) > 0, err
}

// auditPage is the page a read of limit entries gets (0: no limit asked).
func auditPage(limit int) int {
	if limit <= 0 || limit > MaxAuditPage {
		return MaxAuditPage
	}
	return limit
}

// maxShownText is the most of one text of an entry that a listing shows; the
// entry itself is kept whole, and its hash is of it whole.
const maxShownText = 4 << 10

// cutShown is s cut to maxShownText.
func cutShown(s string) string { return cutAt(s, maxShownText) }

// cutAt is s, or its first n bytes or fewer (whole characters) and a mark
// that it was cut.
func cutAt(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + " … (cut)"
}

// cutData is d with each text in it cut to maxShownText, at any depth.
func cutData(d map[string]any) map[string]any {
	if d == nil {
		return nil
	}
	out := make(map[string]any, len(d))
	for k, v := range d {
		out[cutShown(k)] = cutValue(v)
	}
	return out
}

func cutValue(v any) any {
	switch x := v.(type) {
	case string:
		return cutShown(x)
	case map[string]any:
		return cutData(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = cutValue(e)
		}
		return out
	}
	return v
}

// specDigestsGone tells the spec.put entries of es whose digest is not shown:
// those of an app that is not in the organisation any more (moved away, or
// deleted). A member who joined since never could read its specs, and the
// spec's plain SHA-256 would let them test a guess of a value in one. An
// entry without an app id, from before entries carried one, is matched by
// its app's name. The entry itself stays as it is: the chain is checked
// against it.
func specDigestsGone(ctx context.Context, sc *store.Scoped, es []audit.Entry) (func(audit.Entry) bool, error) {
	if !slices.ContainsFunc(es, hasSpecDigest) {
		return func(audit.Entry) bool { return false }, nil
	}
	apps, err := sc.Apps(ctx)
	if err != nil {
		return nil, err
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, a := range apps {
		ids[a.ID], names[a.Name] = true, true
	}
	return func(e audit.Entry) bool {
		if !hasSpecDigest(e) {
			return false
		}
		if e.AppID != "" {
			return !ids[e.AppID]
		}
		name := e.App
		if name == "" {
			name = e.Target
		}
		return !names[name]
	}, nil
}

func hasSpecDigest(e audit.Entry) bool {
	_, ok := e.Data["digest"]
	return e.Action == "spec.put" && ok
}

// VerifyAudit checks the hashes and the signatures of a's org's log. It walks
// the whole chain, so it needs audit.read at organisation scope.
func (s *Service) VerifyAudit(ctx context.Context, a Actor) (audit.Result, error) {
	if err := needPerm(a, authz.AuditRead); err != nil {
		return audit.Result{}, err
	}
	sc, err := s.scope(ctx, a, authz.AuditRead)
	if err != nil {
		return audit.Result{}, err
	}
	return s.log.Verify(ctx, sc)
}

// Nodes lists the org's nodes ordered by ID, without the rest of Status.
func (s *Service) Nodes(ctx context.Context, org string) ([]NodeStatus, error) {
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return nil, err
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return nil, err
	}
	return s.nodeStatuses(ctx, org, snap.Registry, nodes)
}

// tailnetStatus adds to out, the default organisation's status for sc,
// what the tailnet pair needs said when sc's apps have a tailnet list: the
// ingress node's NodeStatus.Tailnet word and its warnings
// (tailnetNodeWarnings).
//
// What can't be read is a WarnTailnetUnknown, logged: it never fails the
// rest of status.
func (s *Service) tailnetStatus(ctx context.Context, sc *store.Scoped, out *Status) {
	if err := s.tailnetStatusOf(ctx, sc, out); err != nil {
		log.Printf("sheerglassd: api: the tailnet's status: %v", err)
		out.Warnings = append(out.Warnings, Warning{Kind: WarnTailnetUnknown, Message: fmt.Sprintf(
			"whether the box's tailnet pair serves its routes can't be told now (%s): the server log says why", WarnTailnetUnknown)})
	}
}

func (s *Service) tailnetStatusOf(ctx context.Context, sc *store.Scoped, out *Status) error {
	if sc.Org() != s.settings.DefaultOrg() {
		return nil
	}
	uses, err := appsUseTailnet(ctx, sc)
	if err != nil || !uses {
		return err
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" {
		return err
	}
	name, err := s.st.NodeName(ctx, ingID)
	if err != nil {
		return err
	}
	word, ws := s.tailnetNodeWarnings(ctx, ingID, name)
	for i := range out.Nodes {
		if out.Nodes[i].ID == ingID {
			out.Nodes[i].Tailnet = word
		}
	}
	out.Warnings = append(out.Warnings, ws...)
	return nil
}
