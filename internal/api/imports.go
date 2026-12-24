package api

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

// Imports. The owner asks for a one-off import into a deployed resource;
// the control plane queues it for the node holding the resource, which
// fetches it with its backup requests, runs it (serially with backups)
// and reports the verified outcome, audited as import.postgres or
// import.volume. Import specs and results hold names, paths and counts,
// never secret values.

func newImportID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "im-" + hex.EncodeToString(b), nil
}

// importFrom is the source an import names, for audit entries: a restore
// names its backup target and snapshot ("backup b2", "backup b2 snapshot
// 1a2b3c4d").
func importFrom(im backup.ImportSpec) string {
	if im.FromBackup != "" {
		if im.Snapshot != "" {
			return "backup " + im.FromBackup + " snapshot " + im.Snapshot
		}
		return "backup " + im.FromBackup
	}
	if im.Kind == backup.ImportVolume {
		return im.FromPath
	}
	return im.FromContainer
}

// handleImport answers POST /v1/apps/{app}/resources/{resource}/import
// (Service.Import).
func (s *Server) handleImport(w http.ResponseWriter, r *http.Request, p principal) {
	app, ok := appName(w, r)
	if !ok {
		return
	}
	var req ImportRequest
	if !readJSON(w, r, &req) {
		return
	}
	res, err := s.Import(r.Context(), p.as(r.Context()), app, r.PathValue("resource"), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// checkImport refuses an import request for what is in it.
func checkImport(req ImportRequest) error {
	if req.FromBackup != "" && req.Kind == "" {
		req.Kind = backup.ImportVolume // filled from the resource by Import
	}
	if err := req.Validate(); err != nil {
		return &ServiceError{Kind: KindInvalid, Message: err.Error()}
	}
	return nil
}

// Import validates an import (the app deployed, the resource on a node and
// of the import's kind, no other import of it pending), queues it for the
// resource's node, audits import.request and wakes the node. An invalid
// request (a managed source container included) or a resource of another
// kind is KindInvalid; a resource on no node KindNotFound; a pending
// import of it KindConflict.
//
// A restore (req.FromBackup) may leave Kind empty: it is the resource's.
// Its target must be one the resource is backed up to.
func (s *Service) Import(ctx context.Context, a Actor, app, resource string, req ImportRequest) (ImportResponse, error) {
	ctx = a.with(ctx)
	if err := checkApp(app); err != nil {
		return ImportResponse{}, err
	}
	if err := checkImport(req); err != nil {
		return ImportResponse{}, err
	}
	// The app first: one outside a's scope answers as an unknown one does,
	// before findJob could tell whether it is deployed.
	if err := s.can(ctx, a, authz.DataImport, app); err != nil {
		return ImportResponse{}, err
	}
	// A container or a host path is a source of the whole node, outside
	// SheerGlass, not of the organisation: on a node shared by several it
	// can be another's data, and on any node a project SheerGlass does not
	// run. Only an operator imports from one, in any organisation, as from
	// anything else outside SheerGlass; a restore from the app's own backup
	// is its admin's.
	if (req.FromContainer != "" || req.FromPath != "") && !a.Operator {
		return ImportResponse{}, serviceErr(KindForbidden,
			"an import from a container or a host path reads the node itself: only an operator can start one; restore from a backup instead, or ask an operator")
	}
	sc, err := s.scope(ctx, a, authz.DataImport)
	if err != nil {
		return ImportResponse{}, err
	}
	// The app's id first (see refuseChanging).
	appID, err := readAppID(ctx, sc, app)
	if err != nil {
		return ImportResponse{}, err
	}
	s.heldHook(heldRead, app)
	nodeID, job, err := s.findJob(ctx, sc, app, resource)
	if err != nil {
		return ImportResponse{}, err
	}
	if job != nil && req.FromBackup != "" && req.Kind == "" {
		req.Kind = job.Kind
	}
	switch {
	case job == nil:
		// The same answer as elsewhere for an app that was never deployed.
		if _, _, err := sc.LatestSpec(ctx, app); errors.Is(err, store.ErrNotFound) {
			if never, err := s.undeployed(ctx, sc, app); err != nil {
				return ImportResponse{}, err
			} else if never {
				return ImportResponse{}, s.noSpec(ctx, sc, app)
			}
		} else if err != nil {
			return ImportResponse{}, err
		}
		return ImportResponse{}, serviceErr(KindNotFound, "%s/%s is not deployed on any node: deploy the app first", app, resource)
	case req.FromBackup != "" && !slices.ContainsFunc(job.Targets, func(t model.BackupTarget) bool { return t.Name == req.FromBackup }):
		names := make([]string, 0, len(job.Targets))
		for _, t := range job.Targets {
			names = append(names, t.Name)
		}
		return ImportResponse{}, serviceErr(KindInvalid, "%s/%s is not backed up to %q (its targets: %s)", app, resource, req.FromBackup, strings.Join(names, ", "))
	case job.Kind != req.Kind:
		return ImportResponse{}, serviceErr(KindInvalid, "%s/%s is a %s resource, not %s", app, resource, job.Kind, req.Kind)
	}
	if req.FromBackup != "" {
		if err := refusePreMoveRestore(ctx, sc, app, resource, req.FromBackup); err != nil {
			return ImportResponse{}, err
		}
	}
	spec, err := json.Marshal(req)
	if err != nil {
		return ImportResponse{}, err
	}
	id, err := newImportID()
	if err != nil {
		return ImportResponse{}, err
	}
	now := time.Now()
	var busy string
	s.heldHook(heldTx, app)
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		txs := sc.In(tx)
		if err := s.refuseChanging(ctx, txs, app, appID); err != nil {
			return err
		}
		err := txs.Q().QueryRowContext(ctx, `SELECT id FROM imports
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
			AND app=@app AND resource=@resource AND done_at=0 AND created_at>@since`,
			sql.Named("app", app), sql.Named("resource", resource), sql.Named("since", now.Add(-requestTTL).UnixNano())).Scan(&busy)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		row, err := store.RowKey(id)
		if err != nil {
			return err
		}
		sealed, err := txs.Seal(ctx, "imports", "spec_enc", row, spec)
		if err != nil {
			return err
		}
		if _, err := txs.Q().ExecContext(ctx, `INSERT INTO imports(org_id, id, node_id, app, resource, spec_enc, actor, created_at)
			VALUES(@sg_org, @id, @node, @app, @resource, @spec, @actor, @at)`,
			sql.Named("id", id), sql.Named("node", nodeID), sql.Named("app", app), sql.Named("resource", resource),
			sql.Named("spec", sealed), sql.Named("actor", a.Name), sql.Named("at", now.UnixNano())); err != nil {
			return err
		}
		data := map[string]any{"request": id, "kind": req.Kind, "node": nodeID, "from": importFrom(req), "replace": req.Replace}
		if req.Kind == backup.ImportPostgres && req.FromBackup == "" {
			data["database"], data["user"] = req.Database, req.User
		}
		_, err = s.log.In(tx).With(txs).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "import.request",
			Target: app + "/" + resource, App: app, Data: data})
		return err
	})
	if err != nil {
		return ImportResponse{}, err
	}
	if busy != "" {
		return ImportResponse{}, serviceErr(KindConflict, "import %s into %s/%s is still pending", busy, app, resource)
	}
	s.wake.notify(nodeKey(nodeID)) // the node fetches it now, not at its next poll
	return ImportResponse{RequestID: id}, nil
}

// refusePreMoveRestore refuses a restore of app/resource from target while
// every successful backup of it there was taken before the app was moved
// here (Ruling T4-1, R-3): those snapshots are in the source
// organisation's repository, which this organisation's restore never
// reads, so the restore could only fail or find nothing. An operator
// restores one from an off-box target by hand; one in the local
// repository cannot be restored in this release. The refusal names no other organisation. A
// restore of an app never moved, or one backed up there since its move,
// goes on (a snapshot named from before the move is then not found in
// this organisation's repository, which the node reports).
func refusePreMoveRestore(ctx context.Context, sc *store.Scoped, app, resource, target string) error {
	pre, own, err := preMoveRestoreCounts(ctx, sc, app, resource, target)
	if err != nil {
		return err
	}
	if pre > 0 && own == 0 {
		return serviceErr(KindConflict, "%s", preMoveRestoreText(app, resource, target, false))
	}
	return nil
}

// preMoveRestoreText is the answer to a restore of app/resource from
// target reaching for a snapshot from before the app's move: every backup
// there is from before it (refused before it is queued), or (some)
// a snapshot the node did not find in this organisation's repository.
// It names no other organisation. Only a snapshot in an off-box target can
// be restored by hand: the local repository's password is never shown.
func preMoveRestoreText(app, resource, target string, some bool) string {
	manual := "an operator restores one by hand (see \"Restoring a backup from before a move\" in docs/install.md)"
	if target == backup.LocalTarget {
		// The local repository's password is made by SheerGlass and never
		// shown, so no one can restore its pre-move snapshots by hand.
		manual = "they cannot be restored in this release: the node's local repository has a password SheerGlass never shows " +
			"(see \"Restoring a backup from before a move\" in docs/install.md)"
	}
	if some {
		return fmt.Sprintf("%s/%s was moved here from another organisation, and the snapshot asked for is not in this organisation's repository on %s: "+
			"backups taken before the move stay in that organisation's repository, and "+manual, app, resource, target)
	}
	return fmt.Sprintf("%s/%s was moved here from another organisation, and every backup of it on %s was taken before the move: "+
		"those snapshots stay in that organisation's repository, and "+manual, app, resource, target)
}

// preMoveRestoreCounts counts app/resource's successful backups on target
// (read through sc) taken before the app was moved here (pre: their
// repo_org is another organisation's) and since (own).
func preMoveRestoreCounts(ctx context.Context, sc *store.Scoped, app, resource, target string) (pre, own int, err error) {
	err = sc.Q().QueryRowContext(ctx, `SELECT
			COALESCE(SUM(CASE WHEN NOT `+ownRepo+` THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN `+ownRepo+` THEN 1 ELSE 0 END), 0)
		FROM backup_runs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
		AND app=@app AND resource=@resource AND target=@target AND kind=@kind AND ok=1`,
		sql.Named("app", app), sql.Named("resource", resource), sql.Named("target", target), sql.Named("kind", backup.KindBackup)).Scan(&pre, &own)
	return pre, own, err
}

// preMoveNotFound reports whether a failed restore's node error says the
// snapshot was not found in the target's repository.
func preMoveNotFound(nodeErr string) bool {
	return strings.Contains(nodeErr, "no snapshot ") || strings.Contains(nodeErr, "not found")
}

// importRow is one stored import.
type importRow struct {
	org, id, node, app, resource string
	spec                         backup.ImportSpec
	created, done                int64
	ok                           bool
	errText, result              string
}

// nodeImportRow is import id of nc's node: another node's import is
// store.ErrNotFound, as an unknown one is.
func nodeImportRow(ctx context.Context, nc *store.NodeScoped, id string) (*importRow, error) {
	return scanImportRow(nc.Q().QueryRowContext(ctx, `SELECT org_id, id, node_id, app, resource, spec_enc, created_at, done_at, ok, error_enc, result_enc
		FROM imports WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node AND id=@id`, sql.Named("id", id)), id,
		func(org, column string, v atrest.Sealed) ([]byte, error) {
			row, err := store.RowKey(id)
			if err != nil {
				return nil, err
			}
			return nc.Unseal(ctx, org, "imports", column, row, v)
		})
}

// scopedImportRow is importRow through sc: an import of an app outside sc
// is store.ErrNotFound, as an unknown one is.
func scopedImportRow(ctx context.Context, sc *store.Scoped, id string) (*importRow, error) {
	return scanImportRow(sc.Q().QueryRowContext(ctx, `SELECT org_id, id, node_id, app, resource, spec_enc, created_at, done_at, ok, error_enc, result_enc
		FROM imports WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND id=@id`,
		sql.Named("id", id)), id,
		func(_, column string, v atrest.Sealed) ([]byte, error) {
			row, err := store.RowKey(id)
			if err != nil {
				return nil, err
			}
			return sc.Unseal(ctx, "imports", column, row, v)
		})
}

// scanImportRow scans import id's row, whose encrypted columns unseal opens
// (the row's organisation is org); sql.ErrNoRows is store.ErrNotFound.
func scanImportRow(row *sql.Row, id string, unseal func(org, column string, v atrest.Sealed) ([]byte, error)) (*importRow, error) {
	var ir importRow
	var spec, errText, result atrest.Sealed
	err := row.Scan(&ir.org, &ir.id, &ir.node, &ir.app, &ir.resource, &spec,
		&ir.created, &ir.done, &ir.ok, &errText, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	text, err := unseal(ir.org, "spec_enc", spec)
	if unreadable(err) {
		text, err = []byte(`{}`), nil // it was never handed out, or is done
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(text, &ir.spec); err != nil {
		return nil, fmt.Errorf("import %s: spec: %w", id, err)
	}
	if text, err = unseal(ir.org, "error_enc", errText); unreadable(err) {
		text = []byte(store.Unreadable)
	} else if err != nil {
		return nil, err
	}
	ir.errText = string(text)
	if text, err = unseal(ir.org, "result_enc", result); unreadable(err) {
		text = nil
	} else if err != nil {
		return nil, err
	}
	ir.result = string(text)
	return &ir, nil
}

// handleImportStatus answers GET /v1/imports/{id} (Service.ImportStatus).
func (s *Server) handleImportStatus(w http.ResponseWriter, r *http.Request, p principal) {
	st, err := s.ImportStatus(r.Context(), p.as(r.Context()), r.PathValue("id"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// ImportStatus returns one import's state; an unknown id is KindNotFound,
// and so is an import into an app a may not read (app.read).
func (s *Service) ImportStatus(ctx context.Context, a Actor, id string) (ImportStatus, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return ImportStatus{}, err
	}
	ir, err := scopedImportRow(ctx, sc, id)
	if errors.Is(err, store.ErrNotFound) {
		return ImportStatus{}, serviceErr(KindNotFound, "no such import")
	}
	if err != nil {
		return ImportStatus{}, err
	}
	st := ImportStatus{ID: ir.id, App: ir.app, Resource: ir.resource, Kind: ir.spec.Kind, Node: ir.node,
		State: ImportPending, CreatedAt: time.Unix(0, ir.created).UTC()}
	switch {
	case ir.done != 0:
		st.FinishedAt = time.Unix(0, ir.done).UTC()
		st.State, st.Error = ImportDone, ir.errText
		if !ir.ok {
			st.State = ImportFailed
		}
		if ir.result != "" {
			var res ImportResult
			if err := json.Unmarshal([]byte(ir.result), &res); err != nil {
				return ImportStatus{}, fmt.Errorf("import %s: result: %w", ir.id, err)
			}
			st.Result = &res
		}
	case time.Since(time.Unix(0, ir.created)) > requestTTL:
		st.State = ImportFailed
		st.Error = fmt.Sprintf("node %s did not pick the import up within %s", ir.node, requestTTL)
	}
	// Ruling T9-1: a restore of a moved app that the node failed to find
	// answers with the manual-restore pointer, never the node's bare
	// error (which quotes the repository's tags). Translated here, where
	// the result is shown; the stored result and the audit keep the
	// node's report.
	if ir.done != 0 && !ir.ok && ir.spec.FromBackup != "" && preMoveNotFound(ir.errText) {
		pre, own, err := preMoveRestoreCounts(ctx, sc, ir.app, ir.resource, ir.spec.FromBackup)
		if err != nil {
			return ImportStatus{}, err
		}
		if pre > 0 {
			st.Error = preMoveRestoreText(ir.app, ir.resource, ir.spec.FromBackup, own > 0)
			if st.Result != nil {
				st.Result.Error = st.Error
			}
		}
	}
	return st, nil
}

// handleImportResult records the outcome of an import the node ran: it
// must be the node's own pending import, reported once, within requestTTL
// of the request (after that its status is failed for good), for the same
// resource and kind. It is audited as import.<kind>.
func (s *Server) handleImportResult(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	var in importResultIn
	if !readJSON(w, r, &in) {
		return
	}
	node := s.nodeScope(p)
	// The node's error is worded before the transaction, for the import's
	// organisation and app as read then (reading and redacting it takes
	// time, and the transaction holds the store's writer for every
	// organisation). Should they change before the transaction, it is
	// worded again; after importWordings tries the node is told to send it
	// again.
	for range importWordings {
		res := in.ImportResult
		var org, app string
		if ir, err := nodeImportRow(ctx, node, res.RequestID); err == nil {
			org, app = ir.org, ir.app
			res.Error = s.takeToolText(ctx, s.eventScope(ir.org, nil), ir.app, in.Error)
		} else if !errors.Is(err, store.ErrNotFound) {
			internalError(w, err)
			return
		}
		refused, again, err := s.recordImportResult(ctx, p, node, res, org, app)
		switch {
		case err != nil:
			internalError(w, err)
		case again:
			continue
		case refused != "":
			writeError(w, http.StatusBadRequest, refused)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
		return
	}
	writeError(w, http.StatusConflict, "the import changed while its result was taken: send it again")
}

// importWordings is how often an import result is worded before the node is
// told to send it again.
const importWordings = 3

// recordImportResult records res, whose error was worded for the import of
// organisation org and app app ("" when no import was found then), in one
// transaction. It answers why the result is refused ("" when it is not),
// and again when the import is no longer org's app's: res must be worded
// again.
func (s *Server) recordImportResult(ctx context.Context, p principal, node *store.NodeScoped, res ImportResult,
	org, app string) (refused string, again bool, err error) {
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		nc := node.In(tx)
		ir, err := nodeImportRow(ctx, nc, res.RequestID)
		if err == nil && (ir.org != org || ir.app != app) {
			again = true
			return nil
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
			refused = fmt.Sprintf("no import %q", res.RequestID)
			return nil
		case err != nil:
			return err
		case ir.node != p.nodeID:
			refused = fmt.Sprintf("import %s is not this node's", ir.id)
			return nil
		case ir.done != 0:
			refused = fmt.Sprintf("import %s was already reported", ir.id)
			return nil
		case time.Since(time.Unix(0, ir.created)) > requestTTL:
			// Its status already says failed; a late report must not
			// change that.
			refused = fmt.Sprintf("import %s expired %s after it was asked for", ir.id, requestTTL)
			return nil
		}
		// The node names the app by its data name, as its job does.
		dn, known, err := nodeDataNames(nc)(ctx, ir.org, ir.app)
		switch {
		case err != nil:
			return err
		case !known || dn != res.App || ir.resource != res.Resource || ir.spec.Kind != res.Kind:
			refused = fmt.Sprintf("import %s is a %s import into %s/%s", ir.id, ir.spec.Kind, ir.app, ir.resource)
			return nil
		}
		res.Mismatched = takeList(res.Mismatched, tableForm)
		if !backup.ValidSnapshotID(res.Snapshot) {
			res.Snapshot = ""
		}
		res.App = ir.app // stored, and shown, under the app's name
		raw, err := json.Marshal(res)
		if err != nil {
			return err
		}
		if err := nc.FinishImport(ctx, ir.id, res.OK, res.Error, string(raw), time.Now()); err != nil {
			return err
		}
		data := map[string]any{"request": ir.id, "ok": res.OK, "from": importFrom(ir.spec), "replace": ir.spec.Replace}
		if res.Error != "" {
			data["error"] = res.Error
		}
		if ir.spec.FromBackup != "" && res.Snapshot != "" {
			data["snapshot"] = res.Snapshot
		}
		switch ir.spec.Kind {
		case backup.ImportPostgres:
			data["tables"], data["rows"] = res.Tables, res.Rows
			if ir.spec.Database != "" {
				data["database"] = ir.spec.Database
			}
			if len(res.Mismatched) > 0 {
				data["mismatched"] = res.Mismatched
			}
		case backup.ImportVolume:
			data["files"], data["bytes"] = res.Files, res.Bytes
			data["source_files"], data["source_bytes"] = res.SourceFiles, res.SourceBytes
		}
		// Audited in the import's own organisation: the node serves several.
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: ir.org, Actor: p.actor(), Action: "import." + ir.spec.Kind,
			Target: ir.app + "/" + ir.resource, App: ir.app, Data: data})
		return err
	})
	return refused, again, err
}

// pendingImports lists the imports of nc's node not yet reported (at
// most requestTTL old), oldest first, as requests naming each app by its
// data name (dataNames, nodeDataNames's lookup): the node's jobs do. An
// import of an app that is gone is left out, and so is one of an
// organisation whose approval of node's key is awaited (unheldOrgs).
func (s *Server) pendingImports(ctx context.Context, dataNames func(ctx context.Context, org, app string) (string, bool, error),
	nc *store.NodeScoped, node string) ([]BackupRequest, error) {
	rows, err := nc.PendingImports(ctx, time.Now().Add(-requestTTL))
	if err != nil {
		return nil, err
	}
	_, held, err := s.unheldOrgs(ctx, node, distinctOrgs(rows))
	if err != nil {
		return nil, err
	}
	var out []BackupRequest
	for _, r := range rows {
		if held[r.Org] {
			continue
		}
		var im backup.ImportSpec
		if err := json.Unmarshal([]byte(r.Spec), &im); err != nil {
			return nil, fmt.Errorf("import %s: spec: %w", r.ID, err)
		}
		dn, ok, err := dataNames(ctx, r.Org, r.App)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		out = append(out, BackupRequest{ID: r.ID, Org: r.Org, App: dn, Resource: r.Resource, Kind: backup.KindImport, Import: &im})
	}
	return out, nil
}
