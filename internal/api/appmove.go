package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	sgregistry "github.com/TheSphynxoid/sheerglass/internal/registry"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Renaming an app, and (later) moving it into another organisation. Both
// change records only, in one transaction: the app's rows follow it
// (store.RehomeApp, its secrets re-encrypted inside it), its stored specs
// say its new name, its stored fragments carry the new sheerglass.org and
// sheerglass.app label values (relabelFragments) and nothing else, its
// holds expire, and it is marked renaming or moving. After the commit its
// nodes and the ingress node are composed again (settleApp), which clears
// the mark. No Docker object is created, stopped, removed, recreated or
// renamed: every container keeps its recorded name (apps.names becomes
// final) and its hash, and the app's data keeps its identity (data_org,
// data_name: volume paths, the postgres role and database, backup tags).

// appRenameAction is the audit action of a rename: its data, the names
// from and to, and the names (never the values) of the secrets that
// followed the app.
const appRenameAction = "app.rename"

// legacyCarriedKey is the data key of a legacy sealing entry a rename or a
// move writes again under the app's id: the sequence number of the entry
// from before app ids it carries.
const legacyCarriedKey = "carried_from"

// unrecordedRefusal refuses to change app (did: "renamed" or "moved")
// while its fragments hold Docker names never recorded for it (unrecorded,
// sorted): with its names final, a deploy would name those objects anew.
func unrecordedRefusal(app, did string, unrecorded []string) error {
	return serviceErr(KindConflict, "app %q runs objects whose names were never recorded (%s), so it cannot be %s; see \"Containers on a node\" in docs/install.md",
		app, strings.Join(unrecorded, ", "), did)
}

// uncheckedRefusal refuses to change app (verb: "rename" or "move") while
// it has a deployment from before sealing the backfill has not checked
// (appNotChecked).
func uncheckedRefusal(app, verb string) error {
	return serviceErr(KindConflict, "app %q has a deployment from before sealed secrets that is not yet checked; deploy it once, then %s it", app, verb)
}

// unrecordedNames are the Docker names app's stored fragments (read
// through sc) hold that are not recorded for it (objects), by kind and
// name ("container sg-x-web"), sorted: a run's container is left out (it
// is named by its run, never recorded).
func unrecordedNames(ctx context.Context, sc *store.Scoped, app string) ([]string, error) {
	objs, err := sc.Objects(ctx, app)
	if err != nil {
		return nil, err
	}
	recorded := map[string]bool{}
	for _, o := range objs {
		recorded[o.Kind+" "+o.Name] = true
	}
	frags, err := appFrags(ctx, sc, app)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, f := range frags {
		g := *f
		g.Containers = slices.DeleteFunc(slices.Clone(f.Containers), func(c model.Container) bool { return c.Labels[resolve.LabelRun] != "" })
		objectNames(&g, func(kind, name string) {
			if k := kind + " " + name; !recorded[k] {
				seen[k] = true
			}
		})
	}
	return slices.Sorted(maps.Keys(seen)), nil
}

// legacySealEntries are the legacy sealing entries of the app id (read
// through sc) written before entries carried an app id: they are found by
// the app's name only while it has never been renamed or moved, so a
// rename or a move writes each again under the app's id
// (carryLegacySealEntries), or Status would stop warning of the app.
func (s *Service) legacySealEntries(ctx context.Context, sc *store.Scoped, id string) ([]audit.Entry, error) {
	var out []audit.Entry
	for _, action := range []string{legacySealedAction, legacyUncheckedAction} {
		es, err := s.log.List(ctx, sc, audit.Filter{Action: action, AppID: id})
		if err != nil {
			return nil, err
		}
		for _, e := range es {
			// A damaged entry has nothing to carry.
			if e.AppID == "" && !e.Unreadable {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

// carryLegacySealEntries writes each of es again for the app now called
// app, through sc (bound to the rename's or move's transaction), so that
// it carries the app's id: its data (deployment, node, the containers
// sealed whole: names only) and the entry it carries.
func (s *Service) carryLegacySealEntries(ctx context.Context, sc *store.Scoped, app string, es []audit.Entry) error {
	for _, e := range es {
		data := maps.Clone(e.Data)
		if data == nil {
			data = map[string]any{}
		}
		data[legacyCarriedKey] = e.Seq
		if _, err := s.log.With(sc).Append(ctx, audit.Entry{OrgID: sc.Org(), Actor: ActorSystem, Action: e.Action,
			Target: app, App: app, Data: data}); err != nil {
			return err
		}
	}
	return nil
}

// handleRenameApp answers POST /v1/apps/{app}/rename (Service.RenameApp).
func (s *Server) handleRenameApp(w http.ResponseWriter, r *http.Request, p principal) {
	app, ok := appName(w, r)
	if !ok {
		return
	}
	var req RenameRequest
	if !readJSON(w, r, &req) {
		return
	}
	res, err := s.RenameApp(r.Context(), p.as(r.Context()), app, req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// checkRename refuses renaming app to to for the names themselves.
func checkRename(app, to string) error {
	if err := checkApp(app); err != nil {
		return err
	}
	if err := checkApp(to); err != nil {
		return err
	}
	if to == app {
		return serviceErr(KindInvalid, "app %q is already called %s", app, to)
	}
	return nil
}

// RenameApp renames a's organisation's app app to req.Name, in one
// transaction, touching no Docker object (see the top of this file). It
// needs app.manage at organisation scope: a rename frees one name and
// takes another in the whole organisation. It is refused, before anything
// changes, while the app is being renamed or moved, has work in flight
// (a deployment, a run, an import, a backup request) or a prefix rename
// pending, holds a Docker name never recorded for it, or has a deployment
// from before sealing not yet checked; and when the new name is invalid,
// the app's own, or taken. Bindings, tokens and agent grants limited to
// the app keep it (they name its id); its pending and approved holds
// expire. Audited as app.rename (names only). The result's State is ""
// once the app's nodes are composed again, else renaming: SettleApps
// finishes it.
func (s *Service) RenameApp(ctx context.Context, a Actor, app string, req RenameRequest) (RenameResult, error) {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.AppManage); err != nil {
		return RenameResult{}, err
	}
	to := req.Name
	if err := checkRename(app, to); err != nil {
		return RenameResult{}, err
	}
	all, err := s.scope(ctx, a, authz.AppManage)
	if err != nil {
		return RenameResult{}, err
	}
	id, err := readAppID(ctx, all, app)
	if err != nil {
		return RenameResult{}, err
	}
	if id == "" {
		return RenameResult{}, serviceErr(KindNotFound, "app %q not found", app)
	}
	now := time.Now()
	staleBefore := now.Add(-requestTTL)
	// Early, for a refusal that reads nothing more; the transaction checks
	// all of it again.
	if err := s.refuseChanging(ctx, all, app, id); err != nil {
		return RenameResult{}, err
	}
	if b, err := all.AppBusy(ctx, app, staleBefore); err != nil {
		return RenameResult{}, err
	} else if err := inFlightRefusal(app, "rename", b); err != nil {
		return RenameResult{}, err
	}
	org := all.Org()
	var res RenameResult
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		own := all.In(tx)
		if err := s.refuseChanging(ctx, own, app, id); err != nil {
			return err
		}
		b, err := own.AppBusy(ctx, app, staleBefore)
		if err != nil {
			return err
		}
		if err := inFlightRefusal(app, "rename", b); err != nil {
			return err
		}
		unrecorded, err := unrecordedNames(ctx, own, app)
		if err != nil {
			return err
		}
		if len(unrecorded) > 0 {
			return unrecordedRefusal(app, "renamed", unrecorded)
		}
		if u, err := s.appNotChecked(ctx, own, store.App{ID: id, OrgID: org, Name: app}); err != nil {
			return err
		} else if u {
			return uncheckedRefusal(app, "rename")
		}
		legacy, err := s.legacySealEntries(ctx, own, id)
		if err != nil {
			return err
		}
		if err := s.freeOldName(ctx, tx, a, own, to, now); err != nil {
			return err
		}
		if err := unreadAccessRefusal(ctx, own, app, "renamed"); err != nil {
			return err
		}
		moved, err := store.RehomeApp(ctx, own, own, app, to, staleBefore, s.vault)
		switch {
		case errors.Is(err, store.ErrAppExists):
			return serviceErr(KindConflict, "app %q already exists in this organisation", to)
		case errors.Is(err, store.ErrRequestInFlight):
			return inFlightRefusal(app, "rename", store.Busy{BackupRequests: 1})
		case err != nil:
			return err
		}
		if moved.AppID != id {
			return fmt.Errorf("rename %s: the app moved was not the one read", app)
		}
		if err := own.RewriteSpecs(ctx, to, func(raw []byte) ([]byte, error) { return spec.SetName(raw, to) }); err != nil {
			// SetName's cause may quote the spec: it is left out.
			return serviceErr(KindConflict, "app %q has a stored spec whose name: cannot be rewritten in place, so it cannot be renamed", app)
		}
		if err := relabelFragments(ctx, own, to, org, to); err != nil {
			return err
		}
		if _, err := own.ExpireAppHolds(ctx, id, now); err != nil {
			return err
		}
		if err := own.SetAppState(ctx, to, store.AppRenaming, now); err != nil {
			return err
		}
		if err := s.carryLegacySealEntries(ctx, own, to, legacy); err != nil {
			return err
		}
		secrets := nonNil(moved.Secrets)
		if _, err := s.log.With(own).Append(ctx, audit.Entry{OrgID: org, Actor: a.Name, Action: appRenameAction, Target: to, App: to,
			Data: map[string]any{"from": app, "to": to, "secrets": secrets}}); err != nil {
			return err
		}
		warning := ""
		if read, err := s.scope(ctx, a, authz.AppRead); err == nil {
			if warning, err = s.takenNameWarning(ctx, read.In(tx), tx, a, to); err != nil {
				return err
			}
		}
		res = RenameResult{Warning: warning, From: app, To: to, Secrets: len(secrets), State: store.AppRenaming, Next: nextAfterRename(app, to)}
		return nil
	})
	if err != nil {
		var se *ServiceError
		if errors.As(err, &se) {
			return RenameResult{}, err
		}
		return RenameResult{}, fmt.Errorf("api: rename %s: %w", app, err)
	}
	s.unchecked.rename(org, app, to)
	// The rename stands whatever the caller does now: its settle does not
	// end with the request.
	if err := s.settleApp(context.WithoutCancel(ctx), org, to); err != nil {
		// The rename stands; the settling pass composes the nodes and
		// clears the state. The cause names apps and nodes only.
		log.Printf("rename %s to %s: settle: %v (the settling pass retries)", app, to, err)
		return res, nil
	}
	res.State = store.AppStateNone
	return res, nil
}

// Moving an app into another organisation. moveTx runs every step in one
// transaction, under boundaryMu (the host and node checks read other
// organisations' state, as AssignHost and the settings saves do): with
// plan set it computes the plan (PlanMove) and rolls everything back. It
// is refused, before anything changes, to anyone but an operator who holds
// app.move at organisation scope in the source and in the target (the
// account's own bindings there, narrowed by the token's limits), and to
// every agent.

// moveRefusalOperator and moveRefusalTargetOwner are the refusals of a
// move to a caller without the operator flag, and to one without app.move
// in the target.
const (
	moveRefusalOperator    = "forbidden: moving an app between organisations needs an operator"
	moveRefusalTargetOwner = "forbidden: moving an app needs the owner role (app.move) in organisation %s too"
	movePlanChanged        = "what this move does changed since it was planned; run it again to see the new plan"
	movePreMoveWarning     = "backups taken before the move stay in %s's repositories: an operator can restore one held in an off-box target by hand " +
		"(see \"Restoring a backup from before a move\" in docs/install.md), but not one held only in the node's local repository, " +
		"whose password SheerGlass never shows; take a backup in the target right after the move"
	moveNeedsPlan = "a move needs the digest of its plan (plan): plan the move first, then confirm that plan"
)

// appMoveAction is the audit action of a move.
const appMoveAction = "app.move"

// errMovePlanned rolls back the transaction of a plan: nothing of it
// outlives PlanMove.
var errMovePlanned = errors.New("api: move: planned, rolled back")

// handlePlanMove answers GET /v1/apps/{app}/move?to=&name= (PlanMove).
func (s *Server) handlePlanMove(w http.ResponseWriter, r *http.Request, p principal) {
	app, ok := appName(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	plan, err := s.PlanMove(r.Context(), p.as(r.Context()), app, MoveRequest{To: q.Get("to"), Name: q.Get("name")})
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

// PlanMove says what moving a's organisation's app app into organisation
// req.To (a slug), as req.Name, would do (MovePlan), and its digest. It
// runs every step of the move in the move's own transaction and rolls it
// back: nothing is written, and no password is made (the target's local
// backup password is listed as a warning). Its refusals are the move's.
// It needs the operator flag and app.move at organisation scope in both
// organisations; never an agent's.
func (s *Service) PlanMove(ctx context.Context, a Actor, app string, req MoveRequest) (MovePlan, error) {
	p, _, err := s.moveTx(ctx, a, app, req, true)
	return p, err
}

// handleMoveApp answers POST /v1/apps/{app}/move (MoveApp).
func (s *Server) handleMoveApp(w http.ResponseWriter, r *http.Request, p principal) {
	app, ok := appName(w, r)
	if !ok {
		return
	}
	var req MoveRequest
	if !readJSON(w, r, &req) {
		return
	}
	res, err := s.MoveApp(r.Context(), p.as(r.Context()), app, req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// MoveApp moves a's organisation's app app into organisation req.To (a
// slug), as req.Name ("" keeps its name), in one transaction that stops,
// creates, recreates and renames no Docker object (see moveTx for its
// steps and refusals). It needs what PlanMove needs, and req.Plan: the
// digest of the plan the caller confirmed. The move computes its plan
// again in its own transaction and is refused (KindConflict), with
// nothing changed, unless that plan has the digest. Audited app.move in
// both organisations and the platform log. After the commit the app's
// nodes and the ingress node are composed again (settleApp); the result's
// State is "" once they are, else moving: SettleApps finishes it.
func (s *Service) MoveApp(ctx context.Context, a Actor, app string, req MoveRequest) (MoveResult, error) {
	// The app's secrets go with it, and the other organisation's members
	// then read them: from a web session, an operator's move needs the
	// proof (needProof). An agent, or anyone else, is refused by moveTx as
	// before.
	if refuseAgent(a, "MoveApp") == nil && needOperator(a) == nil {
		if err := s.needProof(ctx, a); err != nil {
			return MoveResult{}, err
		}
	}
	p, m, err := s.moveTx(ctx, a, app, req, false)
	if err != nil {
		return MoveResult{}, err
	}
	res := MoveResult{App: app, To: p.To, Name: p.Name, Plan: p, Secrets: len(p.Secrets), State: store.AppMoving, Next: nextAfterRename(app, p.Name)}
	s.unchecked.move(m.src, app, m.dst, p.Name)
	if s.moveFault != nil {
		if err := s.moveFault("settle"); err != nil {
			return res, nil
		}
	}
	// The move stands whatever the caller does now: its settle does not
	// end with the request.
	if err := s.settleApp(context.WithoutCancel(ctx), m.dst, p.Name); err != nil {
		// The settling pass composes the nodes and clears the state. The
		// cause names apps and nodes only.
		log.Printf("move %s to %s as %s: settle: %v (the settling pass retries)", app, p.To, p.Name, err)
		return res, nil
	}
	res.State = store.AppStateNone
	return res, nil
}

// moveIDs is what a committed move hands MoveApp: the app's id and the
// source's and target's ids.
type moveIDs struct {
	id, src, dst string
}

// moveTx runs the move of a's organisation's app app into req.To as
// req.Name, every step in one transaction (see the top of this file),
// and returns its plan. With plan set it rolls back. Without it, it
// refuses (KindConflict) unless the plan has req.Plan's digest, and
// commits.
//
// The steps, in order:
//  1. who: the operator flag; app.move at organisation scope in the source
//     (re-read in the transaction) and in the target, which must be one of
//     the account's organisations (else not found) and not the source;
//  2. the name: valid and free in the target;
//  3. the app: not being renamed or moved, nothing in flight, no prefix
//     rename pending, never moved before (its data_org is the source's),
//     every object name recorded, no legacy fragment left unchecked, and
//     no object name shared with another app of the source on any of its
//     nodes (F3);
//  4. nodes: each node of the app not granted to the target is granted,
//     with GrantNode's own checks (an agent that renames, no name clash),
//     audited node.grant with move: true; refused while the target's
//     approval of a node's key is awaited (moveKeyHeld);
//  5. the source's access to the app is dropped (DropAppAccess, before
//     the rows move), and each member left with no binding is removed
//     (removeMember, member.remove with move: true);
//  6. the rows and the secrets follow the app (store.RehomeApp);
//  7. hosts: each of the app's hosts is assigned to the target as the
//     move needs (moveHosts), audited host.assign or host.unassign with
//     move: true;
//  8. the boundaries of the target (checkBoundaries);
//  9. the registry: the target can pull every image the source pulls with
//     its own login;
//  10. backups: every off-box target the spec names has a target and a
//     password in the target;
//  11. the stored specs take the new name, the fragments the new labels,
//     the pre-v0.15 legacy sealing entries are carried, and the app is
//     marked moving.
//
// A move (plan unset) then, once the digest matches, makes the target's
// local backup password if it has none (the plan's warning), and writes
// the app.move entries: in the source, the target and the platform log.
// Options.MoveFault is called after each step of a move.
func (s *Service) moveTx(ctx context.Context, a Actor, app string, req MoveRequest, plan bool) (MovePlan, moveIDs, error) {
	ctx = a.with(ctx)
	method := "PlanMove"
	if !plan {
		method = "MoveApp"
	}
	if err := refuseAgent(a, method); err != nil {
		return MovePlan{}, moveIDs{}, err
	}
	if err := needPerm(a, authz.AppMove); err != nil {
		return MovePlan{}, moveIDs{}, err
	}
	if !a.Operator {
		return MovePlan{}, moveIDs{}, serviceErr(KindForbidden, moveRefusalOperator)
	}
	if err := checkApp(app); err != nil {
		return MovePlan{}, moveIDs{}, err
	}
	name := req.Name
	if name == "" {
		name = app
	}
	if err := checkApp(name); err != nil {
		return MovePlan{}, moveIDs{}, err
	}
	if !plan && req.Plan == "" {
		return MovePlan{}, moveIDs{}, serviceErr(KindInvalid, moveNeedsPlan)
	}
	fault := func(step string) error {
		if plan || s.moveFault == nil {
			return nil
		}
		return s.moveFault(step)
	}
	src, def := a.Org, s.settings.DefaultOrg()
	// boundaryMu before the settings are read, as AssignHost takes it: the
	// default organisation's zones, public.hostname and ingress.node are
	// saved under it, so they stay as read until the move's writes are
	// in (or rolled back).
	s.boundaryMu.Lock()
	defer s.boundaryMu.Unlock()
	// The target first, outside the transaction, for its settings; the
	// transaction resolves it again.
	early, err := s.moveTarget(ctx, s.st, a, req.To)
	if err != nil {
		return MovePlan{}, moveIDs{}, err
	}
	defSnap, err := s.snapshot(ctx, def)
	if err != nil {
		return MovePlan{}, moveIDs{}, fmt.Errorf("api: move %s: %w", app, err)
	}
	srcSnap, err := s.snapshot(ctx, src)
	if err != nil {
		return MovePlan{}, moveIDs{}, fmt.Errorf("api: move %s: %w", app, err)
	}
	dstSnap, err := s.snapshot(ctx, early.ID)
	if err != nil {
		return MovePlan{}, moveIDs{}, fmt.Errorf("api: move %s: %w", app, err)
	}
	now := s.now()
	staleBefore := now.Add(-requestTTL)
	var out MovePlan
	var done moveIDs
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		// 1. Who.
		p, err := freshAccess(ctx, tx, a)
		if err != nil {
			return err
		}
		if !allows(p, src, authz.AppMove) {
			return serviceErr(KindForbidden, "forbidden: this needs the %s permission", authz.AppMove)
		}
		dstOrg, err := s.moveTarget(ctx, tx, a, req.To)
		if err != nil {
			return err
		}
		if dstOrg.ID != early.ID {
			return serviceErrCode(KindConflict, CodeRetry, "organisation %s changed while the move was being prepared; run it again", dstOrg.Slug)
		}
		dst := dstOrg.ID
		srcOrg, err := tx.Org(ctx, src)
		if err != nil {
			return err
		}
		from, to := s.systemScope(src).In(tx), s.systemScope(dst).In(tx)
		if dst == src {
			// A move runs in the organisation the app is in. Named as its
			// own target, it is either already there or the caller
			// switched to the target first: say which, and what to do.
			id, err := readAppID(ctx, from, app)
			if err != nil {
				return err
			}
			if id == "" {
				return serviceErr(KindInvalid, "%s", moveFromElsewhere(app, srcOrg.Slug))
			}
			return serviceErr(KindInvalid, "app %q is already in organisation %s", app, dstOrg.Slug)
		}

		// 2. The name.
		if taken, err := readAppID(ctx, to, name); err != nil {
			return err
		} else if taken != "" {
			return serviceErr(KindConflict, "app %q already exists in organisation %s", name, dstOrg.Slug)
		}

		// 3. The app.
		id, err := readAppID(ctx, from, app)
		if err != nil {
			return err
		}
		if id == "" {
			// Not found, as an unknown app is, with what to do: the
			// text is the same whether the app is anywhere else or not.
			return serviceErr(KindNotFound, "app %q not found: %s", app, moveFromElsewhere(app, srcOrg.Slug))
		}
		if err := s.refuseChanging(ctx, from, app, id); err != nil {
			return err
		}
		// Routes reach the box's own host: the app stays in the box's
		// organisation (hostroutes.go). A spec that can't be read is refused
		// at the hosts below.
		if raw, _, err := from.LatestSpec(ctx, app); err == nil {
			// An override that can't be read may hold a tailnet entry: the
			// move is refused for it below, whatever it holds (fail closed:
			// TestMoveRefusesAnUnreadOverrideOutOfTheDefaultOrg).
			if sp, err := listsAside(effectiveSpec(ctx, from, app, raw)); err == nil {
				if msg := routesStayRefusal(app, sp); msg != "" {
					return serviceErr(KindConflict, "%s", msg)
				}
				if sp.UsesTailnet() {
					return serviceErr(KindConflict, "%s", tailnetStaysRefusal(app))
				}
			}
		} else if !errors.Is(err, store.ErrNotFound) && !unreadable(err) {
			return err
		}
		if b, err := from.AppBusy(ctx, app, staleBefore); err != nil {
			return err
		} else if err := inFlightRefusal(app, "move", b); err != nil {
			return err
		}
		data, err := from.AppData(ctx, app)
		if err != nil {
			return err
		}
		if data.Org != src {
			return serviceErr(KindConflict, "app %q was moved into this organisation already; an app moves at most once in this release", app)
		}
		if unrecorded, err := unrecordedNames(ctx, from, app); err != nil {
			return err
		} else if len(unrecorded) > 0 {
			return unrecordedRefusal(app, "moved", unrecorded)
		}
		if u, err := s.appNotChecked(ctx, from, store.App{ID: id, OrgID: src, Name: app}); err != nil {
			return err
		} else if u {
			return uncheckedRefusal(app, "move")
		}
		nodes, err := tx.AllNodes(ctx)
		if err != nil {
			return err
		}
		nodeNames := map[string]string{}
		for _, n := range nodes {
			nodeNames[n.ID] = n.Name
		}
		frags, err := appFrags(ctx, from, app)
		if err != nil {
			return err
		}
		if err := sharedOnNode(ctx, tx, from, app, frags, nodeNames); err != nil {
			return err
		}

		// 4. Nodes.
		if out.GrantNodes, err = s.moveGrants(ctx, tx, a, frags, nodeNames, dstOrg, now); err != nil {
			return err
		}
		if err := fault("grant"); err != nil {
			return err
		}

		// What the source keeps of the app's history, read before it moves.
		legacy, err := s.legacySealEntries(ctx, from, id)
		if err != nil {
			return err
		}
		// The env no person has seen goes with it (carryEnvSeen).
		envState, err := s.readEnvSeenOf(ctx, from, app, id)
		if err != nil {
			return err
		}
		if out.PreMoveSnapshots, err = preMoveSnapshots(ctx, from, app); err != nil {
			return err
		}

		// 5. The source's access to the app.
		if out.Dropped, err = s.moveDrops(ctx, tx, from, a, app, id, srcOrg, now); err != nil {
			return err
		}
		if err := fault("drops"); err != nil {
			return err
		}

		// 6. The rows and the secrets.
		if err := unreadAccessRefusal(ctx, from, app, "moved"); err != nil {
			return err
		}
		moved, err := store.RehomeApp(ctx, from, to, app, name, staleBefore, s.vault)
		switch {
		case errors.Is(err, store.ErrAppExists):
			return serviceErr(KindConflict, "app %q already exists in organisation %s", name, dstOrg.Slug)
		case errors.Is(err, store.ErrDataNameTaken):
			return serviceErr(KindConflict, "organisation %s already has an app whose data is named %q, so this app cannot be moved there", dstOrg.Slug, data.Name)
		case errors.Is(err, store.ErrRequestInFlight):
			return inFlightRefusal(app, "move", store.Busy{BackupRequests: 1})
		case err != nil:
			return err
		}
		if moved.AppID != id {
			return fmt.Errorf("move %s: the app moved was not the one read", app)
		}
		out.Secrets = moved.Secrets
		if err := fault("rows"); err != nil {
			return err
		}
		if err := fault("secrets"); err != nil {
			return err
		}
		if err := s.moveReaderPasswords(ctx, from, to, data, a.Name); err != nil {
			return err
		}
		if err := fault("readers"); err != nil {
			return err
		}

		// 7. Hosts.
		raw, _, err := to.LatestSpec(ctx, name)
		if errors.Is(err, store.ErrNotFound) {
			return serviceErr(KindConflict, "app %q was never deployed, so it cannot be moved: set its secrets in organisation %s instead", app, dstOrg.Slug)
		}
		if err != nil {
			return err
		}
		sp, err := listsAside(effectiveSpec(ctx, to, name, raw))
		if err != nil {
			return serviceErr(KindConflict, "app %q has a spec or override that no longer applies, so it cannot be moved; deploy it first", app)
		}
		if out.Hosts, err = s.moveHosts(ctx, tx, a, from, domains(sp), srcOrg, dstOrg, def, defSnap, now); err != nil {
			return err
		}
		if err := fault("hosts"); err != nil {
			return err
		}

		// 8. The target's boundaries.
		frags, err = appFrags(ctx, to, name)
		if err != nil {
			return err
		}
		if msg, err := s.checkBoundaries(ctx, tx, dst, name, sp, frags); err != nil {
			return err
		} else if msg != "" {
			return serviceErr(KindConflict, "%s", msg)
		}
		// The app comes to the target with its fragments: within the
		// target's share of each node.
		if msg, err := s.shareBoundary(ctx, tx, dst, name, frags, true); err != nil {
			return err
		} else if msg != "" {
			return serviceErr(KindConflict, "%s", msg)
		}
		if err := fault("boundaries"); err != nil {
			return err
		}

		// 9. The registry.
		if err := moveRegistry(srcSnap, dstSnap, frags, dstOrg.Slug); err != nil {
			return err
		}

		// 10. Backups, and the settings the next deploy needs.
		if out.Warnings, err = s.moveBackups(ctx, to, sp, srcSnap, dstSnap, srcOrg.Slug, dstOrg.Slug); err != nil {
			return err
		}
		out.Warnings = append(moveSettingsWarnings(srcSnap, dstSnap, srcOrg.Slug, dstOrg.Slug), out.Warnings...)
		// The target's apps that had the name: their projects deploy here.
		if fs, err := s.renamedIn(ctx, to, tx, name); err != nil {
			return err
		} else if len(fs) > 0 {
			out.Warnings = append(out.Warnings, fmt.Sprintf("%q was another app's name in %s before: %s. A project that still has that name will deploy to this app once it is moved",
				name, dstOrg.Slug, formerList(fs)))
		}

		// 11. Its specs, fragments, legacy entries and state.
		if name != app {
			if err := to.RewriteSpecs(ctx, name, func(raw []byte) ([]byte, error) { return spec.SetName(raw, name) }); err != nil {
				// SetName's cause may quote the spec: it is left out.
				return serviceErr(KindConflict, "app %q has a stored spec whose name: cannot be rewritten in place, so it cannot be moved as %s", app, name)
			}
		}
		if err := fault("spec"); err != nil {
			return err
		}
		if err := relabelFragments(ctx, to, name, dst, name); err != nil {
			return err
		}
		if err := s.carryLegacySealEntries(ctx, to, name, legacy); err != nil {
			return err
		}
		if err := s.carryEnvSeen(ctx, to, name, envState); err != nil {
			return err
		}
		if err := fault("fragments"); err != nil {
			return err
		}
		if err := to.SetAppState(ctx, name, store.AppMoving, now); err != nil {
			return err
		}
		if err := fault("state"); err != nil {
			return err
		}

		out.App, out.To, out.Name = app, dstOrg.Slug, name
		if out.Digest, err = planDigest(&out, id, src, dst); err != nil {
			return err
		}
		if plan {
			return errMovePlanned
		}
		if req.Plan != out.Digest {
			return serviceErrCode(KindConflict, CodePlanChanged, "%s", movePlanChanged)
		}

		// 12. The move commits: the target's local backup password (the
		// plan warned of it), so the settle composes the app's local
		// backups there, and the app.move entries.
		if _, err := s.backupTargetsIn(ctx, to, dstSnap, true); err != nil {
			return err
		}
		if err := s.auditMove(ctx, tx, to, a, &out, id, srcOrg, dstOrg); err != nil {
			return err
		}
		if err := fault("audit"); err != nil {
			return err
		}
		done = moveIDs{id: id, src: src, dst: dst}
		return nil
	})
	if plan && errors.Is(err, errMovePlanned) {
		return out, moveIDs{}, nil
	}
	if held := new(moveHeldError); errors.As(err, &held) {
		// Refused for the target's key approval, which another person may
		// have to give: both organisations read it, the plan's refusal too.
		s.auditMoveRefused(ctx, a, app, src, early, held)
	}
	if err != nil {
		var se *ServiceError
		if errors.As(err, &se) {
			return MovePlan{}, moveIDs{}, err
		}
		return MovePlan{}, moveIDs{}, fmt.Errorf("api: move %s: %w", app, err)
	}
	return out, done, nil
}

// auditMove writes a move's app.move entries through tx: in the source
// (the app's old name, no app id: the app is no longer the source's; where
// it went, as what, the access dropped and the warnings), in the target
// through to (its new name and id; where it came from and the warnings)
// and in the platform log (the app's id and both organisations). Names and
// ids only: the secrets that followed the app are named in the plan, and
// no value is.
func (s *Service) auditMove(ctx context.Context, tx *store.Store, to *store.Scoped, a Actor, p *MovePlan, id string, src, dst store.Org) error {
	l := s.log.In(tx)
	if _, err := l.Append(ctx, audit.Entry{OrgID: src.ID, Actor: a.Name, Action: appMoveAction, Target: p.App,
		Data: map[string]any{"to": dst.Slug, "name": p.Name, "dropped": nonNil(p.Dropped), "warnings": nonNil(p.Warnings)}}); err != nil {
		return err
	}
	if _, err := s.log.With(to).Append(ctx, audit.Entry{OrgID: dst.ID, Actor: a.Name, Action: appMoveAction, Target: p.Name, App: p.Name,
		Data: map[string]any{"from": src.Slug, "from_name": p.App, "warnings": nonNil(p.Warnings)}}); err != nil {
		return err
	}
	_, err := l.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: appMoveAction, Target: p.Name,
		Data: map[string]any{"app_id": id, "from": src.Slug, "to": dst.Slug}})
	return err
}

// moveFromElsewhere says that app is not in org, the organisation the
// caller is signed in to, and what to do: a move starts from the
// organisation the app is in. It names no other organisation.
func moveFromElsewhere(app, org string) string {
	return fmt.Sprintf("%s is not in organisation %s, the one you are signed in to: "+
		"switch to the organisation the app is in (sheerglass org use <org>), then move it", app, org)
}

// moveTarget is the organisation slug a's move goes to, read through st:
// one of a's account's organisations (else, whether or not it exists,
// `organisation "<slug>" not found`), where the account's bindings,
// narrowed by a's limits, hold app.move at organisation scope (else 403).
// An actor of no account (the legacy owner, an integration token) belongs
// to no other organisation.
func (s *Service) moveTarget(ctx context.Context, st *store.Store, a Actor, slug string) (store.Org, error) {
	notFound := serviceErr(KindNotFound, "organisation %q not found", typedName(slug))
	if a.Account == "" || slug == "" {
		return store.Org{}, notFound
	}
	o, err := st.OrgBySlug(ctx, slug)
	if errors.Is(err, store.ErrNotFound) {
		return store.Org{}, notFound
	}
	if err != nil {
		return store.Org{}, err
	}
	ms, err := st.Memberships(ctx, a.Account)
	if err != nil {
		return store.Org{}, err
	}
	if !slices.ContainsFunc(ms, func(m store.Member) bool { return m.OrgID == o.ID }) {
		return store.Org{}, notFound
	}
	p, err := loadAccessIn(ctx, st, o.ID, a.Account, a.Access.Limits...)
	if errors.Is(err, errNotMember) {
		return store.Org{}, notFound
	}
	if err != nil {
		return store.Org{}, err
	}
	p.Agent, p.Integration = a.Access.Agent, a.Access.Integration
	if !allows(p, o.ID, authz.AppMove) {
		return store.Org{}, serviceErr(KindForbidden, moveRefusalTargetOwner, o.Slug)
	}
	return o, nil
}

// sharedOnNode refuses (F3) to move app (read through from, its
// organisation's handle; frags its fragments by node) while an object name
// of its fragments is one another app of the organisation's fragment on
// the same node uses: within one organisation compose lets a duplicate it
// already holds stand (Ruling F-4), but across two it refuses the node,
// which would then never compose again.
func sharedOnNode(ctx context.Context, st *store.Store, from *store.Scoped, app string, frags map[string]*model.Assignment, nodeNames map[string]string) error {
	for _, nodeID := range slices.Sorted(maps.Keys(frags)) {
		rows, err := carriedNodeFragments(ctx, st, from, nodeID)
		if err != nil {
			return err
		}
		used := map[string]bool{}
		for _, r := range rows {
			if r.app == app {
				continue
			}
			if r.damaged != nil {
				return fmt.Errorf("fragment %s on %s: %w", r.app, nodeID, r.damaged)
			}
			var f model.Assignment
			if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
				return fmt.Errorf("fragment %s on %s: %w", r.app, nodeID, err)
			}
			objectNames(&f, func(kind, name string) { used[kind+" "+name] = true })
		}
		var shared []string
		objectNames(frags[nodeID], func(kind, name string) {
			if used[kind+" "+name] {
				shared = append(shared, kind+" "+name)
			}
		})
		if len(shared) > 0 {
			slices.Sort(shared)
			kind, name, _ := strings.Cut(shared[0], " ")
			return serviceErr(KindConflict, "app %q shares the Docker %s name %s with another app of this organisation on node %s; it cannot be moved until one of them is deployed under another name",
				app, kind, name, nodeNames[nodeID])
		}
	}
	return nil
}

// moveGrants grants dst every node of frags (an app's fragments, by node)
// not granted to it yet, with GrantNode's checks and texts, read and
// written through tx, and audits each node.grant with move: true. It
// refuses while dst's approval of a node's key is awaited (moveKeyHeld). It
// returns the nodes granted, by name.
func (s *Service) moveGrants(ctx context.Context, tx *store.Store, a Actor, frags map[string]*model.Assignment, nodeNames map[string]string, dst store.Org, now time.Time) ([]string, error) {
	ids := slices.SortedFunc(maps.Keys(frags), func(x, y string) int { return strings.Compare(nodeNames[x], nodeNames[y]) })
	var granted []string
	for _, nodeID := range ids {
		node := nodeNames[nodeID]
		ok, err := s.grantNodeIn(ctx, tx, a, nodeID, node, dst, now, map[string]any{"move": true}, true)
		if err != nil {
			return nil, err
		}
		if err := moveKeyHeld(ctx, tx, nodeID, node, dst, ok); err != nil {
			return nil, err
		}
		if ok {
			granted = append(granted, node)
		}
	}
	return granted, nil
}

// moveKeyHeld refuses a move onto node (nodeID) while dst's approval of its
// key is awaited (read through tx, after the move's grant): dst's own grant
// was held, or the node re-registered with a key that an organisation granted
// it has not approved, a hold the move's new grant (granted) inherited. The
// move takes no consent for the key: an approval names the key it approves
// (ApproveNodeKey), and a move's plan shows none. The way out is the
// approval, then the move again.
func moveKeyHeld(ctx context.Context, tx *store.Store, nodeID, node string, dst store.Org, granted bool) error {
	holds, err := tx.NodeKeyHolds(ctx, nodeID)
	if err != nil {
		return err
	}
	h, ok := holds[dst.ID]
	if !ok {
		return nil
	}
	held := &moveHeldError{node: node, key: h}
	if granted {
		held.se = serviceErr(KindConflict, "node %s re-registered with the key %s, which not every organisation granted it has approved: "+
			"nothing is sealed to it until each has (`sheerglass nodes approve-key %s %s`, by an owner of each), and no app moves onto it meanwhile; "+
			"plan the move again then", node, h, node, h)
		return held
	}
	held.se = serviceErr(KindConflict, "node %s awaits the approval of its key %s by organisation %s: no app of %s is placed on it, nor moved onto it, "+
		"until an owner of %s approves it with `sheerglass nodes approve-key %s %s` (in %s); plan the move again then",
		node, h, dst.Slug, dst.Slug, dst.Slug, node, h, dst.Slug)
	return held
}

// moveHeldError is moveKeyHeld's refusal: a conflict (se) for node's key
// (key) awaiting an approval.
type moveHeldError struct {
	se        error
	node, key string
}

func (e *moveHeldError) Error() string { return e.se.Error() }
func (e *moveHeldError) Unwrap() error { return e.se }

// auditMoveRefused writes app.move_refused, a move of app from src to dst
// refused for held (its plan or the move itself), in both organisations'
// logs. Names, ids and the refusal only. A failure to write is logged: the
// refusal stands either way.
func (s *Service) auditMoveRefused(ctx context.Context, a Actor, app, src string, dst store.Org, held *moveHeldError) {
	srcOrg, err := s.st.Org(ctx, src)
	if err != nil {
		LogInternal("api", fmt.Errorf("move %s: audit its refusal: %w", app, err))
		return
	}
	for _, e := range []audit.Entry{
		{OrgID: src, Actor: a.Name, Action: "app.move_refused", Target: app,
			Data: map[string]any{"app": app, "to": dst.Slug, "node": held.node, "key_id": held.key, "reason": held.se.Error()}},
		{OrgID: dst.ID, Actor: a.Name, Action: "app.move_refused", Target: app,
			Data: map[string]any{"app": app, "from": srcOrg.Slug, "node": held.node, "key_id": held.key, "reason": held.se.Error()}},
	} {
		if _, err := s.log.Append(ctx, e); err != nil {
			LogInternal("api", fmt.Errorf("move %s: audit its refusal: %w", app, err))
		}
	}
}

// preMoveSnapshots counts app's successful backups (read through from) in
// its organisation's own repositories: the snapshots a move leaves there.
func preMoveSnapshots(ctx context.Context, from *store.Scoped, app string) (int, error) {
	var n int
	err := from.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_runs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
		AND app=@app AND kind=@kind AND ok=1 AND (repo_org='' OR repo_org=org_id)`,
		sql.Named("app", app), sql.Named("kind", backup.KindBackup)).Scan(&n)
	return n, err
}

// moveDrops drops the access src (from, bound to tx) holds on app (id),
// before its rows move (dropAccess). It returns what went, as the plan's
// sorted lines.
func (s *Service) moveDrops(ctx context.Context, tx *store.Store, from *store.Scoped, a Actor, app, id string, src store.Org, now time.Time) ([]string, error) {
	d, err := from.AppAccess(ctx, id)
	if err != nil {
		return nil, err
	}
	lines, err := s.accessLines(ctx, tx, from, app, src.Slug, d, func(n string) string { return n })
	if err != nil {
		return nil, err
	}
	if d.Holds > 0 {
		lines = append(lines, fmt.Sprintf("%d approvals expired", d.Holds))
		slices.Sort(lines)
	}
	return lines, s.dropAccess(ctx, tx, from, a, app, id, now, "move")
}

// dropAccess drops the access sc's organisation holds on its app app (id),
// which moves away or is removed (why, the key its audit data says it
// with): the bindings on it, every token, agent grant, invite and code
// limited to it, its holds (DropAppAccess); then removes each member left
// with no binding through removeMember (member.remove). sc is bound to tx.
func (s *Service) dropAccess(ctx context.Context, tx *store.Store, sc *store.Scoped, a Actor, app, id string, now time.Time, why string) error {
	d, err := sc.DropAppAccess(ctx, id, now)
	if err != nil {
		return err
	}
	for _, o := range d.Orphans {
		acc, err := tx.Account(ctx, o)
		if err != nil {
			return fmt.Errorf("account %s: %w", o, err)
		}
		if _, err := s.removeMember(ctx, tx, sc, a, acc.Name, "member.remove", map[string]any{why: true, "app": app}); err != nil {
			return err
		}
	}
	return nil
}

// accessLines says what dropAccess drops for app (d, read before it does),
// in the organisation slug: sorted lines, the approvals aside. A token, a
// grant or an invite that serves other apps too is named with them, as they
// lose it as well.
func (s *Service) accessLines(ctx context.Context, tx *store.Store, sc *store.Scoped, app, slug string, d store.Dropped, name func(string) string) ([]string, error) {
	grants, err := sc.Grants(ctx, "")
	if err != nil {
		return nil, err
	}
	clientOf := map[string]string{}
	for _, g := range grants {
		clientOf[g.ID] = g.ClientID
	}
	appName, err := appNames(ctx, sc)
	if err != nil {
		return nil, err
	}
	also := func(key string) string {
		var others []string
		for _, id := range d.Also[key] {
			if n := appName[id]; n != "" { // not an app that is gone
				others = append(others, name(n))
			}
		}
		if len(others) == 0 {
			return ""
		}
		slices.Sort(others)
		return " (also serves " + joinAnd(others) + ")"
	}
	accountName := func(id string) (string, error) {
		acc, err := tx.Account(ctx, id)
		if err != nil {
			return "", fmt.Errorf("account %s: %w", id, err)
		}
		return acc.Name, nil
	}
	more, lines := []string{}, []string{} // more: what other apps lose too
	add := func(line, key string) {
		if serves := also(key); serves != "" {
			more = append(more, line+serves)
		} else {
			lines = append(lines, line)
		}
	}
	for _, b := range d.Bindings {
		n, err := accountName(b.Account)
		if err != nil {
			return nil, err
		}
		lines = append(lines, fmt.Sprintf("%s: %s on %s", name(n), name(b.Role), name(app)))
	}
	for _, o := range d.Orphans {
		n, err := accountName(o)
		if err != nil {
			return nil, err
		}
		lines = append(lines, fmt.Sprintf("%s: removed from %s", name(n), name(slug)))
	}
	for tid, tname := range d.Tokens {
		if tname == "" {
			tname = tid
		}
		add("token "+name(tname), tid)
	}
	for _, t := range d.GrantTokens {
		lines = append(lines, "agent token "+name(t))
	}
	for _, g := range d.Grants {
		client := clientOf[g]
		c, err := tx.OAuthClient(ctx, client)
		switch {
		case err == nil && c.Name != "":
			client = c.Name
		case err != nil && !errors.Is(err, store.ErrNotFound):
			return nil, err
		}
		add("agent grant "+name(client), g)
	}
	for _, i := range d.Invites {
		add("invite "+name(i), i)
	}
	slices.Sort(more)
	slices.Sort(lines)
	return slices.Concat(more, lines), nil
}

// hostServers maps each host the apps of sc (a handle on every app of an
// organisation) serve, by their effective specs, to those apps, sorted. An
// app whose effective spec cannot be computed is an error (fail closed).
func hostServers(ctx context.Context, sc *store.Scoped) (map[string][]string, error) {
	apps, err := specApps(ctx, sc)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, app := range apps {
		raw, _, err := sc.LatestSpec(ctx, app)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		a, err := listsAside(effectiveSpec(ctx, sc, app, raw))
		if err != nil {
			return nil, &appSpecError{app: app, err: err}
		}
		for _, h := range domains(a) {
			h = hostname.Canonical(h)
			if !slices.Contains(out[h], app) {
				out[h] = append(out[h], app)
			}
		}
	}
	for h := range out {
		slices.Sort(out[h])
	}
	return out, nil
}

// moveHosts makes the host assignments the app's hosts need to be served
// by dst, read and written through tx, and returns them by host. from is
// the source's handle (the app no longer among its apps): a host another
// app of the source serves is refused. With held the assignment covering
// a host (HostHolder):
//   - held by dst: nothing;
//   - held by the source, a subtree: refused (the move would split it);
//   - held by the source exactly: reassigned to dst, or unassigned when
//     dst is the default organisation (whose zones must hold the host);
//   - held by a third organisation: refused;
//   - held by none, out of the default organisation: assigned to dst, with
//     AssignHost's checks (Cloudflare on in the default organisation, a
//     managed zone holds the host, the host is not a zone, nor the public
//     entry's hostname).
//
// Each write is audited host.assign or host.unassign, with move: true.
func (s *Service) moveHosts(ctx context.Context, tx *store.Store, a Actor, from *store.Scoped, hosts []string, src, dst store.Org, def string,
	defSnap *settings.Snapshot, now time.Time) ([]HostChange, error) {
	canon := make([]string, 0, len(hosts))
	for _, h := range hosts {
		canon = append(canon, hostname.Canonical(h))
	}
	hosts = slices.Compact(slices.Sorted(slices.Values(canon)))
	if len(hosts) == 0 {
		return []HostChange{}, nil
	}
	served, err := hostServers(ctx, from)
	if err != nil {
		return nil, serviceErr(KindUnavailable, "cannot tell whether another app of this organisation serves the app's domains (%v); fix that app's spec or overrides first", err)
	}
	move := map[string]any{"move": true}
	changes := []HostChange{}
	for _, h := range hosts {
		if others := served[h]; len(others) > 0 {
			return nil, serviceErr(KindConflict, "domain %s is also served by app %s of this organisation; change its domain first", h, others[0])
		}
		held, ok, err := tx.HostHolder(ctx, h)
		if err != nil {
			return nil, err
		}
		switch {
		case ok && held.Org == dst.ID:
			continue
		case ok && held.Org == src.ID && held.Subtree:
			return nil, serviceErr(KindConflict, "domain %s is under %s assigned to %s as a whole; an operator changes that assignment first (sheerglass platform hosts)",
				h, held.Host, src.Slug)
		case ok && held.Org == src.ID:
			if dst.ID == def {
				if _, inZone := zoneFor(defSnap.Cloudflare.Zones, h); !inZone {
					return nil, serviceErr(KindConflict, "domain %s is in no zone the default organisation manages, so the app cannot move there with it", h)
				}
			}
			if err := tx.DeleteHostAssignment(ctx, h); err != nil {
				return nil, err
			}
			if err := s.auditHost(ctx, tx, a, "host.unassign", held, src, move); err != nil {
				return nil, err
			}
			if dst.ID == def {
				changes = append(changes, HostChange{Host: h, Action: HostUnassign})
				continue
			}
			if err := s.moveAssign(ctx, tx, a, h, dst, now, move); err != nil {
				return nil, err
			}
			changes = append(changes, HostChange{Host: h, Action: HostReassign})
		case ok:
			return nil, serviceErr(KindConflict, "domain %s is assigned to another organisation", h)
		case src.ID == def:
			if msg := assignable(s.cloudflare(def, defSnap) != nil, defSnap, h); msg != "" {
				return nil, serviceErr(KindConflict, "%s", msg)
			}
			if err := s.moveAssign(ctx, tx, a, h, dst, now, move); err != nil {
				return nil, err
			}
			changes = append(changes, HostChange{Host: h, Action: HostAssign})
		}
		// Held by none, out of an organisation other than the default:
		// the target's boundaries (checkBoundaries) decide.
	}
	return changes, nil
}

// assignable is why host h cannot be assigned out of the default
// organisation (cfOn: its Cloudflare is on; snap its settings), as
// AssignHost refuses it; "" when it can.
func assignable(cfOn bool, snap *settings.Snapshot, h string) string {
	switch {
	case !cfOn:
		return fmt.Sprintf("domain %s cannot be assigned: Cloudflare is off on this box (the default organisation's cloudflare.enabled), and a host is assigned only in a zone the box manages", h)
	case !inSomeZone(snap, h):
		return fmt.Sprintf("domain %s is in no zone the box manages (the default organisation's cloudflare.zones), so it cannot be assigned", h)
	}
	for _, z := range snap.Cloudflare.Zones {
		if hostname.Canonical(z.Name) == h {
			return fmt.Sprintf("domain %s is a zone the box manages, not a host in it, so it cannot be assigned", h)
		}
	}
	if pub := hostname.Canonical(snap.Public.Hostname); pub != "" && pub == h {
		return fmt.Sprintf("domain %s is the public entry's hostname (public.hostname): the box serves it", h)
	}
	return ""
}

// inSomeZone reports whether a zone of snap's Cloudflare settings holds h.
func inSomeZone(snap *settings.Snapshot, h string) bool {
	_, ok := zoneFor(snap.Cloudflare.Zones, h)
	return ok
}

// moveAssign assigns host h (exactly) to o, through tx, and audits it with
// extra.
func (s *Service) moveAssign(ctx context.Context, tx *store.Store, a Actor, h string, o store.Org, now time.Time, extra map[string]any) error {
	want := store.HostAssignment{Host: h, Org: o.ID, CreatedAt: now, CreatedBy: a.Name}
	if err := tx.PutHostAssignment(ctx, want); err != nil {
		if errors.Is(err, store.ErrHostHeld) {
			return serviceErr(KindConflict, "domain %s is assigned to another organisation", h)
		}
		return err
	}
	return s.auditHost(ctx, tx, a, "host.assign", want, o, extra)
}

// moveRegistry refuses a move whose app's images (in frags) come from the
// registry host the source pulls from with its own login, when the target
// has no login for that host.
func moveRegistry(srcSnap, dstSnap *settings.Snapshot, frags map[string]*model.Assignment, slug string) error {
	if !srcSnap.RegistryTokenSet || srcSnap.Registry == "" {
		return nil
	}
	host, err := sgregistry.Host(srcSnap.Registry)
	if err != nil {
		return nil
	}
	uses := false
	for _, f := range frags {
		for _, c := range f.Containers {
			if h, err := sgregistry.Host(c.Image); err == nil && h == host {
				uses = true
			}
		}
	}
	if !uses {
		return nil
	}
	if dstSnap.RegistryTokenSet && dstSnap.Registry != "" {
		if h, err := sgregistry.Host(dstSnap.Registry); err == nil && h == host {
			return nil
		}
	}
	return serviceErr(KindConflict, "the app's images come from %s, and %s has no pull login for it: set registry, registry.username and registry.pull_token there first", host, slug)
}

// moveSettingsWarnings say which settings a deploy needs the target (dstSnap,
// called dstSlug) lacks: the app's next deploy there would be refused, or
// could pull nothing from a private registry. The move goes through: they are
// set there afterwards.
func moveSettingsWarnings(srcSnap, dstSnap *settings.Snapshot, srcSlug, dstSlug string) []string {
	var out []string
	for _, k := range []struct{ key, value string }{{"domain", dstSnap.Domain}, {"registry", dstSnap.Registry}} {
		if k.value == "" {
			out = append(out, fmt.Sprintf("%s has no %s set: the app's next deploy there is refused until %s is set in %s", dstSlug, k.key, k.key, dstSlug))
		}
	}
	if srcSnap.RegistryTokenSet && !dstSnap.RegistryTokenSet {
		out = append(out, fmt.Sprintf("%s has no registry pull token, which %s has: an image from a private registry won't be pulled there until registry.pull_token is set in %s", dstSlug, srcSlug, dstSlug))
	}
	return out
}

// moveBackups refuses a move whose spec (sp) names an off-box target the
// target organisation (to, its handle; dstSnap its settings) has no target
// or password for, and returns the move's warnings about backups.
func (s *Service) moveBackups(ctx context.Context, to *store.Scoped, sp *spec.App, srcSnap, dstSnap *settings.Snapshot, srcSlug, dstSlug string) ([]string, error) {
	targets, err := s.backupTargetsIn(ctx, to, dstSnap, false)
	if err != nil {
		return nil, err
	}
	var warnings []string
	for _, rn := range slices.Sorted(maps.Keys(sp.Resources)) {
		b := sp.Resources[rn].Backup
		if b == nil || b.Off || b.Offbox == "" {
			continue
		}
		t, ok := targetConf(dstSnap, b.Offbox)
		if _, hasPassword := targets[b.Offbox]; !ok || !t.Offbox || !hasPassword {
			return nil, serviceErr(KindConflict, "resource %s is backed up to %s, which %s has no target or password for: set backup.targets and its password there first (sheerglass backup secret set)",
				rn, b.Offbox, dstSlug)
		}
	}
	if _, ok := targets[backup.LocalTarget]; !ok {
		warnings = append(warnings, fmt.Sprintf("a local backup password will be made in %s", dstSlug))
	}
	if _, ok := targets[defaultOffbox]; srcSnap.Backup.OffboxDefault != "" && !ok {
		for _, rn := range slices.Sorted(maps.Keys(sp.Resources)) {
			if b := sp.Resources[rn].Backup; b == nil || !b.Off && b.Offbox == "" {
				warnings = append(warnings, fmt.Sprintf("resource %s will be backed up only to %s's local repository until backup.offbox_default is set there", rn, dstSlug))
			}
		}
	}
	return append(warnings, fmt.Sprintf(movePreMoveWarning, srcSlug)), nil
}

// planDigest is "sha256:" over the canonical JSON of p's fields but its
// digest, its lists never null, and the ids of the app (appID) and of the
// source and target organisations: an app or organisation made again
// under the same name is another plan. Ids, never a secret.
func planDigest(p *MovePlan, appID, srcID, dstID string) (string, error) {
	p.GrantNodes, p.Dropped, p.Secrets, p.Warnings = nonNil(p.GrantNodes), nonNil(p.Dropped), nonNil(p.Secrets), nonNil(p.Warnings)
	if p.Hosts == nil {
		p.Hosts = []HostChange{}
	}
	c := *p
	c.Digest = ""
	b, err := json.Marshal(struct {
		Plan              MovePlan `json:"plan"`
		App, Source, Dest string
	}{c, appID, srcID, dstID})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// moveReaderPasswords moves the passwords of the read-only roles of the
// app whose data identity is data, SheerGlass's own in the vault's
// pseudo-app (store.DBReaderApp), from from's organisation to to's, in the
// move's transaction (both handles are bound to it and reach every app):
// each is re-encrypted for the target, and none is left behind. The roles
// keep their names, the data identity's, and so their passwords.
func (s *Service) moveReaderPasswords(ctx context.Context, from, to *store.Scoped, data store.DataIdentity, actor string) error {
	ms, err := s.vault.List(ctx, from, store.DBReaderApp)
	if err != nil {
		return err
	}
	prefix := store.DBReaderSecretPrefix(data)
	for _, m := range ms {
		if !strings.HasPrefix(m.Name, prefix) {
			continue
		}
		v, err := s.vault.Resolve(ctx, from, store.DBReaderApp, m.Name)
		if err != nil {
			return err
		}
		if err := s.vault.Set(ctx, to, store.DBReaderApp, m.Name, v, actor); err != nil {
			return err
		}
		if _, err := s.vault.Delete(ctx, from, store.DBReaderApp, m.Name, actor); err != nil {
			return err
		}
	}
	return nil
}
