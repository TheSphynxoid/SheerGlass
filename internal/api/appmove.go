package api

import (
	"context"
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
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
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
			if e.AppID == "" {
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
	if err := checkApp(app); err != nil {
		return RenameResult{}, err
	}
	to := req.Name
	if err := checkApp(to); err != nil {
		return RenameResult{}, err
	}
	if to == app {
		return RenameResult{}, serviceErr(KindInvalid, "app %q is already called %s", app, to)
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
		res = RenameResult{From: app, To: to, Secrets: len(secrets), State: store.AppRenaming}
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
	if err := s.settleApp(ctx, org, to); err != nil {
		// The rename stands; the settling pass composes the nodes and
		// clears the state. The cause names apps and nodes only.
		log.Printf("rename %s to %s: settle: %v (the settling pass retries)", app, to, err)
		return res, nil
	}
	res.State = store.AppStateNone
	return res, nil
}
