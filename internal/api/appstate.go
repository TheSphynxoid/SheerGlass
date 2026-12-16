package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An app being renamed or moved (apps.state set) is held: the rename or
// move sets the state in the transaction that changes its records, and
// every piece of node work on the app (a deploy, a redeploy, a domain
// change, a run, a scheduled job, an import, an on-demand backup or check,
// a volume copy, the prefix rename) reads it inside its own transaction
// and is refused with busyRefusal. The state is cleared once the app's
// nodes and the ingress node are composed again (settleApp): by the method
// that set it, or, when that compose failed or the server died first, by
// SettleApps, which sheerglassd runs at start and every minute.

// errAppChanging is the error of node work held or overtaken by a rename
// or move (busyRefusal, sameApp): a *ServiceError that the scheduler tells
// apart from a run that cannot start, so a job of an app being renamed or
// moved waits for its next tick rather than being recorded as failed.
type errAppChanging struct{ se *ServiceError }

func (e *errAppChanging) Error() string { return e.se.Error() }
func (e *errAppChanging) Unwrap() error { return e.se }

// stateDoing is how a refusal says what is being done to an app in state.
func stateDoing(state string) string {
	if state == store.AppMoving {
		return "being moved"
	}
	return "being renamed"
}

// busyRefusal is the refusal of node work on app while it is in state
// (store.AppRenaming or store.AppMoving).
func busyRefusal(app, state string) error {
	return &errAppChanging{&ServiceError{Kind: KindConflict,
		Message: fmt.Sprintf("app %q is %s; try again once it settles (sheerglass app %s)", app, stateDoing(state), app)}}
}

// inFlightRefusal is the refusal of a rename or move (verb "rename" or
// "move") of app while b has work in flight on it; nil when it has none.
// Work queued or running is named first; a pending prefix rename alone has
// its own text.
func inFlightRefusal(app, verb string, b store.Busy) error {
	var what []string
	for _, w := range []struct {
		n    int
		text string
	}{{b.Deployments, "a deployment"}, {b.Runs, "a run"}, {b.Imports, "an import"}, {b.BackupRequests, "a backup request"}} {
		if w.n > 0 {
			what = append(what, w.text)
		}
	}
	switch {
	case len(what) > 0:
		return serviceErr(KindConflict, "app %q has %s in progress; wait for it to finish, then %s it", app, strings.Join(what, ", "), verb)
	case b.PrefixRename:
		return serviceErr(KindConflict, "app %q has containers being renamed to the organisation's prefix; try again once sheerglass ps --app %s shows none pending", app, app)
	}
	return nil
}

// readAppID is the id of sc's app app, "" when there is none (or it is
// outside sc's apps). Node work reads it first, before any other read of
// the app, then runs heldHook(heldRead), and hands it to refuseChanging
// (or sameApp) inside its transaction.
func readAppID(ctx context.Context, sc *store.Scoped, app string) (string, error) {
	id, err := sc.AppIDByName(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return id, err
}

// appGone is the refusal of work on app that no longer exists under its
// name (or never did).
func appGone(app string) error {
	return &errAppChanging{&ServiceError{Kind: KindNotFound, Message: fmt.Sprintf("app %q not found", app)}}
}

// sameApp refuses work on app, in tx (the caller's handle bound to the
// transaction that does it), unless app is still the app the work read
// first: id, its id then. An empty id (the app did not exist when the work
// began) is refused as not found: work on an app needs the app. A rename
// or move committed since leaves the name to no app (refused as not
// found) or to another app made since (refused as changed): the work must
// never be written under a freed name, nor make the app again. A first
// deploy, which makes its app, reads the id once the app is made.
func (s *Service) sameApp(ctx context.Context, tx *store.Scoped, app, id string) error {
	if id == "" {
		return appGone(app)
	}
	now, err := readAppID(ctx, tx, app)
	switch {
	case err != nil:
		return err
	case now == id:
		return nil
	case now == "":
		return appGone(app)
	}
	return &errAppChanging{&ServiceError{Kind: KindConflict,
		Message: fmt.Sprintf("app %q changed while this was being done; try again", app)}}
}

// refuseChanging refuses node work on app in tx (the caller's handle,
// bound to the transaction that does the work) unless app is still the app
// the work read first (id; see sameApp) and is not being renamed or moved
// (busyRefusal). A rename or move committed before the transaction is seen
// either way, by its new name or state; one committed after waits for the
// work (AppBusy).
func (s *Service) refuseChanging(ctx context.Context, tx *store.Scoped, app, id string) error {
	if err := s.sameApp(ctx, tx, app, id); err != nil {
		return err
	}
	return refuseBusy(ctx, tx, app)
}

// refuseBusy is the busy half of refuseChanging.
func refuseBusy(ctx context.Context, tx *store.Scoped, app string) error {
	state, _, err := tx.AppState(ctx, app)
	if err != nil {
		return err
	}
	if state != store.AppStateNone {
		return busyRefusal(app, state)
	}
	return nil
}

// refuseDeploying is refuseChanging for a deploy of app. One whose fragment
// can't be opened may be deployed while it changes: its settle needs the
// fragment, and only a deploy replaces it. The change itself is made. Nothing
// else is let through: the app must still be the one the deploy read first.
func (s *Service) refuseDeploying(ctx context.Context, tx *store.Scoped, app, id string) error {
	if err := s.sameApp(ctx, tx, app, id); err != nil {
		return err
	}
	refused := refuseBusy(ctx, tx, app)
	var busy *errAppChanging
	if !errors.As(refused, &busy) {
		return refused
	}
	rows, err := appFragmentRows(ctx, tx, app)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(rows, func(r fragmentRow) bool { return r.damaged != nil }) {
		return nil
	}
	return refused
}

// The points at which node work held while its app changes runs the
// beforeHeldTx test hook: heldRead once it has read the app's id, before
// its other reads; heldTx once those are done, before its transaction.
const (
	heldRead = "read"
	heldTx   = "tx"
)

// heldHook runs the beforeHeldTx test hook, if set, at stage for app.
func (s *Service) heldHook(stage, app string) {
	if h := s.beforeHeldTx.Load(); h != nil {
		(*h)(stage, app)
	}
}

// settleApp settles app of org, renamed or moved: the nodes holding its
// fragments and the ingress node are composed again from the stored
// fragments, and its state is cleared, in one transaction. The fragments
// already carry the change (the rename or move stored them): composing
// them changes only label values, which no container's hash covers. An
// app not in a state is composed again all the same, which changes
// nothing when nothing changed.
func (s *Service) settleApp(ctx context.Context, org, app string) error {
	all := s.systemScope(org)
	frags, err := appFrags(ctx, all, app)
	if err != nil {
		return err
	}
	ids := slices.Sorted(maps.Keys(frags))
	ingID, err := s.ingressNode(ctx)
	if err != nil {
		return err
	}
	if ingID != "" && !slices.Contains(ids, ingID) {
		ids = append(ids, ingID)
	}
	in, nodeNames, err := s.renameInputs(ctx, ids)
	if err != nil {
		return err
	}
	var woken []string
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		own := all.In(tx)
		// The fragments as they are now: a node the app was placed on
		// since they were read is composed too.
		now, err := appFrags(ctx, own, app)
		if err != nil {
			return err
		}
		for id := range now {
			if !slices.Contains(ids, id) {
				return errSettleRetry
			}
		}
		if _, woken, err = s.recomposeIn(ctx, tx, ids, nodeNames, in); err != nil {
			return err
		}
		if err := own.SetAppState(ctx, app, store.AppStateNone, time.Time{}); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, id := range woken {
		s.wakeNode(id)
	}
	return nil
}

// errSettleRetry: the app's nodes changed while it was being settled; the
// next pass settles it.
var errSettleRetry = errors.New("the app's nodes changed while it was being settled; the next pass settles it")

// SettleApps settles every app of every organisation that is left renaming
// or moving (settleApp): one whose rename or move committed and whose
// compose failed, or whose server died before it. sheerglassd runs it at
// start, before it listens, and every minute. now is the pass's time. One
// app's failure is returned with the others' (names only); the other apps
// go on. now is not used: each settle composes from what is stored.
func (s *Service) SettleApps(ctx context.Context, now time.Time) error {
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, o := range orgs {
		apps, err := s.systemScope(o.ID).AppsInState(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("settle: org %s: %w", o.ID, err))
			continue
		}
		for _, app := range apps {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err := s.settleApp(ctx, o.ID, app); err != nil {
				errs = append(errs, fmt.Errorf("settle %s/%s: %w", o.ID, app, err))
			}
		}
	}
	return errors.Join(errs...)
}
