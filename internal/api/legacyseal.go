package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/data"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Apps deployed before sealing. A server before 0.11 stored each app's
// containers without SecretEnv, so sealing found nothing to seal in them:
// their secret values went to a keyed node, and into its stored
// assignment, in the clear. At its start the server fills in SecretEnv of
// every such fragment from what it stores, without resolving the app again
// (that could change what runs) and without touching a config hash (the
// agent recreates nothing), then ResealAll seals the nodes it changed.
//
// The names come from the spec of the fragment's deployment and the app's
// overrides (resolve.SecretEnvNames: its secrets, and entries that
// reference a secret or a secret resource output), from the data driver
// for a resource's containers, and from the vault: an env value that holds
// one of the app's vault values is secret. A container whose names cannot
// all be told that way (its spec or a resource output cannot be read, it
// has no service or resource label) has every env value sealed, and the
// backfill's audit entry (legacySealedAction) names it: Status then warns
// of the app (WarnLegacySealedWhole) until it is deployed again. The
// backfill only looks up: it never creates or changes a secret (a resource
// whose password is missing is a container it cannot tell).
//
// Errors, logs and audit entries here carry app, node, container and env
// names, never values.

// legacyUncheckedAction is the audit action of a fragment the backfill
// could not handle at all (it could not be read or written): its data, the
// deployment and node. Status warns of the app while that fragment is
// still stored and still legacy.
const legacyUncheckedAction = "app.legacy_unchecked"

// legacySealedAction is the audit action of a backfilled fragment. Its
// data: the deployment and node of the fragment, and all_sealed, the
// containers whose every env value is sealed because their secret names
// could not all be told.
const legacySealedAction = "app.legacy_sealed"

// legacyFragment reports whether f was stored by a server before sealing:
// it has containers and none of them names a secret or a sealed value.
func legacyFragment(f *model.Assignment) bool {
	if len(f.Containers) == 0 {
		return false
	}
	for _, c := range f.Containers {
		if len(c.SecretEnv) > 0 || len(c.Sealed) > 0 {
			return false
		}
	}
	return true
}

// legacyApp is what tells an app's secret env names apart, read once per
// app (and deployment).
type legacyApp struct {
	vault     []string // the app's vault values, non-empty
	vaultOK   bool
	ovrOK     bool // the overrides were read
	ovr       []store.Override
	specs     map[string]*spec.App // deployment id -> its spec; nil: unreadable
	outputs   map[string]map[string]data.Output
	resources map[string][]model.Container
	names     *names.Table // nil: unreadable
	data      store.DataIdentity
	dataOK    bool // data was read
}

// legacyRow is one stored fragment.
type legacyRow struct {
	app, node, raw, deployment string
	bad                        error // it does not open
}

// backfillSecretEnv fills in SecretEnv of the fragments of all's apps
// stored before sealing, and returns the nodes whose fragments it changed.
// all is a handle on every app of the organisation (the backfill is
// SheerGlass's own, at start). Each fragment is handled on its own: one
// that cannot be read or written is recorded (legacyUncheckedAction, a
// Status warning) and the others go on. A fragment another write changed
// meanwhile is left as it is.
func (s *Service) backfillSecretEnv(ctx context.Context, all *store.Scoped) ([]string, error) {
	org := all.Org()
	rows, err := all.Q().QueryContext(ctx, `SELECT app, node_id, fragment_enc, deployment FROM app_fragments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) ORDER BY app, node_id`)
	if err != nil {
		return nil, err
	}
	var stored []legacyRow
	for rows.Next() {
		var r legacyRow
		var sealed atrest.Sealed
		err := rows.Scan(&r.app, &r.node, &sealed, &r.deployment)
		if err == nil {
			r.raw, err = openFragment(ctx, all, r.app, r.node, sealed)
			if errors.Is(err, atrest.ErrCannotOpen) {
				r.bad, err = err, nil
			}
		}
		if err != nil {
			rows.Close()
			return nil, err
		}
		stored = append(stored, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Lookups only: nothing the backfill reads may create a secret.
	ctx = data.NoCreate(ctx)
	apps := map[string]*legacyApp{}
	var nodes []string
	var errs []error
	s.unchecked.clearOrg(org)
	for _, r := range stored {
		updated, err := s.backfillFragment(ctx, all, r, apps)
		if err != nil {
			// The cause names apps, nodes and containers, never values.
			err = fmt.Errorf("fragment %s on %s: %w", r.app, r.node, err)
			errs = append(errs, err)
			// Kept in memory too: the audit entry may fail with the write.
			s.unchecked.add(org, r.node, r.app)
			if rerr := s.recordUnchecked(ctx, org, r); rerr != nil {
				errs = append(errs, fmt.Errorf("fragment %s on %s: recording that it could not be checked: %w", r.app, r.node, rerr))
			}
			continue
		}
		if updated && !slices.Contains(nodes, r.node) {
			nodes = append(nodes, r.node)
		}
	}
	return nodes, errors.Join(errs...)
}

// backfillFragment backfills one fragment, written through sc; updated
// reports that it was written.
func (s *Service) backfillFragment(ctx context.Context, sc *store.Scoped, r legacyRow, apps map[string]*legacyApp) (updated bool, err error) {
	org := sc.Org()
	if r.bad != nil {
		return false, r.bad
	}
	var f model.Assignment
	if err := json.Unmarshal([]byte(r.raw), &f); err != nil {
		return false, errors.New("it cannot be read")
	}
	if !legacyFragment(&f) {
		return false, nil
	}
	la := apps[r.app]
	if la == nil {
		la = s.readLegacyApp(ctx, org, r.app)
		apps[r.app] = la
	}
	app := s.legacySpec(ctx, org, r.app, r.deployment, la)
	var allSealed []string
	changed := false
	for i := range f.Containers {
		c := &f.Containers[i]
		names, exact := s.legacySecretEnv(ctx, org, r.app, app, la, c)
		if !exact {
			names = slices.Collect(maps.Keys(c.Env))
			if len(names) > 0 {
				allSealed = append(allSealed, c.Name)
			}
		}
		slices.Sort(names)
		if len(names) > 0 {
			c.SecretEnv, changed = names, true
		}
	}
	// Nothing to seal (a container with no env): nothing is written, so
	// nothing is recorded again at the next start.
	if !changed {
		return false, nil
	}
	b, err := json.Marshal(&f)
	if err != nil {
		return false, err
	}
	if h := s.beforeBackfillWrite.Load(); h != nil {
		if err := (*h)(); err != nil {
			return false, err
		}
	}
	err = sc.Tx(ctx, func(tx *store.Scoped) error {
		// One text encrypts differently each time, so the stored one is
		// opened again, in the transaction that replaces it.
		held, err := appFragments(ctx, tx, r.app)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(held, func(h fragmentRow) bool { return h.node == r.node && h.fragment == r.raw }) {
			return nil // another write changed it, or it is gone
		}
		sealed, err := sealFragment(ctx, tx, r.app, r.node, b)
		if err != nil {
			return err
		}
		if _, err := tx.Q().ExecContext(ctx, `UPDATE app_fragments SET fragment_enc=@fragment
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
			AND app=@app AND node_id=@node`,
			sql.Named("fragment", sealed), sql.Named("app", r.app), sql.Named("node", r.node)); err != nil {
			return err
		}
		updated = true
		_, err = s.log.With(tx).Append(ctx, audit.Entry{OrgID: org, Actor: ActorSystem, Action: legacySealedAction, Target: r.app, App: r.app,
			Data: map[string]any{"deployment": r.deployment, "node": r.node, "all_sealed": nonNil(allSealed)}})
		return err
	})
	if err != nil {
		return false, err
	}
	return updated, nil
}

// recordUnchecked appends legacyUncheckedAction for r, once per fragment
// (app, node and deployment), reading the app's earlier entries by its id.
func (s *Service) recordUnchecked(ctx context.Context, org string, r legacyRow) error {
	// The app's entries by its id: a rename keeps them its own, and a new
	// app on a freed name reads none of another's. A fragment whose app
	// has no record (no id) was recorded with none: its entries are those
	// of its name that carry no app id.
	f := audit.Filter{Action: legacyUncheckedAction}
	id, err := s.systemScope(org).AppIDByName(ctx, r.app)
	switch {
	case err == nil:
		f.AppID = id
	case errors.Is(err, store.ErrNotFound):
		f.Target = r.app
	default:
		return err
	}
	es, err := s.log.List(ctx, s.systemScope(org), f)
	if err != nil {
		return err
	}
	if f.AppID == "" {
		es = slices.DeleteFunc(es, func(e audit.Entry) bool { return e.AppID != "" })
	}
	for _, e := range es {
		if e.Data["deployment"] == r.deployment && e.Data["node"] == r.node {
			return nil
		}
	}
	_, err = s.log.Append(ctx, audit.Entry{OrgID: org, Actor: ActorSystem, Action: legacyUncheckedAction, Target: r.app, App: r.app,
		Data: map[string]any{"deployment": r.deployment, "node": r.node}})
	return err
}

// readLegacyApp reads app's vault values and overrides. A vault or
// overrides that cannot be read leave vaultOK or ovrOK false: no container
// of the app is then told exactly.
func (s *Service) readLegacyApp(ctx context.Context, org, app string) *legacyApp {
	la := &legacyApp{specs: map[string]*spec.App{}, outputs: map[string]map[string]data.Output{}, resources: map[string][]model.Container{}}
	if nm, err := s.appNames(ctx, s.systemScope(org), app); err == nil {
		la.names = nm
	}
	if id, err := s.systemScope(org).AppData(ctx, app); err == nil {
		la.data, la.dataOK = id, true
	}
	if ovr, err := s.systemScope(org).Overrides(ctx, app); err == nil {
		la.ovr, la.ovrOK = ovr, true
	}
	if s.vault == nil {
		return la
	}
	list, err := s.vault.List(ctx, s.systemScope(org), app)
	if err != nil {
		return la
	}
	for _, m := range list {
		v, err := s.vault.Resolve(ctx, s.systemScope(org), app, m.Name)
		if err != nil {
			return la
		}
		if v != "" {
			la.vault = append(la.vault, v)
		}
	}
	la.vaultOK = true
	return la
}

// legacySpec returns the spec deployment ran (nil when it cannot be read,
// for any reason).
func (s *Service) legacySpec(ctx context.Context, org, app, deployment string, la *legacyApp) *spec.App {
	if a, ok := la.specs[deployment]; ok {
		return a
	}
	var a *spec.App
	sc := s.systemScope(org)
	if d, err := sc.Deployment(ctx, deployment); err == nil {
		if raw, err := sc.Spec(ctx, app, d.SpecVersion); err == nil {
			if p, err := spec.Parse(raw); err == nil {
				a = p
			}
		}
	}
	la.specs[deployment] = a
	return a
}

// legacySecretEnv returns the names of c's env that are secret, and
// whether they are told exactly (see the top of this file). Only names c
// has a value for are returned.
func (s *Service) legacySecretEnv(ctx context.Context, org, appName string, app *spec.App, la *legacyApp, c *model.Container) ([]string, bool) {
	set := map[string]bool{}
	exact := la.vaultOK && la.ovrOK && app != nil
	for k, v := range c.Env {
		for _, sv := range la.vault {
			if strings.Contains(v, sv) {
				set[k] = true
				break
			}
		}
	}
	if exact {
		switch sn, rn := c.Labels[resolve.LabelService], c.Labels[resolve.LabelResource]; {
		case sn != "":
			names, err := resolve.SecretEnvNames(app, la.ovr, sn, func(rn, out string) (bool, error) {
				outs, err := s.legacyOutputs(ctx, org, appName, app, la, rn)
				if err != nil {
					return false, err
				}
				o, ok := outs[out]
				if !ok {
					return false, fmt.Errorf("resource %q has no output %q", rn, out)
				}
				return o.Secret, nil
			})
			if err != nil {
				exact = false
			}
			for _, n := range names {
				set[n] = true
			}
		case rn != "":
			cs, err := s.legacyResource(ctx, org, appName, app, la, rn)
			i := slices.IndexFunc(cs, func(rc model.Container) bool { return rc.Name == c.Name })
			if err != nil || i < 0 {
				exact = false
				break
			}
			for _, n := range cs[i].SecretEnv {
				set[n] = true
			}
		default:
			exact = false
		}
	}
	var out []string
	for n := range set {
		if _, ok := c.Env[n]; ok {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, exact
}

// legacyOutputs returns resource rn's outputs from the data driver.
func (s *Service) legacyOutputs(ctx context.Context, org, appName string, app *spec.App, la *legacyApp, rn string) (map[string]data.Output, error) {
	if outs, ok := la.outputs[rn]; ok {
		return outs, nil
	}
	res, ok := app.Resources[rn]
	if !ok || res.Postgres == "" || s.data == nil || la.names == nil || !la.dataOK {
		return nil, fmt.Errorf("resource %q has no outputs", rn)
	}
	outs, err := s.data.Outputs(ctx, la.names, la.data, org, appName, rn, res)
	if err != nil {
		return nil, fmt.Errorf("resource %q: outputs could not be read", rn)
	}
	la.outputs[rn] = outs
	return outs, nil
}

// legacyResource returns resource rn's containers as the data driver
// makes them now (only their names and SecretEnv are used).
func (s *Service) legacyResource(ctx context.Context, org, appName string, app *spec.App, la *legacyApp, rn string) ([]model.Container, error) {
	if cs, ok := la.resources[rn]; ok {
		return cs, nil
	}
	res, ok := app.Resources[rn]
	if !ok || res.Postgres == "" || s.data == nil || la.names == nil || !la.dataOK {
		return nil, fmt.Errorf("resource %q has no containers", rn)
	}
	cs, _, err := s.data.Containers(ctx, la.names, la.data, org, appName, rn, res)
	if err != nil {
		return nil, fmt.Errorf("resource %q: containers could not be read", rn)
	}
	la.resources[rn] = cs
	return cs, nil
}

// legacyWarnings are Status's warnings of org's apps deployed before
// sealing that need a redeploy, one per app and kind:
//   - WarnLegacySealedWhole: the backfill sealed some containers whole
//     (legacySealedAction with all_sealed) and that deployment is still
//     what their nodes run;
//   - WarnLegacyUnchecked: the backfill could not handle a fragment
//     (legacyUncheckedAction) and that fragment is still stored, from that
//     deployment, and still names no secret env.
//
// They are of sc's apps alone: the entries and fragments are read through
// sc, and the fragments this process could not check are kept to sc's.
func (s *Service) legacyWarnings(ctx context.Context, sc *store.Scoped) ([]Warning, error) {
	org := sc.Org()
	var whole, unchecked []string
	apps, err := sc.Apps(ctx)
	if err != nil {
		return nil, err
	}
	// Each app's entries are found by its id (audit.Filter.AppID), so they
	// stay its own after a rename, and its fragments by its name now.
	for _, a := range apps {
		es, err := s.log.List(ctx, sc, audit.Filter{Action: legacySealedAction, AppID: a.ID})
		if err != nil {
			return nil, err
		}
		for _, e := range es {
			if l, _ := e.Data["all_sealed"].([]any); len(l) == 0 {
				continue
			}
			dep, _ := e.Data["deployment"].(string)
			var n int
			if err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM app_fragments
				WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND deployment=@deployment`,
				sql.Named("app", a.Name), sql.Named("deployment", dep)).Scan(&n); err != nil {
				return nil, err
			}
			if n > 0 {
				whole = append(whole, a.Name)
				break
			}
		}
		u, err := s.uncheckedByAudit(ctx, sc, a)
		if err != nil {
			return nil, err
		}
		if u {
			unchecked = append(unchecked, a.Name)
		}
	}
	for _, a := range s.unchecked.apps(org, "") {
		if inScope(sc, a) && !slices.Contains(unchecked, a) {
			unchecked = append(unchecked, a)
		}
	}
	// An entry's target is its app; one outside sc's apps (an entry of the
	// organisation's that names no app of sc's) is not sc's warning.
	whole = slices.DeleteFunc(whole, func(a string) bool { return !inScope(sc, a) })
	unchecked = slices.DeleteFunc(unchecked, func(a string) bool { return !inScope(sc, a) })
	slices.Sort(whole)
	slices.Sort(unchecked)
	var out []Warning
	for _, a := range unchecked {
		out = append(out, Warning{Kind: WarnLegacyUnchecked, Message: "App " + a +
			" was deployed before sealing and could not be checked for secret env values: all of them are sealed when sent to a keyed node, but they may still be stored unsealed; redeploy it to seal its secrets"})
	}
	for _, a := range whole {
		if slices.Contains(unchecked, a) {
			continue
		}
		out = append(out, Warning{Kind: WarnLegacySealedWhole, Message: "App " + a +
			" was deployed before sealing and which of its env values are secret could not all be told, so all of them are sealed: redeploy it to seal its secrets by its spec"})
	}
	return out, nil
}

// uncheckedByAudit reports whether a (one of sc's apps) has a fragment the
// backfill recorded it could not handle (legacyUncheckedAction, found by
// the app's id) that is still stored, from that deployment, and still
// names no secret env (or cannot be read).
func (s *Service) uncheckedByAudit(ctx context.Context, sc *store.Scoped, a store.App) (bool, error) {
	es, err := s.log.List(ctx, sc, audit.Filter{Action: legacyUncheckedAction, AppID: a.ID})
	if err != nil {
		return false, err
	}
	for _, e := range es {
		dep, _ := e.Data["deployment"].(string)
		node, _ := e.Data["node"].(string)
		var sealed atrest.Sealed
		err := sc.Q().QueryRowContext(ctx, `SELECT fragment_enc FROM app_fragments
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
			AND app=@app AND node_id=@node AND deployment=@deployment`,
			sql.Named("app", a.Name), sql.Named("node", node), sql.Named("deployment", dep)).Scan(&sealed)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, err
		}
		raw, err := openFragment(ctx, sc, a.Name, node, sealed)
		if errors.Is(err, atrest.ErrCannotOpen) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		if stillLegacy(raw) {
			return true, nil
		}
	}
	return false, nil
}

// stillLegacy reports whether a stored fragment raw cannot be read or
// still names no secret env (legacyFragment).
func stillLegacy(raw string) bool {
	var f model.Assignment
	return json.Unmarshal([]byte(raw), &f) != nil || legacyFragment(&f)
}

// appNotChecked reports whether a (one of sc's apps, sc bound to the
// caller's transaction) has a deployment from before sealing that the
// backfill has not checked: a fragment it recorded it could not handle
// (uncheckedByAudit), or one this process could not handle, that is still
// stored and still legacy. A rename or a move of such an app is refused:
// its fragments would be relabelled while their env may still be stored
// unsealed, and the in-memory record of them follows names.
func (s *Service) appNotChecked(ctx context.Context, sc *store.Scoped, a store.App) (bool, error) {
	if u, err := s.uncheckedByAudit(ctx, sc, a); err != nil || u {
		return u, err
	}
	nodes := s.unchecked.nodesOf(sc.Org(), a.Name)
	if len(nodes) == 0 {
		return false, nil
	}
	rows, err := appFragments(ctx, sc, a.Name)
	if err != nil {
		return false, err
	}
	for _, r := range rows {
		if slices.Contains(nodes, r.node) && stillLegacy(r.fragment) {
			return true, nil
		}
	}
	return false, nil
}

// uncheckedFrags are the fragments the backfill of this process could not
// handle (by org, node and app). On a keyed node their app's containers
// are served with every env value sealed (sealUnchecked), and Status warns
// of the app even when its audit entry could not be written.
type uncheckedFrags struct {
	mu sync.Mutex
	m  map[string]map[string][]string // org -> node -> apps
}

func (u *uncheckedFrags) clearOrg(org string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.m, org)
}

func (u *uncheckedFrags) add(org, node, app string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.m == nil {
		u.m = map[string]map[string][]string{}
	}
	if u.m[org] == nil {
		u.m[org] = map[string][]string{}
	}
	if !slices.Contains(u.m[org][node], app) {
		u.m[org][node] = append(u.m[org][node], app)
	}
}

// nodesOf returns the nodes of org on which app is unchecked.
func (u *uncheckedFrags) nodesOf(org, app string) []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []string
	for n, as := range u.m[org] {
		if slices.Contains(as, app) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// rename records org's app from as to wherever it is unchecked: a rename
// of the app keeps its containers sealed (sealUnchecked matches their
// labels, which the rename changes) and its warning under its new name,
// and a new app given the freed name inherits none of it.
func (u *uncheckedFrags) rename(org, from, to string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for n, as := range u.m[org] {
		if i := slices.Index(as, from); i >= 0 {
			as = slices.Delete(slices.Clone(as), i, i+1)
			if !slices.Contains(as, to) {
				as = append(as, to)
			}
			u.m[org][n] = as
		}
	}
}

// move records app of organisation src, moved into dst as name, wherever
// it is unchecked: the warning and the sealing follow the app, and a new
// app given the freed name in src inherits none of it.
func (u *uncheckedFrags) move(src, app, dst, name string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for n, as := range u.m[src] {
		i := slices.Index(as, app)
		if i < 0 {
			continue
		}
		u.m[src][n] = slices.Delete(slices.Clone(as), i, i+1)
		if u.m[dst] == nil {
			u.m[dst] = map[string][]string{}
		}
		if !slices.Contains(u.m[dst][n], name) {
			u.m[dst][n] = append(u.m[dst][n], name)
		}
	}
}

// apps returns the apps unchecked on node, or on every node of org when
// node is "".
func (u *uncheckedFrags) apps(org, node string) []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []string
	for n, as := range u.m[org] {
		if node == "" || n == node {
			for _, a := range as {
				if !slices.Contains(out, a) {
					out = append(out, a)
				}
			}
		}
	}
	return out
}

// uncheckedApp reports whether a container labelled labels is of an app in
// apps (org -> apps). One without an organisation label (made before
// organisations) is matched by its app in any organisation: it fails
// towards sealing.
func uncheckedApp(apps map[string][]string, labels map[string]string) bool {
	app := labels[resolve.LabelApp]
	if org, ok := labels[resolve.LabelOrg]; ok && org != "" {
		return slices.Contains(apps[org], app)
	}
	for _, as := range apps {
		if slices.Contains(as, app) {
			return true
		}
	}
	return false
}

// onNode returns the apps unchecked on node, by organisation.
func (u *uncheckedFrags) onNode(node string) map[string][]string {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := map[string][]string{}
	for org, nodes := range u.m {
		if as := nodes[node]; len(as) > 0 {
			out[org] = slices.Clone(as)
		}
	}
	return out
}

// sealUnchecked seals, in a (a keyed node's assignment about to be served,
// a fresh copy), every env value of the containers of apps, of any
// organisation, whose fragment on nodeID could not be checked and that hold
// no sealed value: they are never served in the clear. Nothing stored and
// no config hash changes.
func (s *Service) sealUnchecked(ctx context.Context, nodeID string, a *model.Assignment) error {
	apps := s.unchecked.onNode(nodeID) // org -> apps
	if len(apps) == 0 {
		return nil
	}
	pub, ok, err := nodePublicKey(ctx, s.st, nodeID)
	if err != nil || !ok {
		return err
	}
	for i := range a.Containers {
		c := &a.Containers[i]
		if !uncheckedApp(apps, c.Labels) || len(c.Sealed) > 0 || len(c.Env) == 0 {
			continue
		}
		c.Env = maps.Clone(c.Env)
		c.SecretEnv = slices.Sorted(maps.Keys(c.Env))
		if err := sealContainerEnv(pub, c); err != nil {
			return fmt.Errorf("assignment of %s: %w", nodeID, err)
		}
	}
	return nil
}
