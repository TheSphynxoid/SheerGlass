package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/data"
	"github.com/TheSphynxoid/sheerglass/internal/model"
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
// of the app (WarnUnsealedLegacy) until it is deployed again.
//
// Errors, logs and audit entries here carry app, node, container and env
// names, never values.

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
	ovr       []store.Override
	specs     map[string]*spec.App // deployment id -> its spec; nil: unreadable
	outputs   map[string]map[string]data.Output
	resources map[string][]model.Container
}

// backfillSecretEnv fills in SecretEnv of org's fragments stored before
// sealing, and returns the nodes whose fragments it changed. A fragment
// another write changed meanwhile is left as it is.
func (s *Service) backfillSecretEnv(ctx context.Context, org string) ([]string, error) {
	type row struct{ app, node, raw, deployment string }
	rows, err := s.st.Q().QueryContext(ctx, `SELECT app, node_id, fragment, deployment FROM app_fragments WHERE org_id=? ORDER BY app, node_id`, org)
	if err != nil {
		return nil, err
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.app, &r.node, &r.raw, &r.deployment); err != nil {
			rows.Close()
			return nil, err
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	apps := map[string]*legacyApp{}
	var nodes []string
	for _, r := range all {
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.raw), &f); err != nil {
			return nodes, fmt.Errorf("fragment %s on %s: %w", r.app, r.node, err)
		}
		if !legacyFragment(&f) {
			continue
		}
		la := apps[r.app]
		if la == nil {
			if la, err = s.readLegacyApp(ctx, org, r.app); err != nil {
				return nodes, err
			}
			apps[r.app] = la
		}
		app, err := s.legacySpec(ctx, org, r.app, r.deployment, la)
		if err != nil {
			return nodes, err
		}
		var allSealed []string
		changed := false
		for i := range f.Containers {
			c := &f.Containers[i]
			names, exact := s.legacySecretEnv(ctx, org, r.app, app, la, c)
			if !exact {
				names = slices.Collect(maps.Keys(c.Env))
				allSealed = append(allSealed, c.Name)
			}
			slices.Sort(names)
			if len(names) > 0 {
				c.SecretEnv, changed = names, true
			}
		}
		if !changed && len(allSealed) == 0 {
			continue
		}
		b, err := json.Marshal(&f)
		if err != nil {
			return nodes, err
		}
		updated := false
		err = s.st.Tx(ctx, func(tx *store.Store) error {
			res, err := tx.Q().ExecContext(ctx, `UPDATE app_fragments SET fragment=? WHERE org_id=? AND app=? AND node_id=? AND fragment=?`,
				string(b), org, r.app, r.node, r.raw)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n == 0 {
				return err
			}
			updated = true
			_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: ActorSystem, Action: legacySealedAction, Target: r.app,
				Data: map[string]any{"deployment": r.deployment, "node": r.node, "all_sealed": nonNil(allSealed)}})
			return err
		})
		if err != nil {
			return nodes, fmt.Errorf("fragment %s on %s: %w", r.app, r.node, err)
		}
		if updated && !slices.Contains(nodes, r.node) {
			nodes = append(nodes, r.node)
		}
	}
	return nodes, nil
}

// readLegacyApp reads app's vault values and overrides. A vault that
// cannot be read leaves vaultOK false: no container is then told exactly.
func (s *Service) readLegacyApp(ctx context.Context, org, app string) (*legacyApp, error) {
	la := &legacyApp{specs: map[string]*spec.App{}, outputs: map[string]map[string]data.Output{}, resources: map[string][]model.Container{}}
	ovr, err := s.st.Overrides(ctx, org, app)
	if err != nil {
		return nil, err
	}
	la.ovr = ovr
	if s.vault == nil {
		return la, nil
	}
	list, err := s.vault.List(ctx, org, app)
	if err != nil {
		return la, nil
	}
	for _, m := range list {
		v, err := s.vault.Resolve(ctx, org, app, m.Name)
		if err != nil {
			return la, nil
		}
		if v != "" {
			la.vault = append(la.vault, v)
		}
	}
	la.vaultOK = true
	return la, nil
}

// legacySpec returns the spec deployment ran (nil when it cannot be read).
func (s *Service) legacySpec(ctx context.Context, org, app, deployment string, la *legacyApp) (*spec.App, error) {
	if a, ok := la.specs[deployment]; ok {
		return a, nil
	}
	var a *spec.App
	d, err := s.st.Deployment(ctx, org, deployment)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return nil, err
	default:
		raw, err := s.st.Spec(ctx, org, app, d.SpecVersion)
		switch {
		case errors.Is(err, store.ErrNotFound):
		case err != nil:
			return nil, err
		default:
			if p, err := spec.Parse(raw); err == nil {
				a = p
			}
		}
	}
	la.specs[deployment] = a
	return a, nil
}

// legacySecretEnv returns the names of c's env that are secret, and
// whether they are told exactly (see the top of this file). Only names c
// has a value for are returned.
func (s *Service) legacySecretEnv(ctx context.Context, org, appName string, app *spec.App, la *legacyApp, c *model.Container) ([]string, bool) {
	set := map[string]bool{}
	exact := la.vaultOK && app != nil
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
	if !ok || res.Postgres == "" || s.data == nil {
		return nil, fmt.Errorf("resource %q has no outputs", rn)
	}
	outs, err := s.data.Outputs(ctx, org, appName, rn, res)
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
	if !ok || res.Postgres == "" || s.data == nil {
		return nil, fmt.Errorf("resource %q has no containers", rn)
	}
	cs, _, err := s.data.Containers(ctx, org, appName, rn, res)
	if err != nil {
		return nil, fmt.Errorf("resource %q: containers could not be read", rn)
	}
	la.resources[rn] = cs
	return cs, nil
}

// legacyWarnings are Status's warnings of org's apps whose stored
// deployment was backfilled with containers sealed whole
// (legacySealedAction with all_sealed), while that deployment is still
// what their nodes run: one per app.
func (s *Service) legacyWarnings(ctx context.Context, org string) ([]Warning, error) {
	es, err := s.log.List(ctx, org, audit.Filter{Action: legacySealedAction})
	if err != nil {
		return nil, err
	}
	var apps []string
	for _, e := range es {
		if slices.Contains(apps, e.Target) {
			continue
		}
		if l, _ := e.Data["all_sealed"].([]any); len(l) == 0 {
			continue
		}
		dep, _ := e.Data["deployment"].(string)
		var n int
		if err := s.st.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM app_fragments WHERE org_id=? AND app=? AND deployment=?`,
			org, e.Target, dep).Scan(&n); err != nil {
			return nil, err
		}
		if n > 0 {
			apps = append(apps, e.Target)
		}
	}
	slices.Sort(apps)
	var out []Warning
	for _, a := range apps {
		out = append(out, Warning{Kind: WarnUnsealedLegacy, Message: "App " + a +
			" was deployed before sealing and which of its env values are secret could not all be told, so all of them are sealed: redeploy it to seal its secrets by its spec"})
	}
	return out, nil
}
