package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Opening is a service, or a route to the ingress host, that a list closes
// now and that a rollback would serve with no list, or a wider one. It holds
// names alone: never an entry, a token's name or a value.
type Opening struct {
	Org, App string // the organisation's slug and the app's name, as they are now
	Service  string // the service's name, or "routes.<name>" for a route
	Domain   string // the domain it answers on now
}

// servedKey is one exposed service or route of an app, by the app's id, so
// that a rename since the backup still compares.
type servedKey struct{ org, appID, service, route string }

type served struct {
	org, app, domain string
	list             []spec.AllowEntry // nil: everybody
}

// errRollbackUndecided is a database whose lists can't all be told.
var errRollbackUndecided = errors.New("who may reach some service can't be told")

// RollbackOpens compares now, the database as it is, with back, the one a
// rollback would put back (both copies the caller opened for this alone):
// every service and route with a list in now that back would serve to
// everybody, or with a list that admits more, sorted as read. A service or
// route back doesn't have is not served after the rollback, and is not an
// opening. An app whose stored spec or overrides can't be read or applied, in
// either, is an error naming the app (never what was read).
func RollbackOpens(ctx context.Context, now, back *store.Store) ([]Opening, error) {
	nowServed, order, err := servedLists(ctx, now)
	if err != nil {
		return nil, fmt.Errorf("the database now: %w", err)
	}
	backServed, _, err := servedLists(ctx, back)
	if err != nil {
		return nil, fmt.Errorf("the database the rollback puts back: %w", err)
	}
	var out []Opening
	for _, k := range order {
		n := nowServed[k]
		if n.list == nil {
			continue
		}
		b, ok := backServed[k]
		if !ok {
			continue
		}
		if opens, _ := spec.AllowDiff(n.list, b.list); len(opens) == 0 {
			continue
		}
		name := k.service
		if k.route != "" {
			name = "routes." + k.route
		}
		out = append(out, Opening{Org: n.org, App: n.app, Service: name, Domain: n.domain})
	}
	return out, nil
}

// servedLists is who may reach each exposed service and route of every app
// of every organisation in st, as its latest spec and overrides say, and the
// order they were read in. It reads every organisation's apps, as a rollback
// puts back the whole box's database (scopeAllowlist).
func servedLists(ctx context.Context, st *store.Store) (map[servedKey]served, []servedKey, error) {
	orgs, err := st.Orgs(ctx)
	if err != nil {
		return nil, nil, err
	}
	out := map[servedKey]served{}
	var order []servedKey
	for _, o := range orgs {
		sc := st.For(store.NewScope(o.ID, store.AppSet{All: true}))
		apps, err := sc.Apps(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("the apps of organisation %s: %w", o.Slug, err)
		}
		for _, a := range apps {
			raw, _, err := sc.LatestSpec(ctx, a.Name)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			var sp *spec.App
			if err == nil {
				sp, err = effectiveSpec(ctx, sc, a.Name, raw)
			}
			if err != nil {
				// Its spec or an override can't be opened or applied: what it
				// says is not repeated, as it may hold anything.
				return nil, nil, fmt.Errorf("app %s of organisation %s: %w: its stored spec or an override can't be read", a.Name, o.Slug, errRollbackUndecided)
			}
			for _, e := range ingress.ExposedDomains(sp) {
				k := servedKey{org: o.ID, appID: a.ID, service: e.Service, route: e.HostRoute}
				if _, seen := out[k]; !seen {
					order = append(order, k)
				}
				out[k] = served{org: o.Slug, app: a.Name, domain: e.Route.Domain, list: e.List(sp)}
			}
		}
	}
	return out, order, nil
}
