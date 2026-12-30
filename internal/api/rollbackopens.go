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
	// What serves it after the rollback, as the database put back has it.
	ThenOrg, ThenApp, ThenService, ThenDomain string
}

// Stopping is a service, or a route to the ingress host, served now that
// the database a rollback puts back serves nowhere: its app is not there
// (made since the upgrade) and nothing there answers on its domain. Names
// alone.
type Stopping struct {
	Org, App, Service, Domain string // as Opening's
}

// RollbackLook is what a rollback changes of who is served: what it opens
// (Opens, which refuse it without --accept-open) and what it stops serving
// (Stops, said for information).
type RollbackLook struct {
	Opens []Opening
	Stops []Stopping
}

// servedKey is one exposed service or route of an app, by the app's id
// alone (apps.id, kept by a rename and a move), so that an app renamed or
// moved since the backup still compares.
type servedKey struct{ appID, service, route string }

type served struct {
	org, app, service, domain string
	list                      []spec.AllowEntry // nil: everybody
}

// errRollbackUndecided is a database whose lists can't all be told.
var errRollbackUndecided = errors.New("who may reach some service can't be told")

// RollbackOpens compares now, the database as it is, with back, the one a
// rollback would put back (both copies the caller opened for this alone):
// every service and route with a list in now that back would serve to
// everybody, or with a list that admits more, sorted as read. It is compared
// with what back has of the same app (by its id: renamed or moved since, it
// is still found) and with what back serves on the same domain (another
// app, or one made again on a freed name); a service or route back has
// neither of is not served after the rollback, and is not an opening. An app
// whose stored spec or overrides can't be read or applied, in either, is an
// error naming the app (never what was read).
func RollbackOpens(ctx context.Context, now, back *store.Store) ([]Opening, error) {
	look, err := RollbackCompare(ctx, now, back)
	return look.Opens, err
}

// RollbackCompare is RollbackOpens's openings, and what the database put
// back serves nowhere (Stops): every service and route served now, with a
// list or not, of which back has neither the app's (by its id) nor anything
// on its domain, sorted as read.
func RollbackCompare(ctx context.Context, now, back *store.Store) (RollbackLook, error) {
	var look RollbackLook
	nowServed, order, err := servedLists(ctx, now)
	if err != nil {
		return look, fmt.Errorf("the database now: %w", err)
	}
	backServed, backOrder, err := servedLists(ctx, back)
	if err != nil {
		return look, fmt.Errorf("the database the rollback puts back: %w", err)
	}
	onDomain := map[string][]servedKey{}
	for _, k := range backOrder {
		d := backServed[k].domain
		onDomain[d] = append(onDomain[d], k)
	}
	var out []Opening
	for _, k := range order {
		n := nowServed[k]
		_, kept := backServed[k]
		if !kept && len(onDomain[n.domain]) == 0 {
			look.Stops = append(look.Stops, Stopping{Org: n.org, App: n.app, Service: n.service, Domain: n.domain})
		}
		if n.list == nil {
			continue
		}
		var then []servedKey
		if _, ok := backServed[k]; ok {
			then = append(then, k)
		}
		for _, o := range onDomain[n.domain] {
			if o != k {
				then = append(then, o)
			}
		}
		for _, tk := range then {
			b := backServed[tk]
			if opens, _ := spec.AllowDiff(n.list, b.list); len(opens) == 0 {
				continue
			}
			out = append(out, Opening{Org: n.org, App: n.app, Service: n.service, Domain: n.domain,
				ThenOrg: b.org, ThenApp: b.app, ThenService: b.service, ThenDomain: b.domain})
			break
		}
	}
	look.Opens = out
	return look, nil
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
			return nil, nil, fmt.Errorf("the apps of organisation %q: %w", o.Slug, err)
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
				return nil, nil, fmt.Errorf("app %q of organisation %q: %w: its stored spec or an override can't be read", a.Name, o.Slug, errRollbackUndecided)
			}
			for _, e := range ingress.ExposedDomains(sp) {
				k := servedKey{appID: a.ID, service: e.Service, route: e.HostRoute}
				if _, seen := out[k]; !seen {
					order = append(order, k)
				}
				name := e.Service
				if e.HostRoute != "" {
					name = "routes." + e.HostRoute
				}
				out[k] = served{org: o.Slug, app: a.Name, service: name, domain: e.Route.Domain, list: e.List(sp)}
			}
		}
	}
	return out, order, nil
}
