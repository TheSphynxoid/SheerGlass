package api

import (
	"fmt"
	"maps"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// What a deploy changes of who may reach an app: each exposed service's list
// and each route to a port of the ingress host. An agent's deploy that changes
// either is held (deployRisk), its approval and a person's deploy warnings say
// the same lines, and the deploy's audit entry keeps them (deploy.start's
// access and routes), never a token's value.

// listChange is what a deploy changes of who may reach one exposed service,
// or one route (route set): what it opens and what it closes, each as
// spec.AllowDiff words it, with every range, token and header as code, and the
// list it leaves (nil: everybody). unknown: what was served before can't be
// read, so the list is only said as it will be.
type listChange struct {
	service, route string
	opens, closes  []string
	list           []spec.AllowEntry
	unknown        bool
}

// who is what c is about, as code.
func (c listChange) who() string {
	if c.route != "" {
		return "route " + code(c.route)
	}
	return code(c.service)
}

// Route changes: a route added, taken away, sent to another port of the
// ingress host, or served on another domain.
const (
	routeAdded   = "added"
	routeRemoved = "removed"
	routePort    = "port"
	routeDomain  = "domain"
)

// routeChange is one change of route name: to is the route as the deploy
// leaves it, was as it was (the one there is for an added or removed route).
type routeChange struct {
	name, change string
	was, to      spec.HostRoute
}

// deployAccess is what putting next over prev, both as served (with the
// overrides), changes of who may reach the app: its exposed services' lists,
// and its routes. prev is nil for a new app. known is false when what prev
// served can't be read (its stored spec, or an override over it): each
// served service's list is then said as it will be (unknown).
//
// A service is compared only where it is served before and after: a service
// that gets a domain with a list opens to that list; one whose domain goes
// is said as a lost domain (deployRisk), its list with it.
func deployAccess(prev, next *spec.App, known bool) ([]listChange, []routeChange) {
	var access []listChange
	var was map[string]spec.Service
	var routesWere map[string]spec.HostRoute
	if prev != nil {
		was, routesWere = prev.Services, prev.Routes
	}
	for _, sn := range slices.Sorted(maps.Keys(next.Services)) {
		svc := next.Services[sn]
		if domainOf(svc) == "" {
			continue
		}
		to := svc.Expose.Allow
		old, ok := was[sn]
		switch {
		case !known:
			access = append(access, listChange{service: sn, list: to, unknown: true})
		case !ok || domainOf(old) == "":
			if to != nil {
				access = append(access, listChange{service: sn, list: to, opens: []string{"opens to " + spec.DescribeAllow(to)}})
			}
		default:
			if opens, closes := spec.AllowDiff(old.Expose.Allow, to); len(opens)+len(closes) > 0 {
				access = append(access, listChange{service: sn, list: to, opens: opens, closes: closes})
			}
		}
	}
	var routes []routeChange
	names := slices.Sorted(maps.Keys(next.Routes))
	for rn := range routesWere {
		if _, ok := next.Routes[rn]; !ok {
			names = append(names, rn)
		}
	}
	slices.Sort(names)
	for _, rn := range names {
		w, had := routesWere[rn]
		r, has := next.Routes[rn]
		switch {
		case !has:
			routes = append(routes, routeChange{name: rn, change: routeRemoved, was: w, to: w})
			continue
		case !had || !known:
			routes = append(routes, routeChange{name: rn, change: routeAdded, was: r, to: r})
			continue
		}
		if w.Port != r.Port {
			routes = append(routes, routeChange{name: rn, change: routePort, was: w, to: r})
		}
		if w.Domain != r.Domain {
			routes = append(routes, routeChange{name: rn, change: routeDomain, was: w, to: r})
		}
		if opens, closes := spec.AllowDiff(w.Allow, r.Allow); len(opens)+len(closes) > 0 {
			access = append(access, listChange{route: rn, list: r.Allow, opens: opens, closes: closes})
		}
	}
	return access, routes
}

// accessLines are the lines that say access and routes: lost, what is cut off
// or no longer reached (closes, then routes taken away or moved); added, the
// routes added; and opened, what a list newly admits. Every name is code, and
// each route's line names its domain, the port of the ingress host and who
// reaches it, whatever the change.
func accessLines(access []listChange, routes []routeChange) (lost, added, opened []string) {
	for _, c := range access {
		if c.unknown {
			lost = append(lost, fmt.Sprintf("%s: who could reach it before can't be read; it is served to %s", c.who(), spec.DescribeAllow(c.list)))
		}
		for _, l := range c.closes {
			lost = append(lost, c.who()+": "+l)
		}
	}
	for _, c := range access {
		for _, l := range c.opens {
			opened = append(opened, c.who()+": "+l)
		}
	}
	for _, r := range routes {
		switch r.change {
		case routeRemoved:
			lost = append(lost, fmt.Sprintf("route %s to port %s of the ingress host goes, and its domain %s, which admitted %s",
				code(r.name), portText(r.was.Port), codeHost(r.was.Domain), spec.DescribeAllow(r.was.Allow)))
		case routePort:
			lost = append(lost, fmt.Sprintf("route %s at %s moves from port %s to port %s of the ingress host, for %s",
				code(r.name), codeHost(r.to.Domain), portText(r.was.Port), portText(r.to.Port), spec.DescribeAllow(r.to.Allow)))
		case routeDomain:
			lost = append(lost, fmt.Sprintf("route %s domain changes from %s to %s, at port %s of the ingress host, for %s",
				code(r.name), codeHost(r.was.Domain), codeHost(r.to.Domain), portText(r.to.Port), spec.DescribeAllow(r.to.Allow)))
		case routeAdded:
			added = append(added, fmt.Sprintf("route %s reaches port %s of the ingress host at %s, for %s", code(r.name), portText(r.to.Port), codeHost(r.to.Domain), spec.DescribeAllow(r.to.Allow)))
		}
	}
	return lost, added, opened
}

// accessWarnings are a deploy's warnings of app's access and routes, each
// of app: the lines an agent's approval says (accessLines), and what a list
// closes and opens labelled "closes:" and "opens:", as access set's plan
// says them.
func accessWarnings(app string, access []listChange, routes []routeChange) []string {
	var out []string
	for _, c := range access {
		if c.unknown {
			out = append(out, fmt.Sprintf("app %s: %s: who could reach it before can't be read; it is served to %s", app, c.who(), spec.DescribeAllow(c.list)))
		}
		for _, l := range c.closes {
			out = append(out, "app "+app+": "+c.who()+" closes: "+l)
		}
	}
	lost, added, _ := accessLines(nil, routes)
	for _, l := range slices.Concat(lost, added) {
		out = append(out, "app "+app+": "+l)
	}
	for _, c := range access {
		for _, l := range c.opens {
			out = append(out, "app "+app+": "+c.who()+" opens: "+l)
		}
	}
	return out
}

// keptRoutes are the lines of next's routes that the deploy neither adds nor
// moves: an app with routes is deployed only with an operator's approval, so
// an agent's approval names every route it keeps too.
func keptRoutes(next *spec.App, routes []routeChange) []string {
	var out []string
	for _, rn := range slices.Sorted(maps.Keys(next.Routes)) {
		if slices.ContainsFunc(routes, func(c routeChange) bool { return c.name == rn }) {
			continue
		}
		r := next.Routes[rn]
		out = append(out, fmt.Sprintf("route %s stays on port %s of the ingress host at %s, for %s", code(rn), portText(r.Port), codeHost(r.Domain), spec.DescribeAllow(r.Allow)))
	}
	return out
}

// auditAccess is access and routes as deploy.start keeps them: per service or
// route what opens and closes, as the approval words it, and the list it
// leaves by its entries' kinds, ranges as written and tokens' names (auditList);
// per route its change and port. Never a token's value. Nil when nothing
// changes.
func auditAccess(access []listChange, routes []routeChange) (any, any) {
	var a, r []map[string]any
	for _, c := range access {
		m := map[string]any{"allow": auditList(c.list)}
		if c.route != "" {
			m["route"] = c.route
		} else {
			m["service"] = c.service
		}
		if len(c.opens) > 0 {
			m["opens"] = c.opens
		}
		if len(c.closes) > 0 {
			m["closes"] = c.closes
		}
		if c.unknown {
			m["was"] = "unreadable"
		}
		a = append(a, m)
	}
	for _, c := range routes {
		m := map[string]any{"name": c.name, "change": c.change, "port": c.to.Port}
		switch c.change {
		case routePort:
			m["was"] = c.was.Port
		case routeAdded:
			m["allow"] = auditList(c.to.Allow)
		}
		r = append(r, m)
	}
	var outA, outR any
	if a != nil {
		outA = a
	}
	if r != nil {
		outR = r
	}
	return outA, outR
}
