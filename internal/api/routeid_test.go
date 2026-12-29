package api

import (
	"context"
	"slices"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// routeKey is the route id of domain served by app of orgID: the domain
// with the app's id, as Sg-Route says it and the node's table keys it.
func routeKey(t *testing.T, f *fixture, orgID, app, domain string) string {
	t.Helper()
	id, err := allApps(f.st, orgID).AppIDByName(context.Background(), app)
	if err != nil {
		t.Fatal(err)
	}
	return ingress.RouteID(domain, id)
}

// A route id is the domain with its app's id: in Caddy's config (Sg-Route)
// and the node's table alike, and in each token's MAC. A redeploy keeps it
// and the entries, so a token is valid in the table before and after (both
// tables, during the apply). A domain that goes to another app has another
// id: a config older than the table (an apply that failed, Caddy that kept
// its old config) asks with the old app's id, which the new table does not
// hold, so the new owner's token never reaches the old app.
func TestRouteIDCarriesTheApp(t *testing.T) {
	f, k := gateBox(t, nil)
	setGateTokens(t, f, org, "other")
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	idGate := routeKey(t, f, org, "gate", domain)
	if idGate == domain {
		t.Fatalf("the route id is the domain alone: %q", idGate)
	}
	table := func() (*model.VerifyTable, string) {
		t.Helper()
		a, _ := nodeAssignment(t, f, f.nodeID)
		c, _ := caddyOf(t, a)
		rs, err := ingress.StoredRoutes(c)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(rs, func(r ingress.Route) bool { return r.Domain == domain })
		if i < 0 || rs[i].Allow == nil || a.Verify == nil {
			t.Fatalf("no gated route of %s", domain)
		}
		return a.Verify, rs[i].Allow.RouteID
	}
	vt, asked := table()
	key := openVerifyKey(t, k, vt)
	if asked != idGate || len(vt.Routes[idGate]) != 2 || vt.Orgs[idGate] == "" {
		t.Fatalf("Sg-Route %q, table %v", asked, vt.Routes)
	}
	if vt.Routes[idGate][0].MAC != macOf(key, idGate, "Authorization", gateValue) {
		t.Error("the token's MAC is not over the route id")
	}
	before := slices.Clone(vt.Routes[idGate])
	deployAs(t, f, org, "gate", gatedSpec("gate", domain)+"    # again\n", nil)
	if vt, asked = table(); asked != idGate || !slices.EqualFunc(vt.Routes[idGate], before, func(a, b model.VerifyEntry) bool { return a.MAC == b.MAC && a.Header == b.Header }) {
		t.Errorf("a redeploy changed the route's id or entries: %q, %v", asked, vt.Routes)
	}

	deployAs(t, f, org, "gate", gatedSpec("gate", "gate2.example.test"), nil)
	deployAs(t, f, org, "other", gatedSpec("other", domain), nil)
	idOther := routeKey(t, f, org, "other", domain)
	vt, asked = table()
	if asked != idOther || idOther == idGate {
		t.Fatalf("the new owner's route id %q, Sg-Route %q, the old %q", idOther, asked, idGate)
	}
	if vt.Routes[idGate] != nil {
		t.Errorf("the table still holds the old app's route id: %v", vt.Routes[idGate])
	}
	for _, e := range vt.Routes[idOther] {
		if e.MAC == macOf(key, idGate, e.Header, gateValue) || e.MAC == macOf(key, idGate, e.Header, opsValue) {
			t.Errorf("an entry of the new owner holds under the old app's route id: %+v", e)
		}
	}
}

// nodeRoute is the route id under which vt, a node's table, holds domain
// (ingress.RouteID: the domain with its app's id); domain when it holds
// none.
func nodeRoute(vt *model.VerifyTable, domain string) string {
	if vt != nil {
		for id := range vt.Routes {
			if d, ok := ingress.RouteDomain(id); ok && d == domain {
				return id
			}
		}
	}
	return domain
}

// onNode are vt's entries of domain, under its route id.
func onNode(vt *model.VerifyTable, domain string) []model.VerifyEntry {
	if vt == nil {
		return nil
	}
	return vt.Routes[nodeRoute(vt, domain)]
}
