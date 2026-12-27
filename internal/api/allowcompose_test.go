package api

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
)

// gateSpec is acme's app whose list has a token: it is checked by the
// node's verifier, and can't be built while there is none.
const gateSpec = `version: 2
name: gate
services:
  web:
    image: nginx:1.27
    expose:
      port: 8080
      domain: gate.acme.test
      allow:
        - token: GATE
`

// ingressRoutes is the box's sg-caddy routes as its stored assignment
// holds them.
func ingressRoutes(t *testing.T, f *fixture) map[string]ingress.Route {
	t.Helper()
	a, _ := nodeAssignment(t, f, f.nodeID)
	c, ok := container(a, ingress.CaddyName)
	if !ok {
		t.Fatalf("no sg-caddy in %v", containerNames(a))
	}
	rs, err := ingress.StoredRoutes(c)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]ingress.Route{}
	for _, r := range rs {
		out[r.Domain] = r
	}
	return out
}

// A list in one app that can't be built closes that app's route alone (the
// fixed 403): the ingress of the other apps, of its organisation and of
// another, composes and keeps every route, and deploys go on in both
// organisations.
func TestUnbuildableListClosesOnlyItsApp(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	open := []string{"galerie.example.net", "shop.example.test", "shop.acme.test"}
	routed := func(when string, closed ...string) {
		t.Helper()
		rs := ingressRoutes(t, f)
		for _, d := range open {
			if slices.Contains(closed, d) {
				continue
			}
			if r, ok := rs[d]; !ok || r.Closed || r.Upstream == "" {
				t.Errorf("%s: %s is %+v, want its route as it was", when, d, r)
			}
		}
		for _, d := range closed {
			if r, ok := rs[d]; !ok || !r.Closed {
				t.Errorf("%s: %s is %+v, want it closed", when, d, r)
			}
		}
	}
	// A list that needs a verifier the node lacks: deployed while the
	// node's agent ran one, which it no longer does (rolled back).
	f.keyNode(t)
	announceVerifier(t, f)
	if err := f.vault.Set(ctx, allApps(f.st, acme.ID), "gate", "GATE", gateValue, "owner"); err != nil {
		t.Fatal(err)
	}
	deployAs(t, f, acme.ID, "gate", gateSpec, nil)
	routed("acme's gate deployed")
	if err := f.srv.noteVerify(ctx, f.nodeID, "node", false); err != nil {
		t.Fatal(err)
	}
	routed("the node's agent rolled back", "gate.acme.test")
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	routed("the default organisation's shop deployed again", "gate.acme.test")
	if a, _ := nodeAssignment(t, f, f.nodeID); a.Verify != nil {
		t.Errorf("a node whose agent runs no verifier has a table: %+v", a.Verify)
	}

	// A stored list that no longer builds (one Validate refuses, stored by
	// an older server, say): its app is closed, nothing else.
	bad := "version: 2\n" + strings.Replace(acmeShopSpec, "domain: shop.acme.test\n",
		"domain: shop.acme.test\n      allow:\n        - ips: [10.0.0.1/8]\n", 1)
	if _, err := allApps(f.st, acme.ID).PutSpec(ctx, "shop", []byte(bad)); err != nil {
		t.Fatal(err)
	}
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	routed("acme's shop with a list that does not build", "gate.acme.test", "shop.acme.test")
}
