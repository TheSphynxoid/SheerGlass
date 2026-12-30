package api

import (
	"context"
	"testing"
)

// An app's routes are on its page with their lists, and a change of a
// route's list through access set is refused with where it changes: its
// file alone.
func TestAppShowsItsRoutes(t *testing.T) {
	f, svc := routedFixture(t, nil)
	ctx := context.Background()
	owner := OwnerActor(org, SourceCLI)
	y := routedSpec("back.example.com", 9100) + "    allow:\n      - ips: [203.0.113.10/32]\n"
	if _, err := svc.Deploy(ctx, owner, "office", DeployRequest{Spec: y}); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "office")
	d, err := svc.App(ctx, owner, "office")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Routes) != 1 {
		t.Fatalf("the app's routes: %+v", d.Routes)
	}
	r := d.Routes[0]
	if r.Route != "back" || r.Domain != "back.example.com" || r.Port != 9100 || r.Everybody ||
		len(r.Allow) != 1 || len(r.Allow[0].IPs) != 1 || r.Allow[0].IPs[0] != "203.0.113.10/32" {
		t.Errorf("the route: %+v", r)
	}
	_, err = svc.PlanAccessChange(ctx, owner, "office", "back", &ServiceAccessRequest{Everybody: true}, "")
	wantRouteRefused(t, "access set on a route", err, KindNotFound, "back is a route of app office", "routes.back.allow", "its file alone")
}
