package api

import (
	"context"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// TestCIActorHoldsOnlyDeploy: the actor a CI deploy acts as deploys and
// reads its rule's apps, and nothing else: no other app, no secret, env,
// log or organisation read, never an agent and never the operator.
func TestCIActorHoldsOnlyDeploy(t *testing.T) {
	ctx := context.Background()
	az := authz.Builtin()
	can := func(a Actor, perm authz.Permission, app string) bool {
		return az.Can(ctx, authz.Request{Principal: a.Access, Permission: perm, Org: a.Org, App: app}).Allow
	}
	r := store.CIRule{ID: "r1", Name: "shop-main", AppIDs: []string{"a1", "a2"}}
	a := ciActor("o1", r)

	if SourceCI != "ci" {
		t.Errorf("SourceCI = %q, want ci", SourceCI)
	}
	if a.Name != "ci:shop-main" || a.Source != SourceCI || a.Org != "o1" {
		t.Errorf("ciActor = %+v", a)
	}
	if a.Account != "" || a.Operator || a.IsAgent() || !a.IsCI() || a.CIRule != "r1" {
		t.Errorf("ciActor: Account %q Operator %v IsAgent %v IsCI %v CIRule %q", a.Account, a.Operator, a.IsAgent(), a.IsCI(), a.CIRule)
	}
	if a.Access.Agent || a.Access.Operator || a.Access.Integration || a.Access.Account != "" {
		t.Errorf("ciActor's principal = %+v", a.Access)
	}
	for _, app := range []string{"a1", "a2"} {
		for _, perm := range []authz.Permission{authz.Deploy, authz.AppRead} {
			if !can(a, perm, app) {
				t.Errorf("CI actor lacks %s on %s", perm, app)
			}
		}
	}
	for _, perm := range []authz.Permission{authz.Deploy, authz.AppRead} {
		if can(a, perm, "a3") {
			t.Errorf("CI actor holds %s on another app", perm)
		}
		if can(a, perm, "") {
			t.Errorf("CI actor holds %s at organisation scope", perm)
		}
	}
	for _, perm := range authz.All() {
		if perm == authz.Deploy || perm == authz.AppRead {
			continue
		}
		for _, app := range []string{"", "a1"} {
			if can(a, perm, app) {
				t.Errorf("CI actor holds %s (app %q)", perm, app)
			}
		}
	}
	for _, perm := range []authz.Permission{authz.SecretsRead, authz.EnvRead, authz.LogsRead, authz.OrgRead} {
		if can(a, perm, "a1") || can(a, perm, "") {
			t.Errorf("CI actor holds %s", perm)
		}
	}
	// Another organisation: nothing.
	if az.Can(ctx, authz.Request{Principal: a.Access, Permission: authz.Deploy, Org: "o2", App: "a1"}).Allow {
		t.Error("CI actor deploys in another organisation")
	}
	if got := az.Apps(ctx, a.Access, authz.Deploy, "o1"); got.All || len(got.IDs) != 2 || got.IDs[0] != "a1" || got.IDs[1] != "a2" {
		t.Errorf("Apps(deploy) = %+v, want a1 a2", got)
	}

	// An all-apps rule deploys every app of its organisation, and still
	// nothing else.
	all := ciActor("o1", store.CIRule{ID: "r2", Name: "every", AllApps: true, AppIDs: []string{"a1"}})
	for _, app := range []string{"a1", "a3"} {
		if !can(all, authz.Deploy, app) || !can(all, authz.AppRead, app) {
			t.Errorf("all-apps CI actor lacks deploy/app.read on %s", app)
		}
		if can(all, authz.SecretsRead, app) || can(all, authz.EnvRead, app) || can(all, authz.LogsRead, app) {
			t.Errorf("all-apps CI actor reads more than the app on %s", app)
		}
	}
	if can(all, authz.OrgRead, "") {
		t.Error("all-apps CI actor holds org.read")
	}

	// A rule of no apps (loaded with zero rows) never widens to every app.
	for _, ids := range [][]string{nil, {}} {
		none := ciActor("o1", store.CIRule{ID: "r3", Name: "none", AppIDs: ids})
		if len(none.Access.Limits) != 1 || none.Access.Limits[0].Apps == nil {
			t.Fatalf("no-app rule's limit = %+v, want a non-nil empty app list", none.Access.Limits)
		}
		if can(none, authz.Deploy, "a1") || can(none, authz.AppRead, "a1") {
			t.Errorf("CI actor of a no-app rule (%#v) deploys a1", ids)
		}
	}
	if (Actor{}).IsCI() {
		t.Error("the zero actor is CI")
	}
}
