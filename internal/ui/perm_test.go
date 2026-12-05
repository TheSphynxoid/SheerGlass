package ui

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// notServiceCalls are selectors the reach check would take for a service
// call but are not one ("function name"), each with the reason. The check
// matches by name, so a field sharing a method's name is a hit unless
// listed here.
var notServiceCalls = map[string]string{
	"backupsRows SelfBackupTarget": "st.SelfBackupTarget is api.Status's field naming the target, not the method returning its password",
}

// Every route's need covers every *api.Service method its handler reaches
// (api.MethodPerms). Routes without a session need nothing and reach only
// methods that need nothing (Authenticate).
func TestRoutePermCoversReachedMethods(t *testing.T) {
	ix := uiIndex(t)
	ix.NotCalls = func(in, name string) bool { _, ok := notServiceCalls[in+" "+name]; return ok }
	for k := range notServiceCalls {
		if fn, _, _ := strings.Cut(k, " "); !ix.Has(fn) && !ix.Has("UI."+fn) {
			t.Errorf("notServiceCalls %q: no function %s", k, fn)
		}
	}
	names := slices.Sorted(maps.Keys(api.MethodPerms))
	for _, rt := range routes {
		key := routeKey(rt.Route)
		switch rt.guard {
		case public, sameOrigin:
			if rt.need != 0 {
				t.Errorf("%s: no session, but needs %v", key, rt.need)
			}
		default:
			if !rt.need.Has(api.PermRead) {
				t.Errorf("%s: needs %v, without read", key, rt.need)
			}
		}
		reached := ix.ReachesAll("UI."+handlerName(rt.h), names)
		for _, m := range slices.Sorted(maps.Keys(reached)) {
			if need := api.MethodPerms[m]; !rt.need.Has(need) {
				t.Errorf("%s needs %v but reaches (*api.Service).%s, which needs %v, through %s",
					key, rt.need, m, need, strings.Join(reached[m], " → "))
			}
		}
	}
}

// The checker sees an action's service call.
func TestRoutePermCheckerSeesCalls(t *testing.T) {
	ix := uiIndex(t)
	names := slices.Sorted(maps.Keys(api.MethodPerms))
	if _, ok := ix.ReachesAll("UI.updatesUpgrade", names)["RequestUpdate"]; !ok {
		t.Error("updatesUpgrade does not reach RequestUpdate")
	}
	if _, ok := ix.ReachesAll("UI.setSecretPage", names)["SetSecret"]; !ok {
		t.Error("setSecretPage does not reach SetSecret")
	}
}

// A session whose actor lacks a route's perm is refused with 403 after
// its session and CSRF checks: a refused action is audited as auth.refuse
// with the route and the actor, and changes nothing else; a refused read
// is not audited; what the perm covers still works.
func TestSessionWithoutPermIsRefused(t *testing.T) {
	f := newUIFixture(t)
	f.signIn(t)
	f.ui.actorOf = func(_ context.Context, s session.Session) (api.Actor, error) {
		return api.Actor{Org: s.Org, Name: "vera", Account: "acc-vera", Source: api.SourceUI, Perms: api.PermRead}, nil
	}
	if res := f.get(t, f.client, "/apps", nil); res.StatusCode != http.StatusOK {
		t.Errorf("viewer GET /apps = %d, want 200", res.StatusCode)
	}
	before := f.auditCount(t)
	res := f.post(t, "/settings/updates", url.Values{"version": {"v9.9.9"}})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer POST /settings/updates = %d, want 403", res.StatusCode)
	}
	if n := f.auditCount(t) - before; n != 1 {
		t.Fatalf("refused action wrote %d audit entries, want 1", n)
	}
	es := f.auditOf(t, "auth.refuse")
	if len(es) != 1 || es[0].Actor != "vera" || es[0].Target != "POST /settings/updates" {
		t.Fatalf("auth.refuse entries = %+v", es)
	}
	raw, _ := json.Marshal(es[0])
	if strings.Contains(string(raw), f.cookie) || strings.Contains(string(raw), f.csrf()) || strings.Contains(string(raw), f.owner) {
		t.Error("auth.refuse entry carries a cookie, CSRF token or token")
	}

	// No perms at all: a page is refused, unaudited.
	f.ui.actorOf = func(_ context.Context, s session.Session) (api.Actor, error) {
		return api.Actor{Org: s.Org, Name: "nobody", Source: api.SourceUI}, nil
	}
	before = f.auditCount(t)
	if res := f.get(t, f.client, "/apps", nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("perm-less GET /apps = %d, want 403", res.StatusCode)
	}
	if n := f.auditCount(t) - before; n != 0 {
		t.Errorf("refused read wrote %d audit entries", n)
	}
}

// A session acts as its account with its role's perms in the session's
// organisation, read at every request: a viewer's session is refused a
// deploy; promoting the account takes effect on the next request, with no
// new sign-in; a removed member's session ends.
func TestSessionActorFollowsTheRole(t *testing.T) {
	f := newUIFixture(t)
	vera := f.account(t, "vera", api.RoleViewer)
	f.signInAs(t, vera)
	ctx := context.Background()
	if res := f.get(t, f.client, "/apps", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("viewer GET /apps = %d", res.StatusCode)
	}
	res := f.post(t, "/apps/galerie/redeploy", url.Values{"deployment_id": {"x"}})
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("viewer POST /apps/galerie/redeploy = %d, want 403", res.StatusCode)
	}
	es := f.auditOf(t, "auth.refuse")
	if len(es) != 1 || es[0].Actor != "vera" {
		t.Errorf("auth.refuse = %+v, want one by vera", es)
	}
	// Promoted without signing in again: the next request has the perms.
	if err := f.st.SetMember(ctx, fixtureOrg, vera.ID, string(api.RoleDeployer)); err != nil {
		t.Fatal(err)
	}
	if res := f.post(t, "/apps/galerie/redeploy", url.Values{"deployment_id": {"x"}}); res.StatusCode == http.StatusForbidden {
		t.Errorf("deployer POST /apps/galerie/redeploy = 403, want it past the perm check")
	}
	// No longer a member (removed behind the session's back): the session
	// is over, the next page is the sign-in.
	if _, err := f.st.DB().Exec(`DELETE FROM members WHERE account_id=?`, vera.ID); err != nil {
		t.Fatal(err)
	}
	res = f.get(t, f.client, "/apps", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Errorf("removed member GET /apps = %d to %q, want 303 to /sign-in", res.StatusCode, res.Header.Get("Location"))
	}
	if _, err := f.sessions.Lookup(ctx, f.cookie); err == nil {
		t.Error("the removed member's session survived")
	}
}
