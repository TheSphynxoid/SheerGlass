package ui

import (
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
	f.ui.actorOf = func(s session.Session) api.Actor {
		return api.Actor{Org: s.Org, Name: "vera", Account: "acc-vera", Source: api.SourceUI, Perms: api.PermRead}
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
	f.ui.actorOf = func(s session.Session) api.Actor {
		return api.Actor{Org: s.Org, Name: "nobody", Source: api.SourceUI}
	}
	before = f.auditCount(t)
	if res := f.get(t, f.client, "/apps", nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("perm-less GET /apps = %d, want 403", res.StatusCode)
	}
	if n := f.auditCount(t) - before; n != 0 {
		t.Errorf("refused read wrote %d audit entries", n)
	}
}

// A sign-in token must carry every perm (the legacy owner's): a UI session
// acts with all of them until it carries an account.
func TestSignInRefusesTokenWithoutEveryPerm(t *testing.T) {
	if legacyOwner(api.Actor{Name: api.ActorOwner, Perms: api.PermRead}) {
		t.Error("an actor named owner without every perm signs in")
	}
	if !legacyOwner(api.Actor{Name: "anything", Perms: api.AllPerms}) {
		t.Error("an account-less actor with every perm is refused")
	}
	if legacyOwner(api.Actor{Name: "owner", Account: "a1", Perms: api.AllPerms}) {
		t.Error("an account's actor signs in before accounts may")
	}
}
