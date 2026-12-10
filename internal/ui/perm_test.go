package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// notServiceCalls are selectors the reach check would take for a service
// call but are not one ("function name"), each with the reason. The check
// matches by name, so a field sharing a method's name is a hit unless
// listed here.
var notServiceCalls = map[string]string{
	"UI.platformOrgsPage Apps":     "PlatformOrg.Usage.Apps is a count, not Service.Apps",
	"UI.platformOrgsPage Members":  "PlatformOrg.Usage.Members is a count, not Service.Members",
	"UI.platformOrgPage Apps":      "PlatformOrg.Apps is a field, not Service.Apps",
	"UI.platformOrgPage Members":   "PlatformOrg.Members is a field, not Service.Members",
	"UI.platformOrgPage Status":    "AppState.Status is a field, not Service.Status",
	"stateCounts Status":           "AppState.Status is a field, not Service.Status",
	"backupsRows SelfBackupTarget": "st.SelfBackupTarget is api.Status's field naming the target, not the method returning its password",
}

// shellReads are the read-level methods (*UI).shell reaches (the breadcrumb's
// node, the update notice, the pending approvals count); a platform route
// renders it only for a session with an organisation.
var shellReads = []string{"Nodes", "UpdateAvailable", "Approvals"}

// Every route's need covers the check of every *api.Service method its
// handler reaches (api.MethodPerms): it holds the method's permission, a
// member's methods need a member's route (or more), and the operator's
// need an operator's route. Routes without a session need nothing and
// reach only methods that need nothing (Authenticate).
//
// The kind fit (an app route reaches only what acts on one app or filters,
// an any-scope route only what filters, a member route only a member's
// own) is not checked here yet: today's pages reach organisation reads.
// Task 19 adds it with the page restructuring; Task 20 confirms it is on.
// internal/api's counterpart checks it already.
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
		kind := rt.need.kind
		switch rt.guard {
		case public, sameOrigin:
			if rt.need != needNone {
				t.Errorf("%s: no session, but needs %+v", key, rt.need)
			}
			kind = api.CheckNone
		case platform:
			// The operator's routes need the operator flag alone: a session
			// of no organisation has nothing else.
			if rt.need != needPlatform {
				t.Errorf("%s: a platform route needs %+v, want %+v", key, rt.need, needPlatform)
			}
		default:
			switch kind {
			case api.CheckOrg, api.CheckApp, api.CheckFilter:
				if rt.need.perms == 0 {
					t.Errorf("%s: a scoped route naming no permission", key)
				}
			case api.CheckMember, api.CheckOperator:
			case api.CheckNone:
				if !sessionOnly[key] {
					t.Errorf("%s: needs only a session, and is not sessionOnly", key)
				}
			default:
				t.Errorf("%s: need kind %v", key, kind)
			}
			if kind == api.CheckApp && !strings.Contains(rt.Pattern, "{app}") {
				t.Errorf("%s: an app route without {app}", key)
			}
		}
		reached := ix.ReachesAll("UI."+handlerName(rt.h), names)
		for _, m := range slices.Sorted(maps.Keys(reached)) {
			c := api.MethodPerms[m]
			var ok bool
			switch c.Kind {
			case api.CheckNone:
				ok = true
			case api.CheckMember:
				// A platform route needs the operator flag alone: a session of
				// no organisation is a member of none.
				ok = kind != api.CheckNone && rt.guard != platform
			case api.CheckOperator:
				ok = kind == api.CheckOperator
			default:
				ok = rt.need.perms.Has(c.Perm)
			}
			if rt.guard == platform && slices.Contains(shellReads, m) {
				// Reached through the shell only for a session that has an
				// organisation, whose role always reads it.
				ok = true
			}
			if !ok {
				t.Errorf("%s (%v %v) reaches (*api.Service).%s, which needs %v %q, through %s",
					key, kind, rt.need.perms.Names(), m, c.Kind, c.Perm, strings.Join(reached[m], " → "))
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
		return api.Actor{Org: s.Org, Name: "vera", Account: "acc-vera", Source: api.SourceUI, Access: authz.Principal{Org: s.Org, Account: "acc-vera",
			Bindings: []authz.Binding{{Role: api.RoleViewer, Scope: authz.BindingScope{Kind: authz.ScopeOrg}}}}}, nil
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
	if err := allApps(f.st, fixtureOrg).SetMember(ctx, vera.ID, string(api.RoleDeployer), ""); err != nil {
		t.Fatal(err)
	}
	if res := f.post(t, "/apps/galerie/redeploy", url.Values{"deployment_id": {"x"}}); res.StatusCode == http.StatusForbidden {
		t.Errorf("deployer POST /apps/galerie/redeploy = 403, want it past the perm check")
	}
	// No longer a member (removed behind the session's back): the session
	// is over, the next page is the sign-in.
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `DELETE FROM members WHERE account_id=?`, vera.ID); err != nil {
		t.Fatal(err)
	}
	res = f.get(t, f.client, "/apps", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Errorf("removed member GET /apps = %d to %q, want 303 to /sign-in", res.StatusCode, res.Header.Get("Location"))
	}
	if _, err := f.sessions.Lookup(ctx, f.cookie); err == nil {
		t.Error("the removed member's session survived")
	}
	if len(f.auditOf(t, "ui.session_ended")) != 1 || len(f.auditOf(t, "ui.sign_out")) != 0 {
		t.Errorf("the ended session is audited as %d ui.session_ended and %d ui.sign_out, want 1 and 0",
			len(f.auditOf(t, "ui.session_ended")), len(f.auditOf(t, "ui.sign_out")))
	}
}

// A session made before sessions carried an account (account_id ”, what
// migration 0016 gives every existing row) is no session: its first use
// deletes it and sends the browser to sign in.
func TestPreAccountSessionIsDeletedOnFirstUse(t *testing.T) {
	f := newUIFixture(t)
	f.defaultAccount(t)
	const cookie = "pre-accounts-session-cookie-value-0123456789"
	h := sha256.Sum256([]byte(cookie))
	now := time.Now().UnixNano()
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `INSERT INTO sessions(org_id, id_hash, created_at, last_seen) VALUES(?,?,?,?)`,
		fixtureOrg, hex.EncodeToString(h[:]), now, now); err != nil {
		t.Fatal(err)
	}
	var acc string
	if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT account_id FROM sessions`).Scan(&acc); err != nil || acc != "" {
		t.Fatalf("a row made without an account has account_id %q, %v; want ''", acc, err)
	}
	req, _ := http.NewRequest(http.MethodGet, f.hs.URL+"/", nil)
	req.AddCookie(&http.Cookie{Name: session.CookieName, Value: cookie})
	res, err := newClient(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in" {
		t.Errorf("status %d to %q, want 303 to /sign-in", res.StatusCode, res.Header.Get("Location"))
	}
	var n int
	if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sessions`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d sessions left, %v", n, err)
	}
}
