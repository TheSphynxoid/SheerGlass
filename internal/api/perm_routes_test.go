package api

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
)

// apiIndex indexes this package's functions and *Server and *Service methods.
func apiIndex(t *testing.T) *astcheck.Index {
	t.Helper()
	files, err := astcheck.ParseDir(".")
	if err != nil {
		t.Fatal(err)
	}
	ix := astcheck.NewIndex(files, "Server", "Service")
	ix.NotCalls = func(in, name string) bool { _, ok := apiNotServiceCalls[in+" "+name]; return ok }
	return ix
}

// apiNotServiceCalls are selectors the reach check would take for a service
// call but are not one ("function name"), each with the reason. The check
// matches by name, so a field sharing a method's name is a hit unless
// listed here.
var apiNotServiceCalls = map[string]string{
	"reaches Apps":                "authz.Limit.Apps is a limit's app ids, not Service.Apps",
	"Service.tokenPrincipal Apps": "store.APIToken.Apps is the token's app limit, not Service.Apps",
	"Service.agentPrincipal Apps": "store.Grant.Apps is the grant's app limit, not Service.Apps",
	"Server.handleAudit App":      "AuditQuery.App is the filter's app name, not Service.App",
}

// Every exported *Service method has a check with a valid kind, and every
// MethodPerms and memberOnly name is such a method. A CheckOrg entry may
// name any permission (an app permission at organisation scope included);
// a CheckApp, CheckFilter or CheckRecord entry never names an org-only
// one; the unscoped kinds name none.
func TestEveryMethodHasAPermission(t *testing.T) {
	files, err := astcheck.ParseDir(".")
	if err != nil {
		t.Fatal(err)
	}
	methods := astcheck.ExportedMethods(files, "Service")
	if len(methods) < 30 {
		t.Fatalf("found only %d exported Service methods; the parse is broken", len(methods))
	}
	known := authz.SetOf(authz.All()...)
	for _, m := range methods {
		c, ok := MethodPerms[m]
		if !ok {
			t.Errorf("(*Service).%s has no entry in MethodPerms", m)
			continue
		}
		switch c.Kind {
		case CheckNone, CheckMember, CheckOperator:
			if c.Perm != "" {
				t.Errorf("%s: a %v check names %q", m, c.Kind, c.Perm)
			}
		case CheckOrg:
			if !known.Has(c.Perm) {
				t.Errorf("%s: an org check names %q, not a permission", m, c.Perm)
			}
		case CheckApp, CheckFilter, CheckRecord:
			if !known.Has(c.Perm) || c.Perm.OrgOnly() {
				t.Errorf("%s: a %v check names %q, which is not an app permission", m, c.Kind, c.Perm)
			}
		default:
			t.Errorf("%s: check kind %d is not valid", m, c.Kind)
		}
	}
	for m := range MethodPerms {
		if !slices.Contains(methods, m) {
			t.Errorf("MethodPerms names %s, which is not an exported *Service method", m)
		}
	}
	for m := range memberOnly {
		if _, ok := MethodPerms[m]; !ok {
			t.Errorf("memberOnly names %s, which is not in MethodPerms", m)
		}
	}
}

// inMethodChecked are the methods a route reaches beyond what its check
// covers ("route method"), each with the reason it is safe: the method
// checks its own permission and refuses whoever the route admitted
// without it. Each entry must be needed (TestRoutePermCoversReachedMethods).
var inMethodChecked = map[string]string{
	"GET /v1/audit VerifyAudit": "only with ?verify=1: VerifyAudit walks the whole chain, so it needs audit.read at " +
		"organisation scope and checks it itself (needPerm); an app-scoped reader is refused the verification, not the list",
}

// reachableKinds are the method check kinds a route of each check kind
// covers: an org route any kind; an app route what acts on one app or
// filters (the named app is inside what the principal reaches); an
// any-scope route only what filters or checks its record itself; a member
// route only what a member may do; an operator route what needs the flag.
var reachableKinds = map[CheckKind][]CheckKind{
	CheckOrg:      {CheckNone, CheckMember, CheckOrg, CheckApp, CheckFilter, CheckRecord},
	CheckApp:      {CheckNone, CheckMember, CheckApp, CheckFilter, CheckRecord},
	CheckFilter:   {CheckNone, CheckMember, CheckFilter, CheckRecord},
	CheckMember:   {CheckNone, CheckMember},
	CheckOperator: {CheckNone, CheckMember, CheckOperator},
}

// covers reports whether a route checking kind for perms covers method
// check c: its kind fits and its permissions hold c's.
func covers(kind CheckKind, perms authz.Set, c Check) bool {
	if !slices.Contains(reachableKinds[kind], c.Kind) {
		return false
	}
	return c.Perm == "" || perms.Has(c.Perm)
}

// routeHandlerName is the method name of a route's handler, "" when it is
// not a method of *Server.
func routeHandlerName(h any) string {
	full := runtime.FuncForPC(reflect.ValueOf(h).Pointer()).Name()
	const marker = ".(*Server)."
	i := strings.LastIndex(full, marker)
	if i < 0 {
		return ""
	}
	return strings.TrimSuffix(full[i+len(marker):], "-fm")
}

// Every perm route's check covers the check of every *Service method its
// handler reaches (covers). Node routes are the agent's protocol: they act
// for no person and hold no permission, so they are only checked to sit
// under /v1/nodes/ (the reach is by name, and store methods share names
// with the service's). The tokenless routes are node registration,
// sign-in, accepting an invite, confirming TOTP and the CI routes
// (ciRoutes): each checks its own credential. Operator routes (which admit a platform token, of no org)
// need the operator flag alone and sit under /v1/platform/.
func TestRoutePermCoversReachedMethods(t *testing.T) {
	tokenless := append([]string{"POST /v1/nodes/register", "POST /v1/signin", "POST /v1/invites/accept", "POST /v1/account/totp"}, ciRoutes...)
	ix := apiIndex(t)
	for k := range apiNotServiceCalls {
		if fn, _, _ := strings.Cut(k, " "); !ix.Has(fn) {
			t.Errorf("apiNotServiceCalls %q: no function %s", k, fn)
		}
	}
	names := slices.Sorted(maps.Keys(MethodPerms))
	used := map[string]bool{}
	defer func() {
		for key := range inMethodChecked {
			if !used[key] {
				t.Errorf("inMethodChecked %q: no route reaches it", key)
			}
		}
	}()
	for _, rt := range routeTable {
		name := routeHandlerName(rt.h)
		if name == "" || !ix.Has("Server."+name) {
			t.Errorf("%s: handler is not a method of *Server", rt.pattern)
			continue
		}
		kind, perms := rt.access.check, rt.access.perms
		switch rt.access.kind {
		case byPerm:
			switch kind {
			case CheckOrg, CheckApp, CheckFilter:
				if perms == 0 {
					t.Errorf("%s: a %v route needing no permission", rt.pattern, kind)
				}
			case CheckMember, CheckOperator:
				if perms != 0 {
					t.Errorf("%s: a %v route naming permissions %v", rt.pattern, kind, perms.Names())
				}
			default:
				t.Errorf("%s: check kind %v", rt.pattern, kind)
			}
			if _, path, _ := strings.Cut(rt.pattern, " "); kind == CheckApp && !strings.Contains(path, "{app}") {
				t.Errorf("%s: an app route without {app}", rt.pattern)
			}
		case byOperator:
			if rt.access != operatorOnly {
				t.Errorf("%s: an operator route with access %+v, want operatorOnly", rt.pattern, rt.access)
			}
			if _, path, _ := strings.Cut(rt.pattern, " "); !strings.HasPrefix(path, "/v1/platform/") {
				t.Errorf("%s: an operator route outside /v1/platform/", rt.pattern)
			}
		case byNode:
			if _, path, _ := strings.Cut(rt.pattern, " "); !strings.HasPrefix(path, "/v1/nodes/{id}/") {
				t.Errorf("%s: a node route outside /v1/nodes/{id}/", rt.pattern)
			}
			continue
		case byAccount:
			if _, path, _ := strings.Cut(rt.pattern, " "); !strings.HasPrefix(path, "/v1/account/") {
				t.Errorf("%s: an account route outside /v1/account/", rt.pattern)
			}
			// Falls through to the reached-method check: an account route
			// checks nothing of an organisation, so every method it reaches
			// must need nothing.
			kind = CheckNone
		case byNobody:
			if !slices.Contains(tokenless, rt.pattern) {
				t.Errorf("%s: tokenless; only %v may be", rt.pattern, tokenless)
			}
			continue
		default:
			t.Errorf("%s: unknown access kind %d", rt.pattern, rt.access.kind)
			continue
		}
		reached := ix.ReachesAll("Server."+name, names)
		for _, m := range slices.Sorted(maps.Keys(reached)) {
			c := MethodPerms[m]
			ok := covers(kind, perms, c)
			if kind == CheckNone {
				ok = c.Kind == CheckNone
			}
			if key := rt.pattern + " " + m; inMethodChecked[key] != "" {
				if ok {
					t.Errorf("inMethodChecked %q: the route's check covers it; remove the entry", key)
				}
				used[key] = true
				continue
			}
			if !ok {
				t.Errorf("%s (%v %v) reaches (*Service).%s, which needs %v %q, through %s",
					rt.pattern, kind, perms.Names(), m, c.Kind, c.Perm, strings.Join(reached[m], " → "))
			}
		}
	}
}

// The checker is not blind: it follows a handler into the service.
func TestRoutePermCheckerSeesCalls(t *testing.T) {
	ix := apiIndex(t)
	names := slices.Sorted(maps.Keys(MethodPerms))
	if _, ok := ix.ReachesAll("Server.handleDeploy", names)["Deploy"]; !ok {
		t.Error("handleDeploy does not reach Deploy")
	}
	if _, ok := ix.ReachesAll("Server.handleReveal", names)["RevealSecret"]; !ok {
		t.Error("handleReveal does not reach RevealSecret")
	}
}

// postAs sends an empty-bodied request to path with tok and returns the
// status and error message.
func postAs(t *testing.T, f *fixture, method, path, tok, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, f.http.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var e ErrorBody
	_ = json.NewDecoder(res.Body).Decode(&e)
	return res.StatusCode, e.Error
}

// A viewer's token may read but not deploy: 403, audited as auth.refuse
// with the route and the actor, never the token.
func TestViewerCannotDeploy(t *testing.T) {
	f := newFixture(t, time.Second)
	acc := putMember(t, f.st, org, "vera", RoleViewer, false)
	tok := putToken(t, f.st, org, acc.ID, kindPersonal, "laptop", []string{"read", "deploy", "write"}, time.Time{})
	if code, msg := postAs(t, f, http.MethodGet, "/v1/apps", tok, ""); code != http.StatusOK {
		t.Fatalf("viewer GET /v1/apps = %d %q, want 200", code, msg)
	}
	before := len(f.auditActions(t))
	code, msg := postAs(t, f, http.MethodPost, "/v1/apps/x/deploy", tok, `{}`)
	if code != http.StatusForbidden {
		t.Fatalf("viewer deploy = %d %q, want 403", code, msg)
	}
	if !strings.Contains(msg, "deploy") {
		t.Errorf("refusal %q does not name the missing perm", msg)
	}
	es := f.auditActions(t)
	if len(es) != before+1 {
		t.Fatalf("audit grew by %d entries, want 1", len(es)-before)
	}
	e, ok := findEntry(es, "auth.refuse")
	if !ok || e.Actor != "vera" || e.Target != "POST /v1/apps/{app}/deploy" {
		t.Errorf("auth.refuse entry = %+v, %v", e, ok)
	}
	raw, _ := json.Marshal(e)
	if strings.Contains(string(raw), tok) || strings.Contains(string(raw), hashToken(tok)) {
		t.Error("auth.refuse entry carries the token")
	}
}

// A refused read answers 403 and writes no audit entry.
func TestRefusedReadIsNotAudited(t *testing.T) {
	f := newFixture(t, time.Second)
	tok := putToken(t, f.st, org, "", kindIntegration, "ci", []string{"builds"}, time.Time{})
	before := len(f.auditActions(t))
	if code, msg := postAs(t, f, http.MethodGet, "/v1/apps", tok, ""); code != http.StatusForbidden {
		t.Fatalf("GET /v1/apps with no perms = %d %q, want 403", code, msg)
	}
	if n := len(f.auditActions(t)) - before; n != 0 {
		t.Errorf("a refused read wrote %d audit entries", n)
	}
}

// The update routes need the operator perm: an admin's token (every org
// perm) is refused them; the legacy owner token is not.
func TestUpdateRoutesNeedOperator(t *testing.T) {
	f := newFixture(t, time.Second)
	acc := putMember(t, f.st, org, "ada", RoleOwner, false)
	tok := putToken(t, f.st, org, acc.ID, kindPersonal, "t", []string{"admin"}, time.Time{})
	for _, p := range []string{"/v1/update", "/v1/upgrades"} {
		if code, msg := postAs(t, f, http.MethodPost, p, tok, `{}`); code != http.StatusForbidden {
			t.Errorf("owner (not operator) POST %s = %d %q, want 403", p, code, msg)
		}
	}
	for _, rt := range routeTable {
		if (rt.pattern == "POST /v1/update" || rt.pattern == "POST /v1/upgrades") && !rt.access.operator() {
			t.Errorf("%s needs %+v, want operator", rt.pattern, rt.access)
		}
	}
	// The legacy owner token is the operator: not refused.
	if code, msg := postAs(t, f, http.MethodPost, "/v1/upgrades", f.owner.Token, `{}`); code == http.StatusForbidden {
		t.Errorf("legacy owner POST /v1/upgrades = %d %q, want not 403", code, msg)
	}
	// The owner's token holds members.manage and org.delete (admin scope,
	// owner role), and not the operator flag.
	a, err := f.srv.Service().Authenticate(context.Background(), tok)
	if err != nil || !a.Holds(authz.MembersManage) || !a.Holds(authz.OrgDelete) || a.Operator {
		t.Errorf("owner's admin-scoped token = %+v, %v; want members.manage and org.delete", a, err)
	}
}

// The service refuses secrets to an actor without secrets.read and
// secrets.write, whatever route it came through.
func TestSecretsNeedPermSecretsInTheService(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	a := Actor{Org: org, Name: "dee", Access: testAccess(org, "", RoleOwner, "read", "deploy", "write")}
	for name, err := range map[string]error{
		"SetSecret":    f.srv.Service().SetSecret(ctx, a, "galerie", "DB_PASSWORD", "v4lue"),
		"RevealSecret": func() error { _, err := f.srv.Service().RevealSecret(ctx, a, "galerie", "DB_PASSWORD"); return err }(),
	} {
		if code, _ := ErrorStatus(err); code != http.StatusForbidden {
			t.Errorf("%s without the secrets permissions: %v, want 403", name, err)
		}
	}
}

// Minting a join token needs the operator: an owner's admin-scoped token
// is refused, the legacy owner token is not.
func TestJoinTokenNeedsOperator(t *testing.T) {
	f := newFixture(t, time.Second)
	acc := putMember(t, f.st, org, "ada", RoleOwner, false)
	tok := putToken(t, f.st, org, acc.ID, kindPersonal, "t", []string{"admin"}, time.Time{})
	if code, msg := postAs(t, f, http.MethodPost, "/v1/join-tokens", tok, `{}`); code != http.StatusForbidden {
		t.Errorf("owner (not operator) POST /v1/join-tokens = %d %q, want 403", code, msg)
	}
	if code, msg := postAs(t, f, http.MethodPost, "/v1/join-tokens", f.owner.Token, `{}`); code == http.StatusForbidden {
		t.Errorf("legacy owner POST /v1/join-tokens = %d %q, want not 403", code, msg)
	}
}

// Saving settings needs secrets as well as write: a token with write but
// not secrets is refused.
func TestSaveSettingsNeedsSecrets(t *testing.T) {
	f := newFixture(t, time.Second)
	tok := putToken(t, f.st, org, "", kindIntegration, "ci", []string{"read", "write"}, time.Time{})
	if code, msg := postAs(t, f, http.MethodPut, "/v1/settings", tok, `{}`); code != http.StatusForbidden {
		t.Errorf("write-only PUT /v1/settings = %d %q, want 403", code, msg)
	}
}

// A token scoped only deploy, on a deployer, can deploy: the deploy scope
// implies read.
func TestDeployOnlyTokenCanDeploy(t *testing.T) {
	f := newFixture(t, time.Second)
	acc := putMember(t, f.st, org, "dee", RoleDeployer, false)
	tok := putToken(t, f.st, org, acc.ID, kindPersonal, "ci", []string{"deploy"}, time.Time{})
	code, msg := postAs(t, f, http.MethodPost, "/v1/apps/x/deploy", tok, `{}`)
	if code == http.StatusForbidden || code == http.StatusUnauthorized {
		t.Errorf("deploy-only token POST deploy = %d %q, want past the guard", code, msg)
	}
}
