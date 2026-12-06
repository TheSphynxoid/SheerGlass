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

	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
)

// apiIndex indexes this package's functions and *Server and *Service methods.
func apiIndex(t *testing.T) *astcheck.Index {
	t.Helper()
	files, err := astcheck.ParseDir(".")
	if err != nil {
		t.Fatal(err)
	}
	return astcheck.NewIndex(files, "Server", "Service")
}

// Every exported *Service method declares the perm it needs, and every
// MethodPerms and memberOnly name is such a method.
func TestEveryServiceMethodHasAPerm(t *testing.T) {
	files, err := astcheck.ParseDir(".")
	if err != nil {
		t.Fatal(err)
	}
	methods := astcheck.ExportedMethods(files, "Service")
	if len(methods) < 30 {
		t.Fatalf("found only %d exported Service methods; the parse is broken", len(methods))
	}
	for _, m := range methods {
		if _, ok := MethodPerms[m]; !ok {
			t.Errorf("(*Service).%s has no entry in MethodPerms", m)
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

// Every perm route's perm covers every *Service method its handler
// reaches. Node routes are the agent's protocol: they act for no person
// and hold no perm, so they are only checked to sit under /v1/nodes/ (the
// reach is by name, and store methods share names with the service's).
// The tokenless routes are node registration, sign-in, accepting an invite
// and confirming TOTP: each checks its own credential. Operator routes
// (which admit a platform token, of no org) need exactly PermOperator and
// sit under /v1/platform/.
func TestRoutePermCoversReachedMethods(t *testing.T) {
	tokenless := []string{"POST /v1/nodes/register", "POST /v1/signin", "POST /v1/invites/accept", "POST /v1/account/totp"}
	ix := apiIndex(t)
	names := slices.Sorted(maps.Keys(MethodPerms))
	for _, rt := range routeTable {
		name := routeHandlerName(rt.h)
		if name == "" || !ix.Has("Server."+name) {
			t.Errorf("%s: handler is not a method of *Server", rt.pattern)
			continue
		}
		switch rt.access.kind {
		case byPerm:
			if !rt.access.need.Has(PermRead) {
				t.Errorf("%s: needs %v, without read", rt.pattern, rt.access.need)
			}
		case byOperator:
			if rt.access.need != PermOperator {
				t.Errorf("%s: an operator route needing %v, want operator", rt.pattern, rt.access.need)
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
			// Falls through to the reached-method check: an account route's
			// need is 0, so every method it reaches must need nothing more.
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
			if need := MethodPerms[m]; !rt.access.need.Has(need) {
				t.Errorf("%s needs %v but reaches (*Service).%s, which needs %v, through %s",
					rt.pattern, rt.access.need, m, need, strings.Join(reached[m], " → "))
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
		if (rt.pattern == "POST /v1/update" || rt.pattern == "POST /v1/upgrades") && !rt.access.need.Has(PermOperator) {
			t.Errorf("%s needs %v, want operator", rt.pattern, rt.access.need)
		}
	}
	// The legacy owner token is the operator: not refused.
	if code, msg := postAs(t, f, http.MethodPost, "/v1/upgrades", f.owner.Token, `{}`); code == http.StatusForbidden {
		t.Errorf("legacy owner POST /v1/upgrades = %d %q, want not 403", code, msg)
	}
	// The owner's token holds members (admin scope, owner role).
	a, err := f.srv.Service().Authenticate(context.Background(), tok)
	if err != nil || !a.Perms.Has(PermMembers|PermDeleteOrg) {
		t.Errorf("owner's admin-scoped token = %+v, %v; want members and deleteorg", a, err)
	}
}

// The service refuses secrets to an actor without PermSecrets, whatever
// route it came through.
func TestSecretsNeedPermSecretsInTheService(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	a := Actor{Org: org, Name: "dee", Perms: PermRead | PermDeploy | PermWrite}
	for name, err := range map[string]error{
		"SetSecret":    f.srv.Service().SetSecret(ctx, a, "galerie", "DB_PASSWORD", "v4lue"),
		"RevealSecret": func() error { _, err := f.srv.Service().RevealSecret(ctx, a, "galerie", "DB_PASSWORD"); return err }(),
	} {
		if code, _ := ErrorStatus(err); code != http.StatusForbidden {
			t.Errorf("%s without PermSecrets: %v, want 403", name, err)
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
