package api

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// testAccess is account's access in org as a binding of role at
// organisation scope, narrowed by scopes when any are given: what a token
// or session of that member holds, for tests that build an Actor by hand.
func testAccess(org, account string, role Role, scopes ...string) authz.Principal {
	p := authz.Principal{Org: org, Account: account,
		Bindings: []authz.Binding{{Role: role, Scope: authz.BindingScope{Kind: authz.ScopeOrg}}}}
	if len(scopes) > 0 {
		p.Limits = []authz.Limit{{Perms: authz.ScopeSet(scopes, false)}}
	}
	return p
}

// orgSet is every permission p holds in org at organisation scope.
func orgSet(p authz.Principal, org string) authz.Set {
	var s authz.Set
	for _, perm := range authz.All() {
		if allows(p, org, perm) {
			s |= authz.SetOf(perm)
		}
	}
	return s
}

// equivScopes are the scope names, in the order of a subset's bits.
var equivScopes = []string{"read", "deploy", "write", "secrets", "builds", "admin"}

// equivKinds are the token kinds the equivalence test mints, each with
// what v0.14.0's tokenPrincipal gave it (legacyPerm, the oracle), and
// whether it authenticates at all.
var equivKinds = []struct {
	name   string
	legacy func(r legacyRole, sc []Scope) (legacyPerm, bool)
}{
	{"personal", func(r legacyRole, sc []Scope) (legacyPerm, bool) { return legacyClamp(r, sc), true }},
	{"personal of an operator", func(r legacyRole, sc []Scope) (legacyPerm, bool) {
		p := legacyClamp(r, sc)
		if slices.Contains(sc, ScopeAdmin) {
			p |= legacyPermOperator
		}
		return p, true
	}},
	{"linked legacy-owner", func(r legacyRole, sc []Scope) (legacyPerm, bool) { return legacyClamp(r, sc), true }},
	{"unlinked legacy-owner", func(legacyRole, []Scope) (legacyPerm, bool) { return legacyOwnerPerms | legacyPermOperator, true }},
	{"integration", func(_ legacyRole, sc []Scope) (legacyPerm, bool) {
		return legacyScopePerms(sc) & legacyRoleAdmin.Perms(), true
	}},
	{"agent of an operator", func(r legacyRole, sc []Scope) (legacyPerm, bool) {
		return legacyClamp(r, sc) &^ legacyPermOperator, true
	}},
	{"box", func(legacyRole, []Scope) (legacyPerm, bool) { return legacyPermRead | legacyPermOperator, true }},
	{"platform personal of no org", func(_ legacyRole, sc []Scope) (legacyPerm, bool) {
		return legacyPermOperator, slices.Contains(sc, ScopeAdmin)
	}},
}

// managerMethods are the methods whose v0.14.0 check went beyond their
// perm: others' tokens and grants, and integration tokens, needed the
// owner or admin role (callerRole, isManager); they now need tokens.manage.
var managerMethods = []string{"Tokens", "RevokeToken", "Grants", "RevokeGrant", "CreateToken"}

// boxMethods are the methods the box token's routes (boxRoutes) reach:
// where its access must equal v0.14.0's. Elsewhere the server's guard
// refuses the box token every route, and its access must be no more than
// before.
func boxMethods(t *testing.T) map[string]bool {
	t.Helper()
	ix := apiIndex(t)
	names := slices.Sorted(maps.Keys(MethodPerms))
	out := map[string]bool{}
	for _, rt := range routeTable {
		if !slices.Contains(boxRoutes, rt.pattern) {
			continue
		}
		for m := range ix.ReachesAll("Server."+routeHandlerName(rt.h), names) {
			out[m] = true
		}
	}
	if len(out) == 0 {
		t.Fatal("the box routes reach no method; the reach check is broken")
	}
	return out
}

// renamedMethods are v0.14.0's methods that carry on under another name.
var renamedMethods = map[string]string{
	"SetMemberRole": "SetMemberAccess", // a role on the organisation, or on apps
}

// current is v0.14.0's method m's name now.
func current(m string) string {
	if n, ok := renamedMethods[m]; ok {
		return n
	}
	return m
}

// For every built-in role, every subset of the six scopes, every token
// kind and every method v0.14.0 knew, the new check allows exactly what
// v0.14.0's did: the upgrade changes nobody's access. The one exception,
// an owner decision, is listed and must match something.
func TestBuiltinRolesMatchLegacy(t *testing.T) {
	exceptions := []string{"tokens.manage: a token without write or admin no longer manages others' tokens (owner decision 2, 2026-12-09)"}
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	box := boxMethods(t)
	for m := range legacyMethodPerms {
		if _, ok := MethodPerms[current(m)]; !ok {
			t.Errorf("%s: in v0.14.0's MethodPerms, not in MethodPerms", m)
		}
	}
	methods := slices.Sorted(maps.Keys(legacyMethodPerms))
	excepted, compared := 0, 0
	for _, role := range []Role{RoleOwner, RoleAdmin, RoleDeployer, RoleViewer} {
		member := putMember(t, f.st, org, "eq-"+string(role), role, false)
		op := putMember(t, f.st, org, "eq-op-"+string(role), role, true)
		lr := legacyRole(role)
		for mask := 0; mask < 1<<len(equivScopes); mask++ {
			var names []string
			for i, n := range equivScopes {
				if mask&(1<<i) != 0 {
					names = append(names, n)
				}
			}
			sc, err := ParseScopes(names)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range equivKinds {
				label := fmt.Sprintf("%s %s %v", k.name, role, names)
				var tok string
				name := fmt.Sprintf("eq-%s-%s-%d", strings.ReplaceAll(k.name, " ", "-"), role, mask)
				switch k.name {
				case "personal":
					tok = putToken(t, f.st, org, member.ID, kindPersonal, name, names, time.Time{})
				case "personal of an operator":
					tok = putToken(t, f.st, org, op.ID, kindPersonal, name, names, time.Time{})
				case "linked legacy-owner":
					tok = putToken(t, f.st, org, member.ID, kindLegacyOwner, name, names, time.Time{})
				case "unlinked legacy-owner":
					tok = putToken(t, f.st, org, "", kindLegacyOwner, name, names, time.Time{})
				case "integration":
					tok = putToken(t, f.st, org, "", kindIntegration, name, names, time.Time{})
				case "agent of an operator":
					tok = putAgent(t, f.st, org, op.ID, names, time.Time{}).Token
				case "box":
					tok = putToken(t, f.st, org, "", kindBox, name, names, time.Time{})
				case "platform personal of no org":
					tok = putToken(t, f.st, "", op.ID, kindPersonal, name, names, time.Time{})
				}
				legacy, authenticates := k.legacy(lr, sc)
				p, err := svc.authenticate(ctx, tok)
				if (err == nil) != authenticates {
					t.Errorf("%s: authenticate = %v, want authenticated %v", label, err, authenticates)
					continue
				}
				if err != nil {
					continue
				}
				actor := p.as(ctx)
				if actor.Operator != legacy.Has(legacyPermOperator) {
					t.Errorf("%s: operator flag %v, v0.14.0 %v", label, actor.Operator, legacy.Has(legacyPermOperator))
				}
				for _, m := range methods {
					need := legacyMethodPerms[m]
					was := need == 0 || legacy.Has(need) && (actor.Org != "" || need == legacyPermOperator)
					now := newAllows(ctx, svc, actor, MethodPerms[current(m)])
					compared++
					if k.name == "box" && !box[current(m)] {
						if now && !was {
							t.Errorf("%s: %s allowed, v0.14.0 refused it", label, m)
						}
						continue
					}
					if now != was {
						t.Errorf("%s: %s allowed %v, v0.14.0 %v", label, m, now, was)
					}
				}
				// What the manager methods checked beyond their perm.
				wasManager := legacy.Has(legacyPermRead) && actor.Org != "" &&
					(k.name == "unlinked legacy-owner" || actor.Account != "" && (role == RoleOwner || role == RoleAdmin))
				nowManager, err := isManager(ctx, f.st, actor)
				if err != nil {
					t.Fatalf("%s: isManager: %v", label, err)
				}
				if nowManager == wasManager {
					continue
				}
				readOnly := !slices.Contains(names, "write") && !slices.Contains(names, "admin")
				if wasManager && !nowManager && readOnly && (role == RoleOwner || role == RoleAdmin) {
					excepted++ // exceptions[0], for every method in managerMethods
					continue
				}
				t.Errorf("%s: manages others' tokens (%v) %v, v0.14.0 %v", label, managerMethods, nowManager, wasManager)
			}
		}
	}
	if excepted == 0 {
		t.Errorf("the exception %q matched nothing: remove it", exceptions[0])
	}
	if compared < 10000 {
		t.Errorf("compared only %d checks; the test is broken", compared)
	}
}

// newAllows is whether actor passes check c at organisation scope (the
// operator flag for CheckOperator, membership for CheckMember).
func newAllows(ctx context.Context, svc *Service, actor Actor, c Check) bool {
	switch c.Kind {
	case CheckNone:
		return true
	case CheckMember:
		return needMember(actor) == nil
	case CheckOperator:
		return actor.Operator
	}
	return svc.can(ctx, actor, c.Perm, "") == nil
}

// An integration token, with write or with admin, never manages tokens:
// it sees no token but its own (it has none), cannot revoke another's,
// cannot make an integration token, cannot change a member and cannot
// invite anyone (v0.14.0's callerRole refused it a member's token's
// powers).
func TestIntegrationTokenNeverManages(t *testing.T) {
	f := newFixture(t, time.Second)
	ada := putMember(t, f.st, org, "ada", RoleOwner, false)
	adasTok := putToken(t, f.st, org, ada.ID, kindPersonal, "ada-laptop", []string{"read"}, time.Time{})
	_ = adasTok
	vera := putMember(t, f.st, org, "vera", RoleViewer, false)
	ts, err := allApps(f.st, org).APITokens(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var adasID string
	for _, tk := range ts {
		if tk.Name == "ada-laptop" {
			adasID = tk.ID
		}
	}
	if adasID == "" {
		t.Fatal("ada's token not found")
	}
	for _, scopes := range [][]string{{"write"}, {"deploy", "write"}, {"admin"}, {"read", "deploy", "write", "secrets", "admin"}} {
		tok := putToken(t, f.st, org, "", kindIntegration, "ci-"+strings.Join(scopes, "-"), scopes, time.Time{})
		code, body := getAs(t, f, "/v1/tokens", tok)
		if code == http.StatusOK && strings.Contains(body, "ada-laptop") {
			t.Errorf("%v: GET /v1/tokens lists another's token: %s", scopes, body)
		}
		if code != http.StatusOK && code != http.StatusForbidden {
			t.Errorf("%v: GET /v1/tokens = %d %s", scopes, code, body)
		}
		if code, msg := postAs(t, f, http.MethodDelete, "/v1/tokens/"+adasID, tok, ""); code != http.StatusForbidden && code != http.StatusNotFound {
			t.Errorf("%v: DELETE another's token = %d %q, want refused", scopes, code, msg)
		}
		if code, msg := postAs(t, f, http.MethodPost, "/v1/tokens", tok, `{"name":"x","scopes":["read"],"integration":true}`); code != http.StatusForbidden {
			t.Errorf("%v: POST /v1/tokens integration = %d %q, want 403", scopes, code, msg)
		}
		if code, msg := postAs(t, f, http.MethodPut, "/v1/org/members/vera", tok, `{"role":"deployer"}`); code != http.StatusForbidden {
			t.Errorf("%v: PUT /v1/org/members/vera = %d %q, want 403", scopes, code, msg)
		}
		for _, role := range []string{"viewer", "deployer"} {
			if code, msg := postAs(t, f, http.MethodPost, "/v1/org/invites", tok, `{"role":"`+role+`"}`); code != http.StatusForbidden {
				t.Errorf("%v: POST /v1/org/invites %s = %d %q, want 403", scopes, role, code, msg)
			}
		}
	}
	var invites int
	if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT COUNT(*) FROM invites`).Scan(&invites); err != nil || invites != 0 {
		t.Errorf("%d invites, %v; want none", invites, err)
	}
	// ada's token is still there, vera still a viewer.
	if _, err := allApps(f.st, org).APITokenByID(context.Background(), adasID); err != nil {
		t.Errorf("ada's token: %v", err)
	}
	if m, err := allApps(f.st, org).Member(context.Background(), vera.ID); err != nil || m.Role != string(RoleViewer) {
		t.Errorf("vera = %+v, %v; want a viewer", m, err)
	}
}

// getAs sends a GET to path with tok and returns the status and body.
func getAs(t *testing.T, f *fixture, path, tok string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.http.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return res.StatusCode, b.String()
}

// equivMasks are the scope subsets the in-method comparison mints tokens
// with: none, each scope alone, the combinations the checks tell apart,
// and all six.
var equivMasks = [][]string{
	{}, {"read"}, {"deploy"}, {"write"}, {"secrets"}, {"builds"}, {"admin"},
	{"read", "write"}, {"write", "secrets"}, {"read", "deploy", "secrets"},
	{"read", "deploy", "write", "secrets"}, {"read", "deploy", "write", "secrets", "builds", "admin"},
}

// The checks the method bodies make beyond MethodPerms (who may invite,
// give a role, remove a member, create a token or an integration token,
// see and revoke others' tokens and grants) allow exactly what v0.14.0's
// did (perm_legacy_test.go freezes them), for every principal kind: tokens
// of each kind, agents, the box, platform tokens and UI sessions, of every
// role and of operator accounts. The one exception is the owner's
// decision on tokens.manage, and it must match something.
func TestInMethodChecksMatchLegacy(t *testing.T) {
	exception := "tokens.manage: a token without write or admin no longer manages others' tokens (owner decision 2, 2026-12-09)"
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	victim := putMember(t, f.st, org, "eq-victim", RoleViewer, false)
	victimToken := func() string {
		name := fmt.Sprintf("eq-victim-%d", time.Now().UnixNano())
		putToken(t, f.st, org, victim.ID, kindPersonal, name, []string{"read"}, time.Time{})
		ts, err := allApps(f.st, org).APITokens(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, tk := range ts {
			if tk.Name == name {
				return tk.ID
			}
		}
		t.Fatal("the victim's token was not stored")
		return ""
	}
	victimGrant := func() string { return putAgent(t, f.st, org, victim.ID, []string{"read"}, time.Time{}).GrantID }
	tokID, grantID := victimToken(), victimGrant()
	roles := []Role{RoleOwner, RoleAdmin, RoleDeployer, RoleViewer}
	for _, r := range roles {
		putMember(t, f.st, org, "eq-target-"+string(r), r, false)
	}
	type principal struct {
		label  string
		actor  Actor
		legacy legacyActor
		role   Role // the account's role, "" when it has none
		limits bool // narrowed by a token's or grant's scopes
		scopes []string
	}
	var ps []principal
	n := 0
	for _, role := range roles {
		lr := legacyRole(role)
		member := putMember(t, f.st, org, "im-"+string(role), role, false)
		op := putMember(t, f.st, org, "im-op-"+string(role), role, true)
		for _, acc := range []store.Account{member, op} {
			a, err := svc.SessionActor(ctx, acc.ID, org)
			if err != nil {
				t.Fatal(err)
			}
			la := legacyActor{org: org, account: acc.ID, name: acc.Name, perms: lr.Perms(), role: lr}
			if acc.Operator {
				la.perms |= legacyPermOperator
			}
			ps = append(ps, principal{label: "session of " + acc.Name, actor: a, legacy: la, role: role})
		}
		for _, names := range equivMasks {
			sc, err := ParseScopes(names)
			if err != nil {
				t.Fatal(err)
			}
			admin := slices.Contains(sc, ScopeAdmin)
			for _, k := range []struct {
				kind string
				acc  store.Account
			}{{kindPersonal, member}, {kindPersonal, op}, {kindLegacyOwner, member}, {kindLegacyOwner, op}, {kindAgent, op}} {
				n++
				var tok string
				la := legacyActor{org: org, account: k.acc.ID, name: k.acc.Name, perms: legacyClamp(lr, sc), role: lr}
				if k.kind == kindAgent {
					tok = putAgent(t, f.st, org, k.acc.ID, names, time.Time{}).Token
					la.agent = true
				} else {
					tok = putToken(t, f.st, org, k.acc.ID, k.kind, fmt.Sprintf("im-%d", n), names, time.Time{})
					if k.acc.Operator && admin {
						la.perms |= legacyPermOperator
					}
				}
				p, err := svc.authenticate(ctx, tok)
				if err != nil {
					t.Fatalf("%s %s %v: %v", k.kind, k.acc.Name, names, err)
				}
				ps = append(ps, principal{label: fmt.Sprintf("%s of %s %v", k.kind, k.acc.Name, names), actor: p.as(ctx),
					legacy: la, role: role, limits: true, scopes: names})
			}
			if role != RoleOwner {
				continue // the kinds below have no account role
			}
			accountless := []struct {
				kind, org, account string
				legacy             legacyActor
				ok                 bool
			}{
				{kindLegacyOwner, org, "", legacyActor{org: org, name: ActorOwner, perms: legacyOwnerPerms | legacyPermOperator}, true},
				{kindIntegration, org, "", legacyActor{org: org, perms: legacyScopePerms(sc) & legacyRoleAdmin.Perms()}, true},
				{kindBox, org, "", legacyActor{org: org, name: actorBox, perms: legacyPermRead | legacyPermOperator}, true},
				{kindPersonal, "", op.ID, legacyActor{account: op.ID, name: op.Name, perms: legacyPermOperator}, admin},
			}
			for _, k := range accountless {
				n++
				tok := putToken(t, f.st, k.org, k.account, k.kind, fmt.Sprintf("im-%d", n), names, time.Time{})
				p, err := svc.authenticate(ctx, tok)
				if (err == nil) != k.ok {
					t.Fatalf("%s %v: authenticate = %v", k.kind, names, err)
				}
				if err != nil {
					continue
				}
				a := p.as(ctx)
				k.legacy.name = a.Name
				ps = append(ps, principal{label: fmt.Sprintf("%s %q %v", k.kind, a.Name, names), actor: a, legacy: k.legacy,
					limits: k.kind == kindIntegration, scopes: names})
			}
		}
	}
	excepted, compared := 0, 0
	for _, p := range ps {
		a, la := p.actor, p.legacy
		// readOnly: the principal's narrowing lacks write and admin, the
		// owner decision's case, for an owner or an admin.
		readOnly := p.limits && !slices.Contains(p.scopes, "write") && !slices.Contains(p.scopes, "admin") &&
			(p.role == RoleOwner || p.role == RoleAdmin)
		check := func(what string, now, was, manages bool) {
			t.Helper()
			compared++
			if now == was {
				return
			}
			if manages && was && !now && readOnly {
				excepted++
				return
			}
			t.Errorf("%s: %s allowed %v, v0.14.0 %v", p.label, what, now, was)
		}
		for _, r := range roles {
			_, err := svc.CreateInvite(ctx, a, InviteRequest{Role: r})
			check("CreateInvite "+string(r), err == nil, legacyCreateInvite(la, legacyRole(r)), false)
			_, err = svc.SetMemberAccess(ctx, a, "eq-target-"+string(r), AccessRequest{Role: r})
			check("SetMemberRole "+string(r), err == nil, legacySetMemberRole(la, legacyRole(r)), false)
		}
		_, err := svc.RemoveMember(ctx, a, "eq-no-such-member")
		if err != nil && kindOf(err) != KindNotFound && kindOf(err) != KindForbidden {
			t.Fatalf("%s: RemoveMember: %v", p.label, err)
		}
		check("RemoveMember", kindOf(err) == KindNotFound, legacyRemoveMember(la), false)
		for _, sc := range []Scope{ScopeRead, ScopeDeploy, ScopeWrite, ScopeSecrets, ScopeBuilds, ScopeAdmin} {
			n++
			_, err := svc.CreateToken(ctx, a, TokenRequest{Name: fmt.Sprintf("c%d", n), Scopes: []Scope{sc}})
			check("CreateToken "+string(sc), err == nil, legacyCreateToken(la, sc, false), false)
		}
		for _, sc := range []Scope{ScopeRead, ScopeWrite, ScopeAdmin} {
			n++
			_, err := svc.CreateToken(ctx, a, TokenRequest{Name: fmt.Sprintf("c%d", n), Scopes: []Scope{sc}, Integration: true})
			check("CreateToken integration "+string(sc), err == nil, legacyCreateToken(la, sc, true), true)
		}
		ts, err := svc.Tokens(ctx, a)
		check("Tokens (others')", err == nil && slices.ContainsFunc(ts, func(v TokenView) bool { return v.ID == tokID }),
			legacySeesOthersTokens(la), true)
		err = svc.RevokeToken(ctx, a, tokID)
		check("RevokeToken (another's)", err == nil, legacyRevokesOthersToken(la), true)
		if err == nil {
			tokID = victimToken()
		}
		gs, err := svc.Grants(ctx, a)
		check("Grants (others')", err == nil && slices.ContainsFunc(gs, func(v GrantView) bool { return v.ID == grantID }),
			legacySeesOthersGrants(la), true)
		err = svc.RevokeGrant(ctx, a, grantID)
		check("RevokeGrant (another's)", err == nil, legacyRevokesOthersGrant(la), true)
		if err == nil {
			grantID = victimGrant()
		}
	}
	if excepted == 0 {
		t.Errorf("the exception %q matched nothing: remove it", exception)
	}
	if compared < 5000 {
		t.Errorf("compared only %d checks; the test is broken", compared)
	}
}
