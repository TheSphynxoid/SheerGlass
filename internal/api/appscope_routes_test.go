package api

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// routeScope is how TestAppScopedMemberSeesOnlyItsApp checks a route.
type routeScope int

const (
	// scopeApp: a route naming an app (in its path, or in its body for
	// the on-demand backups). On y it answers exactly as on an unknown app.
	scopeApp routeScope = iota + 1
	// scopeList: a list. 200, naming nothing of y's.
	scopeList
	// scopeRecord: a record by id. y's (and another person's) answer as an
	// unknown id does.
	scopeRecord
	// scopeOrg: an organisation route. 403, the permission at organisation
	// scope.
	scopeOrg
	// scopeMember: what a member does to their own credentials. Whatever
	// it answers, it names nothing of y's.
	scopeMember
	// scopeSkip: a route no member's token reaches (why says which).
	scopeSkip
	// scopeNowhere: a route admitting its permission at any scope, which
	// the member holds nowhere: 403 naming the permission alone, and
	// nothing of y's.
	scopeNowhere
)

// routeScopeCase is one route's case: kind, and what the request carries.
type routeScopeCase struct {
	kind routeScope
	why  string // scopeSkip: the reason
	// held: an app route whose permissions the member's role holds, so on
	// x it is neither refused nor not found.
	held  bool
	query string
	// body is the request body for the app (or the record id); nil sends
	// none.
	body func(arg string) string
	// ids are the records outside the member's scope (scopeRecord).
	ids []string
	// vars fill the path's other values.
	vars map[string]string
}

// scopePathVars fill a route's path values the case leaves unset.
var scopePathVars = map[string]string{
	"name": "KEY", "service": "web", "resource": "db", "job": "nightly", "volume": "media",
	"key": "domain", "zone": "zone-1", "account": "olga",
}

// scopePath is pattern's path with {app} or {id} as arg and the other
// values from c.vars, else scopePathVars.
func scopePath(pattern string, c routeScopeCase, arg string) string {
	_, path, _ := strings.Cut(pattern, " ")
	for {
		i := strings.Index(path, "{")
		if i < 0 {
			break
		}
		j := strings.Index(path[i:], "}") + i
		name, v := path[i+1:j], ""
		switch {
		case name == "app" && arg == "" && c.vars["app"] != "":
			v = c.vars["app"] // an organisation route naming an app
		case name == "app" || name == "id" && c.kind == scopeRecord:
			v = arg
		case c.vars[name] != "":
			v = c.vars[name]
		default:
			v = scopePathVars[name]
		}
		path = path[:i] + v + path[j+1:]
	}
	if c.query != "" {
		path += "?" + c.query
	}
	return path
}

func jsonBody(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// deeToken binds dee deployer on x alone, in the store, and returns a
// personal token of dee's carrying every scope: a refusal is the
// binding's, never the token's.
func (r *scopedReads) deeToken(t *testing.T) string {
	t.Helper()
	f := r.f
	if err := allApps(f.st, org).SetBindings(context.Background(), r.dee.Account, []store.RoleBinding{{RoleID: string(RoleDeployer),
		ScopeKind: store.ScopeKindApp, ScopeID: appIDOf(t, f.st, org, "x")}}); err != nil {
		t.Fatal(err)
	}
	return putToken(t, f.st, org, r.dee.Account, kindPersonal, "laptop",
		[]string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
}

// An app-scoped member (deployer on x alone, one personal token carrying
// every scope) is answered for y exactly as for an app that does not
// exist: the same 404, `app "y" not found`, on every app route, before
// any other refusal. On x it is served what its role holds. Lists name
// nothing of y's, y's records answer as unknown ones, and every
// organisation route is refused at organisation scope. Every route of
// routeTable has a case: a new one fails the test until it has.
func TestAppScopedMemberSeesOnlyItsApp(t *testing.T) {
	r := newScopedReads(t)
	f, svc := r.f, r.svc
	ctx := context.Background()
	svc.logsWait = 50 * time.Millisecond

	// x runs a job, so running it is served on x.
	xJobs := scopedSpec("x", "x.example.net") + `jobs:
  nightly:
    service: web
    command: ["true"]
    schedule: "0 4 * * *"
`
	if _, err := f.owner.Deploy(ctx, "x", xJobs, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "x")
	// x's database has its password, so a read-only query (db.read, which
	// dee's role holds) is served on x.
	if err := f.vault.Set(ctx, allApps(f.st, org), "x", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	// x's web has a domain override, so resetting it is served on x.
	if _, err := svc.SetDomain(ctx, r.owner, "x", "web", "x2.example.net", false); err != nil {
		t.Fatal(err)
	}

	tok := r.deeToken(t)
	all := allApps(f.st, org)

	// olga, an admin, has a token, an agent and a hold on y whose summary
	// is a canary: none of it reaches dee.
	const canary = "canary-o1-a2"
	olga := putMember(t, f.st, org, "olga", RoleAdmin, false)
	olgaTok, err := all.PutAPIToken(ctx, store.APIToken{Hash: hashToken("olga-token"), OrgID: org, AccountID: olga.ID,
		Kind: kindPersonal, Name: "olga-laptop", Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	olgaAgent := putAgent(t, f.st, org, olga.ID, []string{"read", "deploy"}, time.Time{})
	now := time.Now()
	const olgaHold = "hold-olga-y"
	if err := all.PutHold(ctx, store.ApprovalHold{ID: olgaHold, OrgID: org, GrantID: olgaAgent.GrantID, AccountID: olga.ID,
		Method: "Deploy", Pattern: "POST /v1/apps/{app}/deploy", Summary: "deploy y " + canary, RequestHash: "h",
		MaskedRequest: []byte(`{"path":{"app":"y"}}`), State: "pending", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}); err != nil {
		t.Fatal(err)
	}

	// olga's mute of y: dee never removes it, nor learns it exists.
	const olgaMute = "mute-olga-y"
	if err := all.PutNotifyMute(ctx, store.NotifyMute{ID: olgaMute, AccountID: olga.ID, AppID: appIDOf(t, f.st, org, "y"),
		CreatedAt: now}); err != nil {
		t.Fatal(err)
	}

	appBody := func(v func(app string) any) func(string) string {
		return func(app string) string { return jsonBody(v(app)) }
	}
	value := func(string) string { return `{"value":"v1"}` }
	skipNode := routeScopeCase{kind: scopeSkip, why: "a node's own route: a member's token is never a node's"}
	skipTokenless := routeScopeCase{kind: scopeSkip, why: "tokenless: the handler checks its own credential"}
	skipOperator := routeScopeCase{kind: scopeSkip, why: "an operator route: the operator flag, not a permission"}
	skipAccount := routeScopeCase{kind: scopeSkip, why: "an account route: it acts on the account, in no organisation"}
	org403 := routeScopeCase{kind: scopeOrg}
	cases := map[string]routeScopeCase{
		"GET /v1/info": {kind: scopeList},
		"POST /v1/apps/{app}/deploy": {kind: scopeApp, held: true,
			body: appBody(func(app string) any { return DeployRequest{Spec: strings.Replace(xJobs, "name: x", "name: "+app, 1)} })},
		"POST /v1/apps/{app}/redeploy": {kind: scopeApp, held: true, body: func(string) string { return `{}` }},
		// A rename frees and takes names in the whole organisation: refused
		// at organisation scope even on dee's own x.
		"GET /v1/apps/{app}/remove":                 {kind: scopeOrg, vars: map[string]string{"app": "x"}},
		"POST /v1/apps/{app}/remove":                {kind: scopeOrg, vars: map[string]string{"app": "x"}, body: func(string) string { return `{"plan":"sha256:x"}` }},
		"POST /v1/apps/{app}/rename":                {kind: scopeOrg, vars: map[string]string{"app": "x"}, body: func(string) string { return `{"name":"z"}` }},
		"GET /v1/apps/{app}/move":                   {kind: scopeOrg, vars: map[string]string{"app": "x"}, query: "to=acme"}, // a move too (app.move)
		"POST /v1/apps/{app}/move":                  {kind: scopeOrg, vars: map[string]string{"app": "x"}, body: func(string) string { return `{"to":"acme","plan":"sha256:x"}` }},
		"GET /v1/deployments/{id}":                  {kind: scopeRecord, ids: []string{r.yDep, "dep-shop-x"}},
		"GET /v1/apps":                              {kind: scopeList},
		"GET /v1/ps":                                {kind: scopeList},
		"GET /v1/apps/{app}":                        {kind: scopeApp, held: true},
		"GET /v1/apps/{app}/deployments":            {kind: scopeApp, held: true},
		"GET /v1/apps/{app}/secrets":                {kind: scopeApp, held: true},
		"GET /v1/apps/{app}/env":                    {kind: scopeApp, held: true},
		"PUT /v1/apps/{app}/env/{name}":             {kind: scopeApp, held: true, body: value},
		"DELETE /v1/apps/{app}/env/{name}":          {kind: scopeApp, held: true},
		"POST /v1/apps/{app}/env/confirm":           {kind: scopeApp, held: true, body: func(string) string { return `{"vars":[{"name":"web.NOTE","value_sha256":"00"}]}` }},
		"PUT /v1/apps/{app}/domains/{service}":      {kind: scopeApp, held: true, query: "dry_run=true", body: func(app string) string { return `{"value":"new.example.net"}` }},
		"DELETE /v1/apps/{app}/domains/{service}":   {kind: scopeApp, held: true, query: "dry_run=true"},
		"GET /v1/apps/{app}/access":                 {kind: scopeApp, held: true},
		"PUT /v1/apps/{app}/access/{service}":       {kind: scopeApp, held: true, query: "dry_run=true", body: func(string) string { return `{"allow":[{"ips":["203.0.113.0/24"]}]}` }},
		"DELETE /v1/apps/{app}/access/{service}":    {kind: scopeApp, held: true, query: "dry_run=true&from=stale"}, // x's web has no override to clear (404): a stale from is refused first, 409
		"PUT /v1/apps/{app}/secrets/{name}":         {kind: scopeApp, body: value},
		"GET /v1/apps/{app}/secrets/{name}/delete":  {kind: scopeApp},
		"DELETE /v1/apps/{app}/secrets/{name}":      {kind: scopeApp, query: "plan=sha256:x"},
		"POST /v1/apps/{app}/secrets/{name}/reveal": {kind: scopeApp},
		"POST /v1/apps/{app}/secrets/export":        {kind: scopeApp},
		"POST /v1/apps/{app}/db/query":              {kind: scopeApp, held: true, body: appBody(func(string) any { return DBQueryRequest{SQL: "select 1"} })},
		"POST /v1/apps/{app}/secrets/{name}/fill":   {kind: scopeApp},
		"GET /v1/apps/{app}/logs":                   {kind: scopeApp, held: true, query: "since=1m"},
		"GET /v1/apps/{app}/metrics":                {kind: scopeApp, held: true},
		"GET /v1/status":                            {kind: scopeList},
		"GET /v1/audit":                             {kind: scopeList},
		"GET /v1/audit/verify":                      org403,
		"GET /v1/audit/proof":                       org403,
		"POST /v1/recovery-key/confirm":             org403,
		"POST /v1/upgrades":                         skipOperator,
		"GET /v1/update":                            org403,
		"POST /v1/update":                           skipOperator,
		"POST /v1/update/check":                     skipOperator,
		"POST /v1/join-tokens":                      skipOperator,
		"POST /v1/nodes/register":                   skipTokenless,
		"GET /v1/nodes/{id}/assignment":             skipNode,
		"GET /v1/nodes/{id}/registry-login":         skipNode,
		"POST /v1/nodes/{id}/report":                skipNode,
		"GET /v1/backups":                           {kind: scopeList},
		"POST /v1/backups/run": {kind: scopeApp, held: true,
			body: appBody(func(app string) any { return BackupRunRequest{App: app, Resource: "db"} })},
		"POST /v1/backups/check": {kind: scopeApp, held: true,
			body: appBody(func(app string) any { return BackupRunRequest{App: app, Resource: "db"} })},
		"GET /v1/nodes/{id}/backup-requests": skipNode,
		"POST /v1/nodes/{id}/backups":        skipNode,
		"POST /v1/apps/{app}/resources/{resource}/import": {kind: scopeApp,
			body: appBody(func(string) any { return pgImportReq })},
		"GET /v1/imports/{id}":                      {kind: scopeRecord, ids: []string{r.yImport, "imp-shop-x"}},
		"POST /v1/nodes/{id}/imports":               skipNode,
		"POST /v1/apps/{app}/runs":                  {kind: scopeApp, held: true, body: appBody(func(string) any { return RunRequest{Service: "web", Command: []string{"true"}} })},
		"POST /v1/apps/{app}/jobs/{job}/run":        {kind: scopeApp, held: true},
		"GET /v1/apps/{app}/runs":                   {kind: scopeApp, held: true},
		"GET /v1/runs/{id}":                         {kind: scopeRecord, ids: []string{r.yRun, "rn-shop-x"}},
		"GET /v1/runs/{id}/output":                  {kind: scopeRecord, ids: []string{r.yRun, "rn-shop-x"}},
		"POST /v1/runs/{id}/stop":                   {kind: scopeRecord, ids: []string{r.yRun, "rn-shop-x"}},
		"GET /v1/nodes/{id}/runs":                   skipNode,
		"POST /v1/nodes/{id}/runs/{run}/started":    skipNode,
		"POST /v1/nodes/{id}/runs/{run}/output":     skipNode,
		"POST /v1/nodes/{id}/runs/{run}/finish":     skipNode,
		"GET /v1/apps/{app}/volumes/{volume}/files": {kind: scopeApp, query: "path=/"},
		"POST /v1/nodes/{id}/copies/{copy}":         skipNode,
		"POST /v1/nodes/{id}/logs/{req}":            skipNode,
		"GET /v1/nodes/{id}/cleanup":                skipNode,
		"GET /v1/nodes/{id}/cleanup/images":         skipNode,
		"POST /v1/nodes/{id}/cleanup":               skipNode,
		"POST /v1/nodes/{id}/audit-witness":         skipNode,
		"GET /v1/settings":                          org403,
		"GET /v1/settings/{key}":                    org403,
		"PUT /v1/settings":                          org403,
		"GET /v1/zones":                             org403,
		"GET /v1/dns":                               org403,
		"DELETE /v1/dns/{zone}/{id}":                {kind: scopeOrg, vars: map[string]string{"id": "rec-1"}},
		"POST /v1/orgs":                             org403,
		"PATCH /v1/org":                             org403,
		"DELETE /v1/org":                            org403,
		// The member list answers with the member alone.
		"GET /v1/org/members":                             {kind: scopeList},
		"GET /v1/roles":                                   {kind: scopeList},
		"PUT /v1/org/members/{account}":                   org403,
		"DELETE /v1/org/members/{account}":                org403,
		"POST /v1/org/nodes/{node}/approve-key":           {kind: scopeOrg, vars: map[string]string{"node": "box"}},
		"DELETE /v1/org/members/{account}/access":         org403,
		"POST /v1/org/leave":                              {kind: scopeMember}, // run last: dee leaves
		"POST /v1/org/invites":                            org403,
		"GET /v1/org/invites":                             org403,
		"DELETE /v1/org/invites/{id}":                     {kind: scopeOrg, vars: map[string]string{"id": "0123456789ab"}},
		"POST /v1/platform/invites":                       skipOperator,
		"GET /v1/platform/invites":                        skipOperator,
		"DELETE /v1/platform/invites/{id}":                skipOperator,
		"GET /v1/platform/orgs":                           skipOperator,
		"GET /v1/platform/accounts":                       skipOperator,
		"PUT /v1/platform/accounts/{account}/operator":    skipOperator,
		"POST /v1/platform/accounts/{account}/unlock":     skipOperator,
		"POST /v1/platform/accounts/{account}/reset-totp": skipOperator,
		"GET /v1/platform/audit":                          skipOperator,
		"GET /v1/platform/audit/verify":                   skipOperator,
		"GET /v1/platform/audit/proof":                    skipOperator,
		"POST /v1/platform/audit/accept":                  skipOperator,
		"PUT /v1/platform/secrets/{name}":                 skipOperator,
		"GET /v1/platform/secrets/{name}/delete":          skipOperator,
		"DELETE /v1/platform/secrets/{name}":              skipOperator,
		"GET /v1/platform/nodes":                          skipOperator,
		"GET /v1/platform/overview":                       skipOperator,
		"GET /v1/platform/nodes/{node}":                   skipOperator,
		"PUT /v1/platform/nodes/{node}/grants/{org}":      skipOperator,
		"DELETE /v1/platform/nodes/{node}/grants/{org}":   skipOperator,
		"GET /v1/platform/hosts":                          skipOperator,
		"GET /v1/platform/encryption":                     skipOperator,
		"GET /v1/platform/ps":                             skipOperator,
		"PUT /v1/platform/hosts/{host}":                   skipOperator,
		"DELETE /v1/platform/hosts/{host}":                skipOperator,
		"GET /v1/platform/notify/channels":                skipOperator,
		"POST /v1/platform/notify/channels":               skipOperator,
		"PATCH /v1/platform/notify/channels/{name}":       skipOperator,
		"DELETE /v1/platform/notify/channels/{name}":      skipOperator,
		"POST /v1/platform/notify/channels/{name}/test":   skipOperator,
		"POST /v1/platform/notify/channels/{name}/secret": skipOperator,
		"GET /v1/platform/cleanup":                        skipOperator,
		"POST /v1/platform/cleanup/{node}":                skipOperator,
		"POST /v1/platform/nodes/{node}/verifier-key":     skipOperator,
		"PUT /v1/backups/secrets/{name}":                  {kind: scopeOrg, body: value},
		"GET /v1/backups/secrets/{name}/delete":           org403,
		"DELETE /v1/backups/secrets/{name}":               {kind: scopeOrg, query: "plan=sha256:x"},
		"GET /v1/tokens":                                  {kind: scopeList},
		"POST /v1/tokens": {kind: scopeMember,
			body: appBody(func(string) any { return TokenRequest{Name: "mine", Scopes: []Scope{ScopeRead}} })},
		"DELETE /v1/tokens/{id}": {kind: scopeMember, vars: map[string]string{"id": olgaTok.ID}},
		"GET /v1/approvals/{id}": {kind: scopeRecord, ids: []string{olgaHold}},
		"GET /v1/grants":         {kind: scopeList},
		"DELETE /v1/grants/{id}": {kind: scopeMember, vars: map[string]string{"id": olgaAgent.GrantID}},
		// Notifications: channels are the organisation's; dee (a deployer)
		// reads the lists, and holds notify.manage nowhere.
		"GET /v1/notify/channels": {kind: scopeList},
		"POST /v1/notify/channels": {kind: scopeOrg, body: func(string) string {
			return `{"name":"ops","service":"slack","url":"slack://T00000000/B00000000/xyzSECRETxyzSECRETxyzSECR"}`
		}},
		"PATCH /v1/notify/channels/{name}":       {kind: scopeOrg, body: func(string) string { return `{"enabled":false}` }},
		"DELETE /v1/notify/channels/{name}":      org403,
		"POST /v1/notify/channels/{name}/test":   org403,
		"POST /v1/notify/channels/{name}/secret": org403,
		"GET /v1/notify/rules":                   {kind: scopeList},
		"PUT /v1/notify/rules/{name}":            {kind: scopeNowhere, body: func(string) string { return `{"apps":["y"],"roles":["owner"]}` }},
		"DELETE /v1/notify/rules/{name}":         {kind: scopeNowhere},
		// The person's own inbox and mutes: lists of their own rows; a
		// mute naming y answers as an unknown app, olga's as an unknown id.
		"GET /v1/notifications":                {kind: scopeList},
		"GET /v1/notifications/unread":         {kind: scopeList},
		"POST /v1/notifications/read":          {kind: scopeMember, body: func(string) string { return `{"all":true}` }},
		"GET /v1/notify/mutes":                 {kind: scopeList},
		"POST /v1/notify/mutes":                {kind: scopeApp, held: true, body: func(app string) string { return `{"app":"` + app + `"}` }},
		"DELETE /v1/notify/mutes/{id}":         {kind: scopeRecord, ids: []string{olgaMute}},
		"POST /v1/signin":                      skipTokenless,
		"POST /v1/invites/accept":              skipTokenless,
		"POST /v1/account/totp":                skipTokenless,
		"POST /v1/account/totp/rotate":         skipAccount,
		"POST /v1/account/totp/rotate/confirm": skipAccount,
		"POST /v1/account/password":            skipAccount,
		"POST /v1/account/join":                skipAccount,
		"POST /v1/account/org":                 skipAccount,
		"GET /v1/account/email":                skipAccount,
		"PUT /v1/account/email":                skipAccount,
		"POST /v1/account/email/verify":        skipAccount,
	}
	for _, rt := range routeTable {
		if _, ok := cases[rt.pattern]; !ok {
			t.Errorf("%s: no case", rt.pattern)
		}
	}
	for p := range cases {
		if !slices.Contains(Routes(), p) {
			t.Errorf("case %s: no such route", p)
		}
	}

	var bodies []string
	call := func(pattern string, c routeScopeCase, arg string) (int, string) {
		t.Helper()
		method, _, _ := strings.Cut(pattern, " ")
		body := ""
		if c.body != nil {
			body = c.body(arg)
		}
		code, _, b := f.call(t, tok, method, scopePath(pattern, c, arg), body, nil)
		bodies = append(bodies, pattern+" "+arg+": "+b)
		return code, b
	}
	leaks := []string{`"y"`, `\"y\"`, `"y/`, ` y/`, `sg-y-`, `y.example.net`, `value-of-y`, `y-disk`,
		r.yDep, r.yRun, r.yImport, "shop", canary, "olga"}
	noLeak := func(pattern, b string) {
		t.Helper()
		for _, m := range leaks {
			if strings.Contains(b, m) {
				t.Errorf("%s names %q: %s", pattern, m, b)
			}
		}
	}

	// A deploy that builds reads the registry from GET /v1/info: dee's
	// token and an owner's token limited to x read it; the base domain,
	// organisation state, is blank for both.
	otto := putMember(t, f.st, org, "otto", RoleOwner, false)
	ottoX, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := all.PutAPIToken(ctx, store.APIToken{Hash: hashToken(ottoX), OrgID: org, AccountID: otto.ID, Kind: kindPersonal,
		Name: "ci-x", Scopes: []string{"read", "deploy"}, Apps: []string{appIDOf(t, f.st, org, "x")}}); err != nil {
		t.Fatal(err)
	}
	for who, token := range map[string]string{"dee": tok, "otto's token limited to x": ottoX} {
		code, _, b := f.call(t, token, "GET", "/v1/info", "", nil)
		var info Info
		if code != http.StatusOK || json.Unmarshal([]byte(b), &info) != nil || info.Registry != "ghcr.io/example" ||
			info.Domain != "" {
			t.Errorf("%s: GET /v1/info = %d %s, want 200 with the registry and no domain", who, code, b)
		}
	}
	if info, err := svc.Info(ctx, r.owner); err != nil || info.Registry != "ghcr.io/example" || info.Domain != "example.com" {
		t.Errorf("the owner's Info = %+v, %v; want the registry and the domain", info, err)
	}

	// The approvals page lists a person's own holds: never olga's.
	if hs, err := svc.Approvals(ctx, r.dee); err != nil || strings.Contains(toJSON(t, hs), canary) {
		t.Errorf("dee's Approvals = %s, %v", toJSON(t, hs), err)
	}
	// The log is listed to dee; verifying the whole chain is not.
	if code, _, b := f.call(t, tok, "GET", "/v1/audit?verify=1", "", nil); code != http.StatusForbidden ||
		!strings.Contains(b, "audit.read permission at organisation scope") {
		t.Errorf("GET /v1/audit?verify=1 = %d %s, want 403 at organisation scope", code, b)
	}
	// An on-demand backup naming no app is the organisation's.
	for _, path := range []string{"/v1/backups/run", "/v1/backups/check"} {
		code, _, b := f.call(t, tok, "POST", path, `{"resource":"db"}`, nil)
		if code != http.StatusForbidden || !strings.Contains(b, "deploy permission at organisation scope") {
			t.Errorf("POST %s naming no app = %d %s, want 403 at organisation scope", path, code, b)
		}
	}

	const unknownApp, unknownID = "nosuchapp", "nosuch-0123456789"
	patterns := slices.Sorted(maps.Keys(cases))
	// Leaving ends dee's membership: last.
	patterns = append(slices.DeleteFunc(patterns, func(p string) bool { return p == "POST /v1/org/leave" }), "POST /v1/org/leave")
	for _, pattern := range patterns {
		c := cases[pattern]
		switch c.kind {
		case scopeApp:
			ucode, ubody := call(pattern, c, unknownApp)
			ycode, ybody := call(pattern, c, "y")
			want := jsonBody(ErrorBody{Error: `app "y" not found`, Code: CodeNotFound}) + "\n"
			if uwant := jsonBody(ErrorBody{Error: `app "` + unknownApp + `" not found`, Code: CodeNotFound}) + "\n"; ucode != http.StatusNotFound || ubody != uwant {
				t.Errorf("%s on an unknown app = %d %s, want 404 %s", pattern, ucode, ubody, uwant)
			}
			if ycode != ucode || ybody != want {
				t.Errorf("%s on y = %d %s, want %d %s as for an unknown app", pattern, ycode, ybody, ucode, want)
			}
			xcode, xbody := call(pattern, c, "x")
			switch {
			case c.held && (xcode == http.StatusNotFound || xcode == http.StatusForbidden):
				t.Errorf("%s on x = %d %s, want it served", pattern, xcode, xbody)
			case !c.held && (xcode != http.StatusForbidden || strings.Contains(xbody, "organisation scope")):
				t.Errorf("%s on x = %d %s, want 403 naming the permission alone", pattern, xcode, xbody)
			}
			noLeak(pattern, xbody)
		case scopeList:
			code, b := call(pattern, c, "")
			if code != http.StatusOK {
				t.Errorf("%s = %d %s, want 200", pattern, code, b)
			}
			noLeak(pattern, b)
		case scopeRecord:
			ucode, ubody := call(pattern, c, unknownID)
			if ucode != http.StatusNotFound {
				t.Errorf("%s of an unknown id = %d %s, want 404", pattern, ucode, ubody)
			}
			for _, id := range c.ids {
				code, b := call(pattern, c, id)
				if code != ucode || b != strings.ReplaceAll(ubody, unknownID, id) {
					t.Errorf("%s(%s) = %d %s, want %d %s as for an unknown id", pattern, id, code, b, ucode, ubody)
				}
			}
		case scopeOrg:
			code, b := call(pattern, c, "")
			if code != http.StatusForbidden || !strings.Contains(b, "at organisation scope") {
				t.Errorf("%s = %d %s, want 403 at organisation scope", pattern, code, b)
			}
			noLeak(pattern, b)
		case scopeMember:
			_, b := call(pattern, c, "")
			noLeak(pattern, b)
			// Nothing dee does to credentials reaches olga's.
			if _, err := f.st.APIToken(ctx, hashToken("olga-token")); err != nil {
				t.Errorf("after %s, olga's token: %v", pattern, err)
			}
			if _, err := f.st.Grant(ctx, olgaAgent.GrantID); err != nil {
				t.Errorf("after %s, olga's grant: %v", pattern, err)
			}
		case scopeNowhere:
			code, b := call(pattern, c, "")
			if code != http.StatusForbidden || strings.Contains(b, "organisation scope") || !strings.Contains(b, "permission") {
				t.Errorf("%s = %d %s, want 403 naming the permission alone", pattern, code, b)
			}
			noLeak(pattern, b)
		case scopeSkip:
			if c.why == "" {
				t.Errorf("%s: skipped with no reason", pattern)
			}
		default:
			t.Errorf("%s: no kind", pattern)
		}
	}
	for _, b := range bodies {
		if strings.Contains(b, canary) {
			t.Errorf("a response carries the hold's summary: %s", b)
		}
	}
}

// The service methods that name an app check it themselves, whoever calls
// them (the UI, a later route): for an app-scoped member, an app outside
// its scope answers as an unknown app does, byte for byte once the name is
// the same, before anything about the app is looked up (a backup job, a
// deployed resource, a secret, the telemetry store). ada is admin on x
// alone.
func TestScopedMethodsAnswerAnAppOutsideAsUnknown(t *testing.T) {
	r := newScopedReads(t)
	f, svc := r.f, r.svc
	ctx := context.Background()
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	xBinding := []store.RoleBinding{{RoleID: string(RoleAdmin), ScopeKind: store.ScopeKindApp, ScopeID: appIDOf(t, f.st, org, "x")}}
	if err := allApps(f.st, org).SetBindings(ctx, ada.Account, xBinding); err != nil {
		t.Fatal(err)
	}
	ada.Access.Bindings = []authz.Binding{{Role: RoleAdmin,
		Scope: authz.BindingScope{Kind: authz.ScopeApp, App: appIDOf(t, f.st, org, "x")}}}
	ada.SessionHash = "sh-ada"
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, ada.SessionHash, 1, 1, ada.Account); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetReauth(ctx, ada.SessionHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	// fill is ada's fill-in hold for app's secret KEY, answered.
	holds := 0
	fill := func(app string) error {
		holds++
		id := fmt.Sprintf("hold-fill-%d", holds)
		holdOf(t, f, ada.Account, id, fillMethod, HeldRequest{Pattern: "POST /v1/apps/{app}/secrets/{name}/fill",
			Path: map[string]string{"app": app, "name": "KEY"}})
		_, err := svc.FillSecret(ctx, ada, ada.SessionHash, id, "filled-value")
		return err
	}
	calls := map[string]func(app string) error{
		"RunBackup": func(app string) error {
			_, err := svc.RunBackup(ctx, ada, BackupRunRequest{App: app, Resource: "db"})
			return err
		},
		"CheckBackup": func(app string) error {
			_, err := svc.CheckBackup(ctx, ada, BackupRunRequest{App: app, Resource: "db"})
			return err
		},
		// An import from a container needs the operator flag
		// (TestImportFromNodeSourcesOnlyForOperators), which widens no scope.
		"Import": func(app string) error {
			op := ada
			op.Operator = true
			_, err := svc.Import(ctx, op, app, "db", pgImportReq)
			return err
		},
		"Logs": func(app string) error {
			rc, err := svc.Logs(ctx, ada, app, "", time.Minute, false)
			if err == nil {
				rc.Close()
			}
			return err
		},
		"Metrics":       func(app string) error { _, err := svc.Metrics(ctx, ada, app); return err },
		"MetricsSeries": func(app string) error { _, err := svc.MetricsSeries(ctx, ada, app, time.Hour); return err },
		"RevealSecret":  func(app string) error { _, err := svc.RevealSecret(ctx, ada, app, "KEY"); return err },
		// Copying from another app's secret reads it with ada's rights.
		"SetSecret from": func(app string) error {
			_, err := svc.SetSecret(withSecretRef(ctx, app+"/KEY"), ada, "x", "COPY", "")
			return err
		},
		"FillSecret": fill,
	}
	svc.logsWait = 50 * time.Millisecond
	const unknownApp = "nosuchapp"
	for _, name := range slices.Sorted(maps.Keys(calls)) {
		unknown := calls[name](unknownApp)
		if kindOf(unknown) != KindNotFound || unknown.Error() != `app "`+unknownApp+`" not found` {
			t.Errorf("%s on an unknown app: %v, want KindNotFound app not found", name, unknown)
			continue
		}
		y := calls[name]("y")
		if want := strings.ReplaceAll(unknown.Error(), unknownApp, "y"); y == nil || y.Error() != want || kindOf(y) != KindNotFound {
			t.Errorf("%s on y = %v, want %q as for an unknown app", name, y, want)
		}
		if err := calls[name]("x"); err != nil && (kindOf(err) == KindNotFound || kindOf(err) == KindForbidden) {
			t.Errorf("%s on x = %v, want it served", name, err)
		}
	}
	// TelemetryOn names no app: anyone reading an app may ask it.
	if _, err := svc.TelemetryOn(ctx, ada); err != nil {
		t.Errorf("ada's TelemetryOn: %v", err)
	}
	if got, err := f.vault.Resolve(ctx, allApps(f.st, org), "y", "KEY"); err != nil || got != "value-of-y" {
		t.Errorf("y's KEY = %q, %v: a fill outside the scope changed it", got, err)
	}
}

// A refused on-demand backup is audited, as the route's refusals are,
// now that its app check is the method's: one auth.refuse for y and one
// for an unknown app, the same row but for the name in Data (the entry's
// own app is empty either way), and one for a request naming no app.
func TestRefusedBackupRunsAreAudited(t *testing.T) {
	r := newScopedReads(t)
	f := r.f
	tok := r.deeToken(t)
	refusals := func() []audit.Entry {
		t.Helper()
		var out []audit.Entry
		for _, e := range auditEntriesAll(t, f, org) {
			if e.Action == "auth.refuse" {
				out = append(out, e)
			}
		}
		return out
	}
	shape := func(e audit.Entry) string {
		return fmt.Sprintf("%s|%s|%s|%s|%s|%v|%s", e.Actor, e.Target, e.App, e.AppID, e.Source, e.Data["permission"], e.Data["app"])
	}
	for _, route := range []string{"/v1/backups/run", "/v1/backups/check"} {
		got := map[string]audit.Entry{}
		for _, app := range []string{"y", "nosuchapp", ""} {
			before := len(refusals())
			code, _, b := f.call(t, tok, "POST", route, jsonBody(BackupRunRequest{App: app, Resource: "db"}), nil)
			if code != http.StatusNotFound && code != http.StatusForbidden {
				t.Fatalf("POST %s app %q = %d %s, want a refusal", route, app, code, b)
			}
			es := refusals()
			if len(es) != before+1 {
				t.Fatalf("POST %s app %q wrote %d auth.refuse entries, want 1", route, app, len(es)-before)
			}
			e := es[len(es)-1]
			if e.Target != "POST "+route || e.Data["permission"] != "deploy" || e.Data["app"] != app || e.App != "" || e.AppID != "" {
				t.Errorf("POST %s app %q refusal = %+v", route, app, e)
			}
			got[app] = e
		}
		y, unknown := shape(got["y"]), shape(got["nosuchapp"])
		if strings.ReplaceAll(unknown, "nosuchapp", "y") != y {
			t.Errorf("POST %s: y's refusal %s, an unknown app's %s: not the same row", route, y, unknown)
		}
	}
	// x is dee's: served, nothing refused.
	before := len(refusals())
	if code, _, b := f.call(t, tok, "POST", "/v1/backups/run", jsonBody(BackupRunRequest{App: "x", Resource: "db"}), nil); code != http.StatusOK {
		t.Errorf("POST /v1/backups/run on x = %d %s", code, b)
	}
	if n := len(refusals()); n != before {
		t.Errorf("a served backup wrote %d auth.refuse entries", n-before)
	}
}
