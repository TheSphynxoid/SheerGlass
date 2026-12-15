package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// fakeGitHub is GitHub's public REST API as a trust rule's creation asks
// it: GET /repos/{owner}/{repo}, answered from answers (path to status and
// body; a path not there is a 404), each request counted.
type fakeGitHub struct {
	*httptest.Server
	mu      sync.Mutex
	answers map[string]ghAnswer
	asked   []string
	// onAsk, when set, runs as each request arrives, before it is
	// answered: what happens meanwhile, between a rule's read and its put.
	onAsk func(path string)
}

type ghAnswer struct {
	status int
	body   string
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	g := &fakeGitHub{answers: map[string]ghAnswer{}}
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.asked = append(g.asked, r.Method+" "+r.URL.Path)
		a, ok := g.answers[r.URL.Path]
		onAsk := g.onAsk
		g.mu.Unlock()
		if onAsk != nil {
			onAsk(r.URL.Path)
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("the repository lookup sent credentials")
		}
		if !ok {
			a = ghAnswer{http.StatusNotFound, `{"message":"Not Found"}`}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(a.status)
		io.WriteString(w, a.body)
	}))
	t.Cleanup(g.Close)
	return g
}

func (g *fakeGitHub) answer(path string, status int, body string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.answers[path] = ghAnswer{status, body}
}

func (g *fakeGitHub) requests() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.asked)
}

// recordedRepo is the recorded answer for acme/shop: repository id
// 812345678, owner id 98765432 (invented).
func recordedRepo(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../github/testdata/repo-public.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const (
	shopRepoID  = "812345678"
	shopOwnerID = "98765432"
	ciHost      = "sg.example.net"
)

// ciRig is a server with a fake GitHub, the apps shop and blog, and dana,
// an owner with a confirmed authenticator and a personal token carrying
// every scope.
type ciRig struct {
	f      *fixture
	clock  *testClock
	svc    *Service
	gh     *fakeGitHub
	dana   string // account id
	secret []byte
	tok    string
	cl     *Client
}

func newCIRig(t *testing.T, settings map[string]any) *ciRig {
	t.Helper()
	ctx := context.Background()
	gh := newFakeGitHub(t)
	gh.answer("/repos/acme/shop", http.StatusOK, recordedRepo(t))
	clock := &testClock{t: time.Now().UTC().Truncate(time.Second)}
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) {
		c.Now = clock.Now
		c.GitHubAPI = gh.URL
		c.Settings["public.hostname"] = ciHost
		for k, v := range settings {
			c.Settings[k] = v
		}
	})
	for _, app := range []string{"shop", "blog"} {
		if _, err := f.owner.Deploy(ctx, app, strings.Replace(blogSpec, "name: blog", "name: "+app, 1), nil); err != nil {
			t.Fatal(err)
		}
	}
	id, secret := newAccount(t, f, clock, "dana", danaPassword, RoleOwner)
	tok := putToken(t, f.st, org, id, kindPersonal, "laptop", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	return &ciRig{f: f, clock: clock, svc: f.srv.Service(), gh: gh, dana: id, secret: secret, tok: tok, cl: testClient(t, f.http.URL, tok)}
}

// code is dana's next authenticator code: the clock moves to a new step
// first, since a step's code is accepted once.
func (r *ciRig) code() string {
	r.clock.Add(30 * time.Second)
	return totpAt(r.secret, r.clock.Now())
}

// wrongCode is a code of the current step that is not dana's.
func (r *ciRig) wrongCode() string {
	r.clock.Add(30 * time.Second)
	c := []byte(totpAt(r.secret, r.clock.Now()))
	c[0] = '0' + (c[0]-'0'+1)%10
	return string(c)
}

// actor is the actor of token tok.
func (r *ciRig) actor(t *testing.T, tok string) Actor {
	t.Helper()
	a, err := r.svc.Authenticate(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// call sends method path with body (JSON text, "" for none) under tok,
// answering the status and the body.
func (r *ciRig) call(t *testing.T, tok, method, path, body string) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, r.f.http.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := r.f.http.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func shopRule(name string) CIRuleRequest {
	return CIRuleRequest{Name: name, Repository: "acme/shop", Refs: []string{"refs/heads/main"},
		Workflow: ".github/workflows/deploy.yml", Apps: []string{"shop"}}
}

func withCode(req CIRuleRequest, code string) CIRuleRequest {
	req.Code = code
	return req
}

// ciAudit is org's audit entries of action.
func ciAudit(t *testing.T, f *fixture, orgID, action string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, orgID), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// ruleFields are the keys every ci.rule.* entry carries: every field of
// the rule.
var ruleFields = []string{"id", "name", "version", "repository", "repository_id", "owner_id", "pinned", "refs", "workflow",
	"environment", "job_workflow_ref", "job_workflow_sha", "events", "self_hosted", "all_apps", "apps", "mode",
	"image_sources", "max_per_hour", "expires_at", "enabled", "disabled_reason"}

func wantRuleFields(t *testing.T, what string, e audit.Entry) {
	t.Helper()
	for _, k := range ruleFields {
		if _, ok := e.Data[k]; !ok {
			t.Errorf("%s: entry data has no %q: %v", what, k, e.Data)
		}
	}
}

const ciCodeRequired = "forbidden: a current authenticator code is required"

func TestCIRuleCRUD(t *testing.T) {
	r := newCIRig(t, map[string]any{"public.mode": "direct"})
	ctx := context.Background()

	created, err := r.cl.CreateCIRule(ctx, withCode(shopRule("deploy-shop"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Name != "deploy-shop" || created.Version != 1 || !created.Pinned ||
		created.RepositoryID != shopRepoID || created.OwnerID != shopOwnerID || created.Repository != "acme/shop" {
		t.Errorf("created = %+v", created)
	}
	if !slices.Equal(created.Apps, []string{"shop"}) || !slices.Equal(created.Events, []string{"push", "workflow_dispatch", "release"}) ||
		created.MaxPerHour != 30 || created.Mode != "images" || !created.Enabled || created.CreatedBy != "dana" ||
		created.Audience != "https://"+ciHost+"/ci" || created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Errorf("created = %+v", created)
	}
	es := ciAudit(t, r.f, org, "ci.rule.create")
	if len(es) != 1 || es[0].Target != "deploy-shop" || es[0].Actor != "dana" {
		t.Fatalf("ci.rule.create entries = %+v", es)
	}
	wantRuleFields(t, "create", es[0])
	if es[0].Data["repository_id"] != shopRepoID || es[0].Data["version"] != float64(1) {
		t.Errorf("create data = %v", es[0].Data)
	}

	list, err := r.cl.CIRules(ctx)
	if err != nil || len(list) != 1 || list[0].ID != created.ID {
		t.Fatalf("list = %+v, %v", list, err)
	}
	shown, err := r.cl.CIRule(ctx, created.ID)
	if err != nil || shown.Name != "deploy-shop" || shown.Version != 1 {
		t.Fatalf("show = %+v, %v", shown, err)
	}

	up := shopRule("deploy-shop")
	up.Apps = []string{"shop", "blog"}
	up.Refs = []string{"refs/heads/main", "refs/tags/v*"}
	up.Environment = "production"
	up.Mode = "spec"
	up.MaxPerHour = 12
	updated, err := r.cl.UpdateCIRule(ctx, created.ID, withCode(up, r.code()))
	if err != nil {
		t.Fatal(err)
	}
	if updated.Version != 2 || updated.Mode != "spec" || updated.MaxPerHour != 12 || updated.Environment != "production" ||
		!slices.Equal(updated.Apps, []string{"blog", "shop"}) || !updated.Pinned || updated.RepositoryID != shopRepoID ||
		!updated.CreatedAt.Equal(created.CreatedAt) || updated.CreatedBy != "dana" {
		t.Errorf("updated = %+v", updated)
	}
	es = ciAudit(t, r.f, org, "ci.rule.update")
	if len(es) != 1 {
		t.Fatalf("ci.rule.update entries = %+v", es)
	}
	wantRuleFields(t, "update", es[0])
	if es[0].Data["version_before"] != float64(1) || es[0].Data["version"] != float64(2) || es[0].Data["mode"] != "spec" {
		t.Errorf("update data = %v", es[0].Data)
	}

	// Apps are stored by id: a rename shows the new name.
	markDone(t, r.f, "shop")
	if _, err := r.f.owner.RenameApp(ctx, "shop", "store"); err != nil {
		t.Fatal(err)
	}
	shown, err = r.cl.CIRule(ctx, created.ID)
	if err != nil || !slices.Equal(shown.Apps, []string{"blog", "store"}) {
		t.Errorf("after the rename: apps %v, %v; want blog and store", shown.Apps, err)
	}

	if err := r.cl.DeleteCIRule(ctx, created.ID, r.code()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.cl.CIRule(ctx, created.ID); kindOfHTTP(err) != http.StatusNotFound {
		t.Errorf("show after delete: %v, want 404", err)
	}
	es = ciAudit(t, r.f, org, "ci.rule.delete")
	if len(es) != 1 || es[0].Target != "deploy-shop" {
		t.Fatalf("ci.rule.delete entries = %+v", es)
	}
	wantRuleFields(t, "delete", es[0])
	if list, err := r.cl.CIRules(ctx); err != nil || len(list) != 0 {
		t.Errorf("list after delete = %+v, %v", list, err)
	}
}

// The audience is the default organisation's public hostname, and empty
// while the public entry is off.
func TestCIRuleAudienceNeedsThePublicEntry(t *testing.T) {
	r := newCIRig(t, nil) // public.mode off
	ctx := context.Background()
	v, err := r.cl.CreateCIRule(ctx, withCode(shopRule("deploy-shop"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	if v.Audience != "" {
		t.Errorf("audience with the public entry off = %q, want none", v.Audience)
	}
}

func TestCIRuleNeedsCode(t *testing.T) {
	r := newCIRig(t, nil)
	ctx := context.Background()
	a := r.actor(t, r.tok)
	kept, err := r.svc.CreateCIRule(ctx, a, withCode(shopRule("kept"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	ghBefore := len(r.gh.requests())
	for _, code := range []string{"", "wrong"} {
		c := func() string {
			if code == "" {
				return ""
			}
			return r.wrongCode()
		}
		_, err := r.svc.CreateCIRule(ctx, a, withCode(shopRule("new-rule"), c()))
		wantRefusal(t, "create, code "+code, err, KindForbidden, ciCodeRequired)
		up := shopRule("kept")
		up.Mode = "spec"
		_, err = r.svc.UpdateCIRule(ctx, a, kept.ID, withCode(up, c()))
		wantRefusal(t, "update, code "+code, err, KindForbidden, ciCodeRequired)
		wantRefusal(t, "delete, code "+code, r.svc.DeleteCIRule(ctx, a, kept.ID, c()), KindForbidden, ciCodeRequired)
	}
	rules, err := r.svc.CIRules(ctx, a)
	if err != nil || len(rules) != 1 || rules[0].Version != 1 || rules[0].Mode != "images" {
		t.Errorf("rules after refusals = %+v, %v; want kept alone, unchanged", rules, err)
	}
	if n := len(r.gh.requests()); n != ghBefore {
		t.Errorf("GitHub asked %d times by refused requests", n-ghBefore)
	}
	for _, action := range []string{"ci.rule.update", "ci.rule.delete"} {
		if es := ciAudit(t, r.f, org, action); len(es) != 0 {
			t.Errorf("%s written by a refused request: %+v", action, es)
		}
	}
	if es := ciAudit(t, r.f, org, "ci.rule.create"); len(es) != 1 {
		t.Errorf("ci.rule.create entries = %d, want 1 (kept's)", len(es))
	}
	// Over HTTP: a 403 with the same text.
	code, body := r.call(t, r.tok, http.MethodPost, "/v1/ci/rules", jsonBody(shopRule("over-http")))
	if code != http.StatusForbidden || !strings.Contains(body, ciCodeRequired) {
		t.Errorf("POST without a code = %d %s", code, body)
	}
	code, body = r.call(t, r.tok, http.MethodDelete, "/v1/ci/rules/"+kept.ID, "")
	if code != http.StatusForbidden || !strings.Contains(body, ciCodeRequired) {
		t.Errorf("DELETE without a body = %d %s", code, body)
	}

	// The legacy owner and an integration token have no account: no code
	// is theirs to give.
	_, err = r.svc.CreateCIRule(ctx, OwnerActor(org, SourceCLI), withCode(shopRule("by-owner"), r.code()))
	wantRefusal(t, "the legacy owner", err, KindForbidden, ciCodeRequired)
}

// Five wrong codes lock the account, as five wrong sign-ins do: a right
// code is refused then, and so is a sign-in.
func TestCIRuleWrongCodesLockTheAccount(t *testing.T) {
	r := newCIRig(t, nil)
	ctx := context.Background()
	a := r.actor(t, r.tok)
	for i := range 5 {
		_, err := r.svc.CreateCIRule(ctx, a, withCode(shopRule("x"), r.wrongCode()))
		wantRefusal(t, fmt.Sprintf("wrong code %d", i), err, KindForbidden, ciCodeRequired)
	}
	_, err := r.svc.CreateCIRule(ctx, a, withCode(shopRule("x"), r.code()))
	wantKind(t, "a right code on a locked account", err, KindForbidden)
	if !strings.Contains(err.Error(), "too many wrong codes") {
		t.Errorf("locked: %q", err)
	}
	acc, err := r.f.st.Account(ctx, r.dana)
	if err != nil || !acc.LockedUntil.After(r.clock.Now()) {
		t.Errorf("account locked_until = %v (%v), want a lock", acc.LockedUntil, err)
	}
	if _, err := r.svc.SignIn(ctx, SignInRequest{Account: "dana", Password: danaPassword, TOTP: r.code(), Addr: addrA}); !errors.Is(err, errNoToken) {
		t.Errorf("sign-in on the locked account: %v, want errNoToken", err)
	}
	if rules, _ := r.svc.CIRules(ctx, a); len(rules) != 0 {
		t.Errorf("rules = %+v", rules)
	}
}

func TestCIRulesNeverForAgents(t *testing.T) {
	r := newCIRig(t, nil)
	ctx := context.Background()
	kept, err := r.cl.CreateCIRule(ctx, withCode(shopRule("kept"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	agent := putAgent(t, r.f.st, org, r.dana, []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/ci/rules", jsonBody(withCode(shopRule("by-agent"), r.code()))},
		{http.MethodPut, "/v1/ci/rules/" + kept.ID, jsonBody(withCode(shopRule("kept"), r.code()))},
		{http.MethodDelete, "/v1/ci/rules/" + kept.ID, jsonBody(CodeRequest{Code: r.code()})},
	} {
		code, body := r.call(t, agent.Token, c.method, c.path, c.body)
		if code != http.StatusForbidden || !strings.Contains(body, "agents cannot manage CI trust rules; ask the person to do it") ||
			strings.Contains(body, "approval_required") {
			t.Errorf("%s %s by an agent = %d %s, want the agents refusal", c.method, c.path, code, body)
		}
	}
	if hs, err := allApps(r.f.st, org).Holds(ctx, ""); err != nil || len(hs) != 0 {
		t.Errorf("holds = %+v, %v; want none", hs, err)
	}
	refusals := ciAudit(t, r.f, org, "auth.refuse")
	if len(refusals) != 3 {
		t.Errorf("auth.refuse entries = %+v, want one per write", refusals)
	}
	for _, e := range refusals {
		if e.Data["permission"] != "agent" || e.Source != audit.SourceOAuth {
			t.Errorf("auth.refuse = %+v, want permission agent, source oauth", e)
		}
	}
	rules, err := r.cl.CIRules(ctx)
	if err != nil || len(rules) != 1 || rules[0].Version != 1 {
		t.Errorf("rules = %+v, %v; want kept alone at version 1", rules, err)
	}
	// An agent may read the rules (org.read).
	if code, body := r.call(t, agent.Token, http.MethodGet, "/v1/ci/rules", ""); code != http.StatusOK || !strings.Contains(body, kept.ID) {
		t.Errorf("an agent's list = %d %s", code, body)
	}
}

func TestCIRulesNeedCIManage(t *testing.T) {
	r := newCIRig(t, nil)
	ctx := context.Background()
	kept, err := r.cl.CreateCIRule(ctx, withCode(shopRule("kept"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	all := allApps(r.f.st, org)
	every := []string{"read", "deploy", "write", "secrets", "admin"}
	dep := putMember(t, r.f.st, org, "dep", RoleDeployer, false)
	depTok := putToken(t, r.f.st, org, dep.ID, kindPersonal, "dep", every, time.Time{})
	viewer := putMember(t, r.f.st, org, "vic", RoleViewer, false)
	viewerTok := putToken(t, r.f.st, org, viewer.ID, kindPersonal, "vic", every, time.Time{})
	appAdmin := putMember(t, r.f.st, org, "ada", RoleAdmin, false)
	if err := all.SetBindings(ctx, appAdmin.ID, []store.RoleBinding{{RoleID: string(RoleAdmin), ScopeKind: store.ScopeKindApp,
		ScopeID: appIDOf(t, r.f.st, org, "shop")}}); err != nil {
		t.Fatal(err)
	}
	appAdminTok := putToken(t, r.f.st, org, appAdmin.ID, kindPersonal, "ada", every, time.Time{})

	writes := []struct{ method, path, body string }{
		{http.MethodPost, "/v1/ci/rules", jsonBody(withCode(shopRule("new"), "123456"))},
		{http.MethodPut, "/v1/ci/rules/" + kept.ID, jsonBody(withCode(shopRule("kept"), "123456"))},
		{http.MethodDelete, "/v1/ci/rules/" + kept.ID, jsonBody(CodeRequest{Code: "123456"})},
	}
	for who, tok := range map[string]string{"a deployer": depTok, "an admin on one app": appAdminTok, "a viewer": viewerTok} {
		for _, w := range writes {
			if code, body := r.call(t, tok, w.method, w.path, w.body); code != http.StatusForbidden || !strings.Contains(body, "ci.manage") {
				t.Errorf("%s %s by %s = %d %s, want 403 naming ci.manage", w.method, w.path, who, code, body)
			}
		}
	}
	for who, tok := range map[string]string{"a deployer": depTok, "a viewer": viewerTok} {
		if code, body := r.call(t, tok, http.MethodGet, "/v1/ci/rules", ""); code != http.StatusOK || !strings.Contains(body, kept.ID) {
			t.Errorf("list by %s = %d %s", who, code, body)
		}
		if code, _ := r.call(t, tok, http.MethodGet, "/v1/ci/rules/"+kept.ID, ""); code != http.StatusOK {
			t.Errorf("show by %s = %d", who, code)
		}
	}
	for _, path := range []string{"/v1/ci/rules", "/v1/ci/rules/" + kept.ID} {
		if code, body := r.call(t, appAdminTok, http.MethodGet, path, ""); code != http.StatusForbidden || strings.Contains(body, kept.ID) {
			t.Errorf("GET %s by an admin on one app = %d %s, want 403", path, code, body)
		}
	}
	if rules, err := r.cl.CIRules(ctx); err != nil || len(rules) != 1 || rules[0].Version != 1 {
		t.Errorf("rules = %+v, %v", rules, err)
	}
}

func TestCIRulesScopedToOrg(t *testing.T) {
	r := newCIRig(t, nil)
	ctx := context.Background()
	acme, err := r.f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := allApps(r.f.st, acme.ID).EnsureApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	erinID, erinSecret := newAccount(t, r.f, r.clock, "erin", danaPassword, RoleViewer)
	if err := allApps(r.f.st, acme.ID).SetMember(ctx, erinID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	erinTok := putToken(t, r.f.st, acme.ID, erinID, kindPersonal, "erin", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	erin := r.actor(t, erinTok)
	dana := r.actor(t, r.tok)
	erinCode := func() string {
		r.clock.Add(30 * time.Second)
		return totpAt(erinSecret, r.clock.Now())
	}

	ours, err := r.svc.CreateCIRule(ctx, dana, withCode(shopRule("deploy-shop"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := r.svc.CreateCIRule(ctx, erin, withCode(shopRule("deploy-shop"), erinCode()))
	if err != nil {
		t.Fatal(err)
	}
	for who, c := range map[string]struct {
		a    Actor
		want string
	}{"dana": {dana, ours.ID}, "erin": {erin, theirs.ID}} {
		rules, err := r.svc.CIRules(ctx, c.a)
		if err != nil || len(rules) != 1 || rules[0].ID != c.want {
			t.Errorf("%s's list = %+v, %v; want only %s", who, rules, err, c.want)
		}
	}
	_, unknownErr := r.svc.CIRule(ctx, dana, "cr-unknown")
	wantRefusal(t, "an unknown id", unknownErr, KindNotFound, `no CI rule "cr-unknown"`)
	want := fmt.Sprintf("no CI rule %q", theirs.ID)
	_, err = r.svc.CIRule(ctx, dana, theirs.ID)
	wantRefusal(t, "show another organisation's rule", err, KindNotFound, want)
	if err.Error() != want {
		t.Errorf("show another organisation's rule: %q, want %q", err, want)
	}
	_, err = r.svc.UpdateCIRule(ctx, dana, theirs.ID, withCode(shopRule("taken-over"), r.code()))
	wantRefusal(t, "update another organisation's rule", err, KindNotFound, want)
	if err.Error() != want {
		t.Errorf("update another organisation's rule: %q, want %q", err, want)
	}
	err = r.svc.DeleteCIRule(ctx, dana, theirs.ID, r.code())
	wantRefusal(t, "delete another organisation's rule", err, KindNotFound, want)
	// Over HTTP too.
	code, body := r.call(t, r.tok, http.MethodGet, "/v1/ci/rules/"+theirs.ID, "")
	var answer struct{ Error, Code string }
	if json.Unmarshal([]byte(body), &answer); code != http.StatusNotFound || answer.Error != want || answer.Code != "not_found" {
		t.Errorf("GET another organisation's rule = %d %s", code, body)
	}
	got, err := r.svc.CIRule(ctx, erin, theirs.ID)
	if err != nil || got.Version != 1 || got.Name != "deploy-shop" {
		t.Errorf("erin's rule after dana's tries = %+v, %v", got, err)
	}
	if es := ciAudit(t, r.f, acme.ID, "ci.rule.create"); len(es) != 1 || es[0].Actor != "erin" {
		t.Errorf("acme's ci.rule.create = %+v", es)
	}
}

func TestCIRulePublicRepoPinned(t *testing.T) {
	r := newCIRig(t, nil)
	ctx := context.Background()
	v, err := r.svc.CreateCIRule(ctx, r.actor(t, r.tok), withCode(shopRule("deploy-shop"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	if !v.Pinned || v.RepositoryID != shopRepoID || v.OwnerID != shopOwnerID {
		t.Errorf("view = %+v, want pinned to %s/%s", v, shopRepoID, shopOwnerID)
	}
	if got := r.gh.requests(); !slices.Equal(got, []string{"GET /repos/acme/shop"}) {
		t.Errorf("GitHub was asked %v", got)
	}
	// Given IDs: GitHub is not asked.
	given := shopRule("given")
	given.RepositoryID, given.OwnerID = "111", "222"
	v, err = r.svc.CreateCIRule(ctx, r.actor(t, r.tok), withCode(given, r.code()))
	if err != nil || !v.Pinned || v.RepositoryID != "111" || v.OwnerID != "222" {
		t.Errorf("given ids: %+v, %v", v, err)
	}
	if n := len(r.gh.requests()); n != 1 {
		t.Errorf("GitHub asked %d times, want 1", n)
	}
	// One id alone is refused.
	half := shopRule("half")
	half.RepositoryID = "111"
	_, err = r.svc.CreateCIRule(ctx, r.actor(t, r.tok), withCode(half, r.code()))
	wantKind(t, "one id alone", err, KindInvalid)
}

func TestCIRulePrivateRepoUnpinned(t *testing.T) {
	r := newCIRig(t, nil)
	r.gh.answer("/repos/acme/shop", http.StatusNotFound, `{"message":"Not Found"}`)
	v, err := r.svc.CreateCIRule(context.Background(), r.actor(t, r.tok), withCode(shopRule("deploy-shop"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	if v.Pinned || v.RepositoryID != "" || v.OwnerID != "" {
		t.Errorf("view = %+v, want unpinned", v)
	}
	es := ciAudit(t, r.f, org, "ci.rule.create")
	if len(es) != 1 || es[0].Data["pinned"] != false {
		t.Errorf("ci.rule.create = %+v", es)
	}
}

func TestCIRuleLookupErrorRefused(t *testing.T) {
	r := newCIRig(t, nil)
	r.gh.answer("/repos/acme/shop", http.StatusInternalServerError, `{"message":"boom"}`)
	a := r.actor(t, r.tok)
	_, err := r.svc.CreateCIRule(context.Background(), a, withCode(shopRule("deploy-shop"), r.code()))
	// Ruling 9's text first; the code given is spent, so the person is
	// told to use a fresh one.
	const want = "GitHub could not be asked for acme/shop's IDs; give --repo-id and --owner-id, or try again; " +
		"use a fresh authenticator code"
	wantRefusal(t, "a lookup error", err, KindUnavailable, want)
	if err.Error() != want {
		t.Errorf("refusal %q, want %q", err, want)
	}
	if rules, _ := r.svc.CIRules(context.Background(), a); len(rules) != 0 {
		t.Errorf("rules = %+v", rules)
	}
	if es := ciAudit(t, r.f, org, "ci.rule.create"); len(es) != 0 {
		t.Errorf("ci.rule.create = %+v", es)
	}

	// An update moving a rule to a repository GitHub cannot be asked about
	// is refused alike.
	given := shopRule("deploy-shop")
	given.RepositoryID, given.OwnerID = shopRepoID, shopOwnerID
	v, err := r.svc.CreateCIRule(context.Background(), a, withCode(given, r.code()))
	if err != nil {
		t.Fatal(err)
	}
	r.gh.answer("/repos/acme/store", http.StatusBadGateway, `{"message":"boom"}`)
	moved := shopRule("deploy-shop")
	moved.Repository = "acme/store"
	_, err = r.svc.UpdateCIRule(context.Background(), a, v.ID, withCode(moved, r.code()))
	const wantMoved = "GitHub could not be asked for acme/store's IDs; give --repo-id and --owner-id, or try again; " +
		"use a fresh authenticator code"
	wantRefusal(t, "a lookup error on update", err, KindUnavailable, wantMoved)
	if err.Error() != wantMoved {
		t.Errorf("refusal %q, want %q", err, wantMoved)
	}
}

// A rule moved to another repository is pinned to that repository's IDs,
// looked up as at creation; one GitHub does not show needs its IDs given,
// since the old pin would keep matching the old repository.
func TestCIRuleRepositoryChangeRepins(t *testing.T) {
	r := newCIRig(t, nil)
	ctx := context.Background()
	a := r.actor(t, r.tok)
	v, err := r.svc.CreateCIRule(ctx, a, withCode(shopRule("deploy-shop"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	// The same repository, its name in other case: kept as pinned, not asked.
	same := shopRule("deploy-shop")
	same.Repository = "Acme/Shop"
	if v, err = r.svc.UpdateCIRule(ctx, a, v.ID, withCode(same, r.code())); err != nil || v.RepositoryID != shopRepoID {
		t.Fatalf("same repository: %+v, %v", v, err)
	}
	if n := len(r.gh.requests()); n != 1 {
		t.Errorf("GitHub asked %d times, want 1", n)
	}
	r.gh.answer("/repos/acme/store", http.StatusOK, `{"id":555,"owner":{"id":98765432}}`)
	moved := shopRule("deploy-shop")
	moved.Repository = "acme/store"
	if v, err = r.svc.UpdateCIRule(ctx, a, v.ID, withCode(moved, r.code())); err != nil || v.RepositoryID != "555" || !v.Pinned {
		t.Fatalf("moved to a public repository: %+v, %v", v, err)
	}
	private := shopRule("deploy-shop")
	private.Repository = "acme/secret"
	_, err = r.svc.UpdateCIRule(ctx, a, v.ID, withCode(private, r.code()))
	wantRefusal(t, "moved to a private repository", err, KindInvalid, "repository: acme/secret", "--repo-id and --owner-id")
	if got, _ := r.svc.CIRule(ctx, a, v.ID); got.Repository != "acme/store" || got.RepositoryID != "555" {
		t.Errorf("after the refused move: %+v", got)
	}
	private.RepositoryID, private.OwnerID = "777", "888"
	if v, err = r.svc.UpdateCIRule(ctx, a, v.ID, withCode(private, r.code())); err != nil || v.RepositoryID != "777" {
		t.Errorf("moved with its ids given: %+v, %v", v, err)
	}
}

// What the service refuses before it asks for the code: a bad rule, an
// unknown app, a taken name, an expiry in the past.
func TestCIRuleValidation(t *testing.T) {
	r := newCIRig(t, nil)
	ctx := context.Background()
	a := r.actor(t, r.tok)
	if _, err := r.svc.CreateCIRule(ctx, a, withCode(shopRule("taken"), r.code())); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		edit func(*CIRuleRequest)
		kind Kind
		want string
	}{
		"pull refs":     {func(q *CIRuleRequest) { q.Refs = []string{"refs/pull/1/merge"} }, KindInvalid, "refs:"},
		"pull event":    {func(q *CIRuleRequest) { q.Events = []string{"pull_request"} }, KindInvalid, "events:"},
		"unknown app":   {func(q *CIRuleRequest) { q.Apps = []string{"nope"} }, KindInvalid, `apps: no app "nope"`},
		"no apps":       {func(q *CIRuleRequest) { q.Apps = nil }, KindInvalid, "apps:"},
		"bad name":      {func(q *CIRuleRequest) { q.Name = "Bad_Name" }, KindInvalid, "name:"},
		"taken":         {func(q *CIRuleRequest) { q.Name = "taken" }, KindConflict, `a CI rule named "taken" already exists`},
		"expired":       {func(q *CIRuleRequest) { q.ExpiresAt = r.clock.Now().Add(-time.Minute) }, KindInvalid, "expires_at:"},
		"tags, no env":  {func(q *CIRuleRequest) { q.Refs = []string{"refs/tags/v*"} }, KindInvalid, "environment:"},
		"bad workflow":  {func(q *CIRuleRequest) { q.Workflow = "deploy.yml" }, KindInvalid, "workflow:"},
		"max too large": {func(q *CIRuleRequest) { q.MaxPerHour = 1001 }, KindInvalid, "max_per_hour:"},
	} {
		q := shopRule("fresh")
		c.edit(&q)
		_, err := r.svc.CreateCIRule(ctx, a, withCode(q, r.code()))
		wantRefusal(t, name, err, c.kind, c.want)
	}
	if rules, _ := r.svc.CIRules(ctx, a); len(rules) != 1 {
		t.Errorf("rules = %d, want taken alone", len(rules))
	}
}

// The code reaches no log line, audit entry or answer, refused or not.
func TestCIRuleCodeNeverLogged(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	r := newCIRig(t, nil)
	var codes []string
	keep := func(c string) string { codes = append(codes, c); return c }
	var answers []string
	call := func(method, path, body string) string {
		_, b := r.call(t, r.tok, method, path, body)
		answers = append(answers, b)
		return b
	}
	body := call(http.MethodPost, "/v1/ci/rules", jsonBody(withCode(shopRule("deploy-shop"), keep(r.code()))))
	var v CIRuleView
	if err := json.Unmarshal([]byte(body), &v); err != nil || v.ID == "" {
		t.Fatalf("create: %s (%v)", body, err)
	}
	call(http.MethodPost, "/v1/ci/rules", jsonBody(withCode(shopRule("other"), keep(r.wrongCode()))))
	call(http.MethodPut, "/v1/ci/rules/"+v.ID, jsonBody(withCode(shopRule("deploy-shop"), keep(r.wrongCode()))))
	call(http.MethodPut, "/v1/ci/rules/"+v.ID, jsonBody(withCode(shopRule("deploy-shop"), keep(r.code()))))
	call(http.MethodGet, "/v1/ci/rules", "")
	call(http.MethodDelete, "/v1/ci/rules/"+v.ID, jsonBody(CodeRequest{Code: keep(r.wrongCode())}))
	call(http.MethodDelete, "/v1/ci/rules/"+v.ID, jsonBody(CodeRequest{Code: keep(r.code())}))
	if es := ciAudit(t, r.f, org, "ci.rule.delete"); len(es) != 1 {
		t.Fatalf("the rule was not deleted: %+v", es)
	}
	var entries []string
	for _, e := range auditEntriesAll(t, r.f, org) {
		b, _ := json.Marshal(e)
		entries = append(entries, string(b))
	}
	for _, c := range codes {
		// A code is six digits on their own: not part of a longer run of
		// digits (a timestamp's nanoseconds, an id).
		re := regexp.MustCompile(`(^|[^0-9])` + c + `([^0-9]|$)`)
		if re.MatchString(logs.String()) {
			t.Errorf("the server log carries code %s", c)
		}
		for _, e := range entries {
			if re.MatchString(e) {
				t.Errorf("an audit entry carries code %s: %s", c, e)
			}
		}
		for _, a := range answers {
			if re.MatchString(a) {
				t.Errorf("an answer carries code %s: %s", c, a)
			}
		}
	}
}

// setOnAsk sets what the fake does as each request arrives.
func (g *fakeGitHub) setOnAsk(f func(path string)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.onAsk = f
}

// A pin landing between an update's read of the rule and its write
// refuses the update with a conflict: whether to keep the stored pin was
// decided on the version read, and the rule stays as the pin left it.
func TestCIRuleStaleUpdateRefused(t *testing.T) {
	r := newCIRig(t, nil)
	ctx := context.Background()
	a := r.actor(t, r.tok)
	r.gh.answer("/repos/acme/shop", http.StatusNotFound, `{"message":"Not Found"}`)
	v, err := r.svc.CreateCIRule(ctx, a, withCode(shopRule("deploy-shop"), r.code()))
	if err != nil || v.Pinned {
		t.Fatalf("create: %+v, %v; want unpinned", v, err)
	}
	// The move to acme/other asks GitHub (a 404: private); meanwhile a CI
	// deploy pins the rule to acme/shop's IDs.
	r.gh.setOnAsk(func(path string) {
		if path != "/repos/acme/other" {
			return
		}
		if err := allApps(r.f.st, org).PinCIRule(ctx, v.ID, "acme/shop", shopRepoID, shopOwnerID); err != nil {
			t.Errorf("pin: %v", err)
		}
	})
	moved := shopRule("deploy-shop")
	moved.Repository = "acme/other"
	_, err = r.svc.UpdateCIRule(ctx, a, v.ID, withCode(moved, r.code()))
	wantRefusal(t, "an update over a pin landed meanwhile", err, KindConflict, "the rule changed meanwhile; try again")
	if code, _ := ErrorStatus(err); code != http.StatusConflict {
		t.Errorf("status %d, want 409", code)
	}
	got, err := r.svc.CIRule(ctx, a, v.ID)
	if err != nil || got.Repository != "acme/shop" || got.RepositoryID != shopRepoID || got.Version != 2 {
		t.Errorf("after the refused update: %+v, %v; want the pin's acme/shop at version 2", got, err)
	}
	if es := ciAudit(t, r.f, org, "ci.rule.update"); len(es) != 0 {
		t.Errorf("ci.rule.update written by a refused update: %+v", es)
	}
	// Tried again (with a fresh code), the update applies over the pin.
	r.gh.setOnAsk(nil)
	moved.RepositoryID, moved.OwnerID = "777", "888"
	if v, err = r.svc.UpdateCIRule(ctx, a, v.ID, withCode(moved, r.code())); err != nil || v.RepositoryID != "777" || v.Version != 3 {
		t.Errorf("tried again: %+v, %v", v, err)
	}
}

// A rule write the code refuses is audited ci.rule.refused with the
// reason (a missing or wrong code, a locked account) and never the code.
func TestCIRuleRefusalsAudited(t *testing.T) {
	r := newCIRig(t, nil)
	ctx := context.Background()
	a := r.actor(t, r.tok)
	kept, err := r.svc.CreateCIRule(ctx, a, withCode(shopRule("kept"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	wrong := func() string { c := r.wrongCode(); codes = append(codes, c); return c }
	if _, err := r.svc.CreateCIRule(ctx, a, withCode(shopRule("new-rule"), wrong())); err == nil {
		t.Fatal("create with a wrong code: no error")
	}
	if _, err := r.svc.UpdateCIRule(ctx, a, kept.ID, shopRule("kept")); err == nil {
		t.Fatal("update with no code: no error")
	}
	if err := r.svc.DeleteCIRule(ctx, a, kept.ID, wrong()); err == nil {
		t.Fatal("delete with a wrong code: no error")
	}
	es := ciAudit(t, r.f, org, "ci.rule.refused")
	want := map[string]string{"create": "new-rule", "update": "kept", "delete": "kept"}
	if len(es) != 3 {
		t.Fatalf("ci.rule.refused entries = %+v, want 3", es)
	}
	for _, e := range es {
		op, _ := e.Data["op"].(string)
		if e.Data["reason"] != "code" || want[op] != e.Target || e.Actor != a.Name {
			t.Errorf("ci.rule.refused = %+v, want reason code, op and target %v", e, want)
		}
		delete(want, op)
		if _, ok := e.Data["code"]; ok {
			t.Errorf("ci.rule.refused carries the code: %+v", e)
		}
		if op != "create" && e.Data["id"] != kept.ID {
			t.Errorf("%s refusal names id %v, want %s", op, e.Data["id"], kept.ID)
		}
	}
	// Three more wrong codes lock the account (five in all); a right code
	// is then refused as locked.
	for range 3 {
		r.svc.CreateCIRule(ctx, a, withCode(shopRule("new-rule"), wrong()))
	}
	right := r.code()
	codes = append(codes, right)
	_, err = r.svc.CreateCIRule(ctx, a, withCode(shopRule("new-rule"), right))
	wantRefusal(t, "a right code on a locked account", err, KindForbidden, "too many wrong codes")
	es = ciAudit(t, r.f, org, "ci.rule.refused")
	reasons := map[any]int{}
	for _, e := range es {
		reasons[e.Data["reason"]]++
		b, _ := json.Marshal(e)
		for _, c := range codes {
			if bytes.Contains(b, []byte(c)) {
				t.Errorf("a refusal entry carries a code: %s", b)
			}
		}
	}
	if reasons["code"] != 6 || reasons["locked"] != 1 || len(es) != 7 {
		t.Errorf("refusal reasons = %v (%d entries), want 6 code, 1 locked", reasons, len(es))
	}
}

// An integration token never holds ci.manage (Ruling 8): whatever its
// scopes, the three writes are refused over HTTP and nothing changes.
func TestCIRulesRefuseIntegrationTokens(t *testing.T) {
	r := newCIRig(t, nil)
	ctx := context.Background()
	kept, err := r.cl.CreateCIRule(ctx, withCode(shopRule("kept"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	integ := putToken(t, r.f.st, org, "", kindIntegration, "ci", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	for _, w := range []struct{ method, path, body string }{
		{http.MethodPost, "/v1/ci/rules", jsonBody(withCode(shopRule("by-integration"), r.code()))},
		{http.MethodPut, "/v1/ci/rules/" + kept.ID, jsonBody(withCode(shopRule("kept"), r.code()))},
		{http.MethodDelete, "/v1/ci/rules/" + kept.ID, jsonBody(CodeRequest{Code: r.code()})},
	} {
		if code, body := r.call(t, integ, w.method, w.path, w.body); code != http.StatusForbidden || !strings.Contains(body, "ci.manage") {
			t.Errorf("%s %s by an integration token = %d %s, want 403 naming ci.manage", w.method, w.path, code, body)
		}
	}
	if rules, err := r.cl.CIRules(ctx); err != nil || len(rules) != 1 || rules[0].Version != 1 {
		t.Errorf("rules = %+v, %v; want kept alone at version 1", rules, err)
	}
	if es := ciAudit(t, r.f, org, "auth.refuse"); len(es) != 3 {
		t.Errorf("auth.refuse entries = %d, want one per write", len(es))
	}
}

// A DELETE whose body is empty but chunked (no Content-Length) carries no
// code: the code refusal, not a 400 for the body.
func TestCIRuleDeleteEmptyChunkedBody(t *testing.T) {
	r := newCIRig(t, nil)
	kept, err := r.cl.CreateCIRule(context.Background(), withCode(shopRule("kept"), r.code()))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", r.f.http.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "DELETE /v1/ci/rules/%s HTTP/1.1\r\nHost: sg\r\nAuthorization: Bearer %s\r\n"+
		"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n", kept.ID, r.tok)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), ciCodeRequired) {
		t.Errorf("DELETE with an empty chunked body = %d %s, want 403 %q", resp.StatusCode, b, ciCodeRequired)
	}
	// A body with a code still deletes.
	if code, body := r.call(t, r.tok, http.MethodDelete, "/v1/ci/rules/"+kept.ID, jsonBody(CodeRequest{Code: r.code()})); code != http.StatusNoContent {
		t.Errorf("DELETE with a code = %d %s", code, body)
	}
}
