package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ciauth"
	"github.com/TheSphynxoid/sheerglass/internal/ciauth/citest"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// The CI tests' box: its public hostname, so the audience of its CI
// deploys, and what the job's environment gives the CLI.
const (
	ciHost        = "box.example.net"
	ciServer      = "https://" + ciHost
	ciAudience    = ciServer + "/ci"
	ciRequestAuth = "citest-request-token" // ACTIONS_ID_TOKEN_REQUEST_TOKEN
)

// ciShopSpec is the app shop: one build service, web.
const ciShopSpec = `name: shop
services:
  web:
    build:
      context: .
`

// ciShopDomainSpec is shop with a public domain on web: a risky change of
// the app as deployed, which a spec-mode CI deploy is held for.
const ciShopDomainSpec = ciShopSpec + `    expose:
      port: 8080
      domain: shop.example.net
`

// ciImage is shop's web by digest, from the default image source.
func ciImage(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return "ghcr.io/example/shop-web@sha256:" + hex.EncodeToString(sum[:])
}

// boxTransport carries the CLI's requests for https://box.example.net to
// the test's server, over plain http, and records them and the follow
// handles the server answers; any other host (the token endpoint) goes
// out as it is.
type boxTransport struct {
	target *url.URL

	mu       sync.Mutex
	requests []string // "METHOD /path"
	auths    []string // the Authorization headers sent
	follows  []string // the follow handles answered
}

func (b *boxTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != ciHost {
		return http.DefaultTransport.RoundTrip(r)
	}
	out := r.Clone(r.Context())
	out.URL.Scheme, out.URL.Host, out.Host = "http", b.target.Host, ""
	b.mu.Lock()
	b.requests = append(b.requests, r.Method+" "+r.URL.Path)
	b.auths = append(b.auths, r.Header.Get("Authorization"))
	b.mu.Unlock()
	resp, err := http.DefaultTransport.RoundTrip(out)
	if err != nil || r.URL.Path != "/v1/ci/deploy" {
		return resp, err
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	var v struct {
		Follow string `json:"follow"`
	}
	if json.Unmarshal(body, &v) == nil && v.Follow != "" {
		b.mu.Lock()
		b.follows = append(b.follows, v.Follow)
		b.mu.Unlock()
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

func (b *boxTransport) seen() (requests, auths, follows []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.requests...), append([]string(nil), b.auths...), append([]string(nil), b.follows...)
}

// ciBox is a real server that accepts CI deploys from the fake issuer
// (public.mode direct, public.hostname box.example.net), with the app shop
// deployed and running on its node box, a CLI whose requests for
// https://box.example.net reach it, and the job's environment: a fake
// OIDC token endpoint, GITHUB_ACTIONS=true. The CLI's clock is a fake the
// test moves (drive).
type ciBox struct {
	s      *signInServer
	iss    *citest.Issuer
	node   *api.Client
	nodeID string
	shopID string
	clk    *clock.Fake
	box    *boxTransport
	env    map[string]string

	mu     sync.Mutex
	issued []string // the tokens the endpoint gave out
}

func newCIBox(t *testing.T) *ciBox {
	t.Helper()
	ctx := context.Background()
	iss := citest.NewIssuer(t)
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the server asked GitHub's API %s %s", r.Method, r.URL.Path)
		http.Error(w, "no", http.StatusTeapot)
	}))
	t.Cleanup(gh.Close)
	s := newSignInServer(t, func(o *api.Options) {
		o.Settings = settings.NewHolder(api.DefaultOrg, func(context.Context, string) (*settings.Snapshot, error) {
			return settings.Build(map[string]json.RawMessage{
				"registry":        json.RawMessage(`"ghcr.io/example"`),
				"domain":          json.RawMessage(`"example.net"`),
				"ingress.node":    json.RawMessage(`"box"`),
				"public.mode":     json.RawMessage(`"direct"`),
				"public.hostname": json.RawMessage(`"` + ciHost + `"`),
			}, nil)
		})
		o.CIIssuers = iss.Issuers()
		o.CIHTTP = iss.Client()
		o.GitHubAPI = gh.URL
	})
	b := &ciBox{s: s, iss: iss, clk: clock.NewFake(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))}
	join, err := api.CreateJoinToken(ctx, s.st, s.log, api.DefaultOrg, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := api.NewClient(s.h.url, "").Register(ctx, join, api.NodeInfo{Name: "box", Arch: "amd64", Location: "datacenter",
		Availability: "always-on", CPUs: 4, MemoryMB: 8192}, "")
	if err != nil {
		t.Fatal(err)
	}
	b.node, b.nodeID = api.NewClient(s.h.url, reg.NodeToken), reg.NodeID
	owner := api.OwnerActor(api.DefaultOrg, audit.SourceCLI)
	if _, err := s.svc.Deploy(ctx, owner, "shop", api.DeployRequest{Spec: ciShopSpec, Images: map[string]string{"web": ciImage("v1")}}); err != nil {
		t.Fatal(err)
	}
	b.report(t)
	if b.shopID, err = allApps(s.st, api.DefaultOrg).AppIDByName(ctx, "shop"); err != nil {
		t.Fatal(err)
	}

	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "bearer "+ciRequestAuth {
			t.Errorf("the token endpoint was asked with Authorization %q", got)
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("api-version") != "2.0" || r.URL.Query().Get("audience") != ciAudience {
			t.Errorf("the token endpoint was asked for %s, want api-version 2.0 and audience %s", r.URL.RawQuery, ciAudience)
		}
		tok := iss.Mint(t, s.clock.Now(), r.URL.Query().Get("audience"), nil)
		b.mu.Lock()
		b.issued = append(b.issued, tok)
		b.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]string{"value": tok})
	}))
	t.Cleanup(tokens.Close)
	target, err := url.Parse(s.h.url)
	if err != nil {
		t.Fatal(err)
	}
	b.box = &boxTransport{target: target}
	b.env = map[string]string{
		"GITHUB_ACTIONS":                 "true",
		"ACTIONS_ID_TOKEN_REQUEST_URL":   tokens.URL + "/token?api-version=2.0",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN": ciRequestAuth,
	}
	cli := s.h.cli
	cli.clk = b.clk
	cli.Getenv = func(k string) string { return b.env[k] }
	cli.httpClient = &http.Client{Transport: b.box}
	return b
}

// rule stores the trust rule deploy-shop: acme/shop pinned, main, the
// workflow deploy.yml, environment production, the app shop, mode mode.
func (b *ciBox) rule(t *testing.T, mode string) {
	t.Helper()
	now := b.s.clock.Now()
	r := ciauth.WithDefaults(store.CIRule{ID: "cr-deploy-shop", Name: "deploy-shop", Repository: citest.Repository,
		RepositoryID: citest.RepoID, OwnerID: citest.OwnerID, Refs: []string{"refs/heads/main"}, Workflow: citest.Workflow,
		Environment: "production", AppIDs: []string{b.shopID}, Mode: mode, Enabled: true, CreatedBy: "dana",
		CreatedAt: now, UpdatedAt: now})
	if err := ciauth.ValidateRule(r); err != nil {
		t.Fatal(err)
	}
	if _, err := allApps(b.s.st, api.DefaultOrg).PutCIRule(context.Background(), r); err != nil {
		t.Fatal(err)
	}
}

// report is the node reporting every container of its assignment running
// and healthy: a deployment it carries is done.
func (b *ciBox) report(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	a, err := b.node.Assignment(ctx, b.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	var cs []api.ContainerState
	for _, c := range a.Containers {
		cs = append(cs, api.ContainerState{Name: c.Name, State: api.StateRunning, Health: api.HealthOK})
	}
	if err := b.node.Report(ctx, b.nodeID, api.Report{Generation: a.Generation, Containers: cs, RegistryHosts: []string{}}); err != nil {
		t.Fatal(err)
	}
}

// drive runs the CLI with args and, each time it waits on its clock, does
// what sheerglassd and the node do meanwhile (a pass of the CI queue, the
// node's report), calls between (when not nil), and moves the clock on 5
// seconds. It returns the CLI's exit code.
func (b *ciBox) drive(t *testing.T, between func(), args ...string) int {
	t.Helper()
	done := make(chan int, 1)
	go func() { done <- b.s.h.cli.Run(context.Background(), args) }()
	for {
		var code int
		ended := false
		testwait.For(t, "the CLI to wait or end", func() bool {
			select {
			case code = <-done:
				ended = true
				return true
			default:
				return b.clk.Waiting() > 0
			}
		})
		if ended {
			return code
		}
		if err := b.s.svc.CIQueueTick(context.Background()); err != nil {
			t.Errorf("CIQueueTick: %v", err)
		}
		b.report(t)
		if between != nil {
			between()
		}
		b.clk.Advance(5 * time.Second)
	}
}

// secrets are the tokens and follow handles of the run.
func (b *ciBox) secrets(t *testing.T) (tokens, follows []string) {
	t.Helper()
	b.mu.Lock()
	tokens = append([]string(nil), b.issued...)
	b.mu.Unlock()
	_, _, follows = b.box.seen()
	return tokens, follows
}

// checkMasked fails unless stdout masks each secret exactly once, as the
// line ::add-mask::<secret>, and no other line of stdout or stderr carries
// one.
func checkMasked(t *testing.T, stdout, stderr string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		n := 0
		for _, line := range strings.Split(stdout, "\n") {
			if line == "::add-mask::"+s {
				n++
			} else if strings.Contains(line, s) {
				t.Errorf("stdout line %q carries a secret", line)
			}
		}
		if n != 1 {
			t.Errorf("stdout masks a secret %d times, want once:\n%s", n, stdout)
		}
		if strings.Contains(stderr, s) {
			t.Errorf("stderr carries a secret:\n%s", stderr)
		}
	}
}

// deploy --oidc fetches the job's token for the box's audience, posts
// once, follows the deploy through its handle until its deployment is
// done, and says which commit it deployed; each secret is masked once
// and printed nowhere else.
func TestOIDCDeployFollows(t *testing.T) {
	b := newCIBox(t)
	b.rule(t, store.CIModeImages)
	code := b.drive(t, nil, "deploy", "--oidc", "--server", ciServer, "--org", api.DefaultOrg, "--app", "shop",
		"--image", "web="+ciImage("v2"))
	out, errOut := b.s.h.stdout.String(), b.s.h.stderr.String()
	if code != 0 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "deployed shop at "+citest.SHA[:7]+"\n") {
		t.Errorf("stdout = %q, want deployed shop at %s", out, citest.SHA[:7])
	}
	requests, auths, follows := b.box.seen()
	posts := 0
	for _, r := range requests {
		if r == "POST /v1/ci/deploy" {
			posts++
		} else if r != "GET /v1/ci/follow" {
			t.Errorf("deploy --oidc sent %s", r)
		}
	}
	tokens, _ := b.secrets(t)
	if posts != 1 || len(tokens) != 1 || len(follows) != 1 {
		t.Fatalf("%d posts, %d tokens, %d follow handles; want one each", posts, len(tokens), len(follows))
	}
	for i, r := range requests {
		want := "Bearer " + follows[0]
		if r == "POST /v1/ci/deploy" {
			want = "Bearer " + tokens[0]
		}
		if auths[i] != want {
			t.Errorf("%s sent another bearer", r)
		}
	}
	checkMasked(t, out, errOut, tokens[0], follows[0])
	ds, err := allApps(b.s.st, api.DefaultOrg).Deployments(context.Background(), "shop")
	if err != nil || len(ds) == 0 || ds[0].Images["web"] != ciImage("v2") || ds[0].State != api.DeployDone {
		t.Errorf("shop's latest deployment = %+v (%v), want web at v2, done", ds[0], err)
	}
}

// Outside GitHub Actions, or in a job without permissions: id-token: write,
// the job has no token endpoint: deploy --oidc exits 2 saying so, sends
// nothing anywhere and prints nothing secret.
func TestOIDCMissingPermission(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{"no url", map[string]string{"GITHUB_ACTIONS": "true", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": ciRequestAuth},
			`no GitHub OIDC token: the job needs "permissions: id-token: write" (ACTIONS_ID_TOKEN_REQUEST_URL is unset)`},
		{"outside actions", map[string]string{},
			`no GitHub OIDC token: the job needs "permissions: id-token: write" (ACTIONS_ID_TOKEN_REQUEST_URL is unset)`},
		{"no request token", map[string]string{"GITHUB_ACTIONS": "true", "ACTIONS_ID_TOKEN_REQUEST_URL": "https://tokens.example.net/x?api-version=2.0"},
			`no GitHub OIDC token: the job needs "permissions: id-token: write" (ACTIONS_ID_TOKEN_REQUEST_TOKEN is unset)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent atomic.Int64
			var stdout, stderr bytes.Buffer
			c := &CLI{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr, Runner: &fakeRunner{},
				ConfigPath: filepath.Join(t.TempDir(), "cli.yaml"),
				Getenv:     func(k string) string { return tc.env[k] },
				httpClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					sent.Add(1)
					return nil, io.ErrUnexpectedEOF
				})}}
			code := c.Run(context.Background(), []string{"deploy", "--oidc", "--server", ciServer, "--org", api.DefaultOrg,
				"--app", "shop", "--image", "web=" + ciImage("v2")})
			if code != exitUsage {
				t.Errorf("exit %d, want %d", code, exitUsage)
			}
			if got := strings.TrimSpace(stderr.String()); got != "sheerglass: "+tc.want {
				t.Errorf("stderr = %q, want %q", got, "sheerglass: "+tc.want)
			}
			if n := sent.Load(); n != 0 {
				t.Errorf("%d requests sent", n)
			}
			if stdout.Len() != 0 || strings.Contains(stderr.String(), ciRequestAuth) {
				t.Errorf("stdout %q, stderr %q", stdout.String(), stderr.String())
			}
		})
	}
}

// roundTripFunc is an http.RoundTripper from a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A risky spec-mode deploy is held: the CLI prints where to approve it and
// waits; once a person approves it, it fetches a second, distinct token,
// sends the deploy again with the approval, follows the new handle and
// finishes. Both tokens and both handles are masked once each.
func TestOIDCHeldThenApproved(t *testing.T) {
	b := newCIBox(t)
	b.rule(t, store.CIModeSpec)
	ctx := context.Background()
	secret := b.s.account(t, "dana", api.RoleAdmin)
	acc, err := b.s.st.AccountByName(ctx, "dana")
	if err != nil {
		t.Fatal(err)
	}
	spec := filepath.Join(t.TempDir(), "sheerglass.yaml")
	if err := os.WriteFile(spec, []byte(ciShopDomainSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	approved := ""
	approve := func() {
		if approved != "" {
			return
		}
		a, err := b.s.svc.SessionActor(ctx, acc.ID, api.DefaultOrg)
		if err != nil {
			t.Fatal(err)
		}
		a.SessionHash = "sh-dana"
		holds, err := b.s.svc.Approvals(ctx, a)
		if err != nil || len(holds) == 0 {
			return // not held yet
		}
		now := b.s.clock.Now()
		if err := b.s.st.PutSession(ctx, api.DefaultOrg, acc.ID, "sh-dana", now, now.Add(-time.Hour), now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := b.s.svc.Reauthenticate(ctx, a, "sh-dana", totpCode(secret, now)); err != nil {
			t.Fatal(err)
		}
		if err := b.s.svc.ApproveHold(ctx, a, "sh-dana", holds[0].ID); err != nil {
			t.Fatal(err)
		}
		approved = holds[0].ID
	}
	code := b.drive(t, approve, "deploy", "--oidc", "--server", ciServer, "--org", api.DefaultOrg, "--app", "shop",
		"--image", "web="+ciImage("v2"), "--spec", spec)
	out, errOut := b.s.h.stdout.String(), b.s.h.stderr.String()
	if code != 0 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if approved == "" || !strings.Contains(out, "waiting for approval: "+ciServer+"/approvals/"+approved+"\n") {
		t.Errorf("stdout = %q, want it to say where to approve hold %q", out, approved)
	}
	if !strings.Contains(out, "deployed shop at "+citest.SHA[:7]+"\n") {
		t.Errorf("stdout = %q, want deployed shop", out)
	}
	tokens, follows := b.secrets(t)
	if len(tokens) != 2 || tokens[0] == tokens[1] || len(follows) != 2 || follows[0] == follows[1] {
		t.Fatalf("%d tokens, %d follow handles; want two distinct of each", len(tokens), len(follows))
	}
	checkMasked(t, out, errOut, append(tokens, follows...)...)
	requests, auths, _ := b.box.seen()
	var posts []string
	for i, r := range requests {
		if r == "POST /v1/ci/deploy" {
			posts = append(posts, auths[i])
		}
	}
	if len(posts) != 2 || posts[0] != "Bearer "+tokens[0] || posts[1] != "Bearer "+tokens[1] {
		t.Errorf("the deploy was posted %d times, want twice, each with its own token", len(posts))
	}
	ds, err := allApps(b.s.st, api.DefaultOrg).Deployments(ctx, "shop")
	if err != nil || len(ds) == 0 || ds[0].Images["web"] != ciImage("v2") || ds[0].State != api.DeployDone {
		t.Errorf("shop's latest deployment = %+v (%v), want web at v2, done", ds, err)
	}
}

// A denied approval fails the deploy as an approval refused does: exit 4,
// and no second token is fetched.
func TestOIDCHeldThenDenied(t *testing.T) {
	b := newCIBox(t)
	b.rule(t, store.CIModeSpec)
	ctx := context.Background()
	b.s.account(t, "dana", api.RoleAdmin)
	acc, err := b.s.st.AccountByName(ctx, "dana")
	if err != nil {
		t.Fatal(err)
	}
	spec := filepath.Join(t.TempDir(), "sheerglass.yaml")
	if err := os.WriteFile(spec, []byte(ciShopDomainSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	denied := false
	deny := func() {
		if denied {
			return
		}
		a, err := b.s.svc.SessionActor(ctx, acc.ID, api.DefaultOrg)
		if err != nil {
			t.Fatal(err)
		}
		a.SessionHash = "sh-dana"
		holds, err := b.s.svc.Approvals(ctx, a)
		if err != nil || len(holds) == 0 {
			return
		}
		now := b.s.clock.Now()
		if err := b.s.st.PutSession(ctx, api.DefaultOrg, acc.ID, "sh-dana", now, now.Add(-time.Hour), now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := b.s.svc.DenyHold(ctx, a, "sh-dana", holds[0].ID); err != nil {
			t.Fatal(err)
		}
		denied = true
	}
	code := b.drive(t, deny, "deploy", "--oidc", "--server", ciServer, "--org", api.DefaultOrg, "--app", "shop",
		"--image", "web="+ciImage("v2"), "--spec", spec)
	errOut := b.s.h.stderr.String()
	if code != exitDenied || !strings.Contains(errOut, "denied") {
		t.Errorf("exit %d, stderr %q; want %d, saying it was denied", code, errOut, exitDenied)
	}
	if tokens, _ := b.secrets(t); len(tokens) != 1 {
		t.Errorf("%d tokens fetched, want 1", len(tokens))
	}
}

// deploy --oidc never reads the config file or its token: with HOME's
// config naming another server and a token, it talks only to --server,
// and sends no token but the job's and the follow handle.
func TestOIDCNeverReadsConfig(t *testing.T) {
	b := newCIBox(t)
	b.rule(t, store.CIModeImages)
	var other atomic.Int64
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.Add(1)
		http.Error(w, "no", http.StatusTeapot)
	}))
	t.Cleanup(elsewhere.Close)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	cfgDir := filepath.Join(home, ".config", "sheerglass")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const configToken = "sgt_the-config-files-token"
	tokenFile := filepath.Join(home, "token")
	if err := os.WriteFile(tokenFile, []byte(configToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "cli.yaml"), []byte("server: "+elsewhere.URL+"\ntoken_file: "+tokenFile+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.s.h.cli.ConfigPath = ""
	code := b.drive(t, nil, "deploy", "--oidc", "--server", ciServer, "--org", api.DefaultOrg, "--app", "shop",
		"--image", "web="+ciImage("v2"))
	if code != 0 {
		t.Fatalf("exit %d: %s", code, b.s.h.stderr)
	}
	if n := other.Load(); n != 0 {
		t.Errorf("the config's server got %d requests", n)
	}
	_, auths, _ := b.box.seen()
	for _, a := range auths {
		if strings.Contains(a, configToken) {
			t.Errorf("the config's token was sent")
		}
	}
}

// fetchOIDC asks the job's token endpoint for the audience, URL-escaped,
// with the request token as a bearer, and returns the answer's value; a
// refusal says only its status.
func TestFetchOIDC(t *testing.T) {
	var gotQuery, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery, gotAuth = r.URL.RawQuery, r.Header.Get("Authorization")
		if r.URL.Query().Get("audience") == "refuse" {
			http.Error(w, "the request token "+ciRequestAuth+" is no good", http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"value": "a.b.c"})
	}))
	t.Cleanup(srv.Close)
	env := map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": srv.URL + "/t?api-version=2.0", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": ciRequestAuth}
	tok, err := fetchOIDC(context.Background(), func(k string) string { return env[k] }, srv.Client(), "https://box.example.net:8443/ci")
	if err != nil || tok != "a.b.c" {
		t.Fatalf("fetchOIDC = %q, %v", tok, err)
	}
	if gotQuery != "api-version=2.0&audience="+url.QueryEscape("https://box.example.net:8443/ci") || gotAuth != "bearer "+ciRequestAuth {
		t.Errorf("asked with query %q, Authorization %q", gotQuery, gotAuth)
	}
	_, err = fetchOIDC(context.Background(), func(k string) string { return env[k] }, srv.Client(), "refuse")
	if err == nil || strings.Contains(err.Error(), ciRequestAuth) || strings.Contains(err.Error(), srv.URL) || !strings.Contains(err.Error(), "403") {
		t.Errorf("a refusal: %v, want its status alone", err)
	}
}

// A server older than v0.19.0 serves no CI route: deploy --oidc says so.
func TestOIDCOlderServer(t *testing.T) {
	var stdout, stderr bytes.Buffer
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"value": "h.p.s"})
	}))
	t.Cleanup(tokens.Close)
	env := map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": tokens.URL + "/t?api-version=2.0", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": ciRequestAuth}
	c := &CLI{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr, Runner: &fakeRunner{},
		Getenv: func(k string) string { return env[k] },
		httpClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host != ciHost {
				return http.DefaultTransport.RoundTrip(r)
			}
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusNotFound)
			json.NewEncoder(rec).Encode(api.ErrorBody{Error: "not found", Code: api.CodeUnknownRoute})
			return rec.Result(), nil
		})}}
	code := c.Run(context.Background(), []string{"deploy", "--oidc", "--server", ciServer, "--org", api.DefaultOrg,
		"--app", "shop", "--image", "web=" + ciImage("v2")})
	if code == 0 || !strings.Contains(stderr.String(), "this server is older than v0.19.0: CI deploys need v0.19.0 or later") {
		t.Errorf("exit %d, stderr %q", code, stderr.String())
	}
	// Outside a job (no GITHUB_ACTIONS) nothing is masked, and the token is
	// printed nowhere.
	if strings.Contains(stdout.String()+stderr.String(), "h.p.s") {
		t.Errorf("the token was printed: stdout %q, stderr %q", stdout.String(), stderr.String())
	}
}

// --oidc takes none of the flags of a deploy from a repo, and needs an
// https server, an organisation and an app; the flags of a CI deploy need
// --oidc.
func TestOIDCFlags(t *testing.T) {
	for _, args := range [][]string{
		{"deploy", "--oidc", "--server", ciServer, "--org", "default", "--app", "shop", "--dir", "."},
		{"deploy", "--oidc", "--server", ciServer, "--org", "default", "--app", "shop", "--no-wait"},
		{"deploy", "--oidc", "--server", ciServer, "--org", "default", "--app", "shop", "--token-file", "x"},
		{"deploy", "--oidc", "--server", "http://127.0.0.1:7700", "--org", "default", "--app", "shop"},
		{"deploy", "--oidc", "--org", "default", "--app", "shop"},
		{"deploy", "--oidc", "--server", ciServer, "--app", "shop"},
		{"deploy", "--oidc", "--server", ciServer, "--org", "default"},
		{"deploy", "--app", "shop"},
		{"deploy", "--spec", "sheerglass.yaml"},
	} {
		var stdout, stderr bytes.Buffer
		c := &CLI{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr, Runner: &fakeRunner{},
			ConfigPath: filepath.Join(t.TempDir(), "cli.yaml"), Getenv: func(string) string { return "" }}
		if code := c.Run(context.Background(), args); code != exitUsage {
			t.Errorf("%q: exit %d (%s), want %d", args, code, stderr.String(), exitUsage)
		}
	}
}
