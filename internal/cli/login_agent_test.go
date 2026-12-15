package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// agentEnv is a sign-in server that also serves OAuth as the public entry
// does (or, when private, as the private listener does: with the hint),
// with the CLI pointed at it. It records the device code the server hands
// out, so a test can approve it the way the consent page would. The CLIs
// run the token refresh and its lock on clk, a fake the test steps.
type agentEnv struct {
	*signInServer
	clk        *clock.Fake
	mu         sync.Mutex
	deviceCode string
	refreshes  atomic.Int32
	// refreshGate, when set, holds every refresh until it is closed;
	// refreshEntered hears of each refresh that reaches it.
	refreshGate    chan struct{}
	refreshEntered chan struct{}
	url            string
}

func newAgentEnv(t *testing.T, public bool) *agentEnv {
	t.Helper()
	s := newSignInServer(t)
	e := &agentEnv{signInServer: s, clk: clock.NewFake(time.Now())}
	s.h.cli.clk = e.clk
	mux := http.NewServeMux()
	if public {
		oa := api.OAuthHandler(s.svc, func() string { return "https://sheerglass.example.net" })
		mux.HandleFunc("/oauth/", func(w http.ResponseWriter, r *http.Request) {
			ctx := api.WithClientAddr(api.WithPublic(r.Context()), netip.MustParseAddr("203.0.113.9"))
			r = r.WithContext(ctx)
			if r.URL.Path == "/oauth/token" {
				_ = r.ParseForm()
				if r.PostForm.Get("grant_type") == "refresh_token" {
					e.refreshes.Add(1)
					e.mu.Lock()
					gate, entered := e.refreshGate, e.refreshEntered
					e.mu.Unlock()
					if gate != nil {
						select {
						case entered <- struct{}{}:
						default:
						}
						<-gate
					}
				}
			}
			rec := httptest.NewRecorder()
			oa.ServeHTTP(rec, r)
			if r.URL.Path == "/oauth/device_authorization" {
				var body struct {
					DeviceCode string `json:"device_code"`
				}
				if json.Unmarshal(rec.Body.Bytes(), &body) == nil && body.DeviceCode != "" {
					e.mu.Lock()
					e.deviceCode = body.DeviceCode
					e.mu.Unlock()
				}
			}
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			w.Write(rec.Body.Bytes())
		})
	} else {
		mux.Handle("/oauth/", api.OAuthPrivateHandler())
	}
	mux.Handle("/", s.srv.Handler())
	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)
	e.url = hs.URL
	if err := os.WriteFile(s.h.cli.ConfigPath, []byte("server: "+hs.URL+"\ntoken_file: "+s.h.tokenFile+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

// approve is the consent page: the person approves the device code the
// server handed out, for account in the default organisation.
func (e *agentEnv) approve(t *testing.T, account string, scopes ...string) {
	t.Helper()
	e.mu.Lock()
	dc := e.deviceCode
	e.mu.Unlock()
	if dc == "" {
		t.Fatal("no device code was handed out")
	}
	acc, err := e.st.AccountByName(context.Background(), account)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.ApproveCode(context.Background(), hashHex(dc), api.DefaultOrg, acc.ID, scopes, nil, int64((8 * time.Hour).Seconds()), "", store.ModeCareful, nil); err != nil {
		t.Fatal(err)
	}
}

// agentLogin runs `login --agent` for account, approving on the second
// poll, and returns its stdout.
func (e *agentEnv) agentLogin(t *testing.T, account string, scopes ...string) string {
	t.Helper()
	sleeps := 0
	e.h.cli.Sleep = func(_ context.Context, d time.Duration) error {
		sleeps++
		e.clock.Add(d)
		if sleeps == 2 {
			e.approve(t, account, scopes...)
		}
		return nil
	}
	e.h.stdout.Reset()
	if code := e.h.run("login", "--agent", "--scope", "read", "--scope", "deploy"); code != 0 {
		t.Fatalf("login --agent: exit %d: %s", code, e.h.stderr)
	}
	return e.h.stdout.String()
}

type tokenFileJSON struct {
	Access  string    `json:"access_token"`
	Refresh string    `json:"refresh_token"`
	Expires time.Time `json:"expires_at"`
}

func readAgentFile(t *testing.T, path string) tokenFileJSON {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "{") {
		t.Fatalf("token file is not JSON: first byte %q", b[:1])
	}
	var tf tokenFileJSON
	if err := json.Unmarshal(b, &tf); err != nil {
		t.Fatal(err)
	}
	return tf
}

func TestLoginAgentDeviceFlow(t *testing.T) {
	e := newAgentEnv(t, true)
	e.account(t, "dana", api.RoleDeployer)
	out := e.agentLogin(t, "dana", "read", "deploy")

	// It prints where to go and the code to type, and no secret.
	if !strings.Contains(out, "https://sheerglass.example.net/device") {
		t.Errorf("stdout lacks the verification URL: %q", out)
	}
	code := regexp.MustCompile(`\b[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}\b`).FindString(out)
	if code == "" {
		t.Errorf("stdout lacks the user code: %q", out)
	}
	tf := readAgentFile(t, e.h.tokenFile)
	checkTokenFile(t, e.h.tokenFile)
	if !strings.HasPrefix(tf.Access, "sga_") || !strings.HasPrefix(tf.Refresh, "sgr_") {
		t.Errorf("token file holds tokens without the sga_/sgr_ prefixes (access %d chars, refresh %d chars)", len(tf.Access), len(tf.Refresh))
	}
	if d := tf.Expires.Sub(e.clk.Now()); d < 50*time.Minute || d > 61*time.Minute {
		t.Errorf("expires_at is %v away, want about an hour", d)
	}
	all := out + e.h.stderr.String()
	for _, secret := range []string{tf.Access, tf.Refresh, e.deviceCode} {
		if strings.Contains(all, secret) {
			t.Errorf("output carries a secret: %q", all)
		}
	}
	// The token acts as dana, clamped to the grant, and the grant is listed.
	a, err := e.svc.Authenticate(context.Background(), tf.Access)
	if err != nil {
		t.Fatalf("the token file's token: %v", err)
	}
	if a.Name != "dana" || a.Org != api.DefaultOrg || !a.IsAgent() {
		t.Errorf("token acts as %+v", a)
	}
	e.h.stdout.Reset()
	if code := e.h.run("grants", "--json"); code != 0 {
		t.Fatalf("grants: exit %d: %s", code, e.h.stderr)
	}
	var gs []api.GrantView
	if err := json.Unmarshal(e.h.stdout.Bytes(), &gs); err != nil || len(gs) != 1 || gs[0].Account != "dana" {
		t.Errorf("grants = %s, %v", e.h.stdout, err)
	}
}

func TestLoginAgentDenied(t *testing.T) {
	e := newAgentEnv(t, true)
	e.account(t, "dana", api.RoleDeployer)
	e.h.cli.Sleep = func(_ context.Context, d time.Duration) error {
		e.clock.Add(d)
		e.mu.Lock()
		dc := e.deviceCode
		e.mu.Unlock()
		return e.st.SetCodeState(context.Background(), hashHex(dc), "denied", "")
	}
	if code := e.h.run("login", "--agent"); code == 0 {
		t.Fatal("a denied login succeeded")
	}
	if !strings.Contains(e.h.stderr.String(), "denied") {
		t.Errorf("stderr = %q", e.h.stderr)
	}
	if _, err := os.Stat(e.h.tokenFile); err == nil {
		t.Error("a token file was written")
	}
}

func TestLoginAgentPrivateListener(t *testing.T) {
	e := newAgentEnv(t, false)
	if code := e.h.run("login", "--agent"); code == 0 {
		t.Fatal("login --agent against the private listener succeeded")
	}
	want := "agent sign-in needs the public entry: set the server to https://<public hostname>"
	if !strings.Contains(e.h.stderr.String(), want) {
		t.Errorf("stderr = %q, want it to say %q", e.h.stderr, want)
	}
	if _, err := os.Stat(e.h.tokenFile); err == nil {
		t.Error("a token file was written")
	}
}

// expireSoon rewrites the token file so its access token is about to
// expire, by the CLIs' clock (the server still honours it).
func (e *agentEnv) expireSoon(t *testing.T, in time.Duration) tokenFileJSON {
	t.Helper()
	tf := readAgentFile(t, e.h.tokenFile)
	tf.Expires = e.clk.Now().Add(in).UTC()
	b, _ := json.Marshal(tf)
	if err := os.WriteFile(e.h.tokenFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return tf
}

// secondCLI is another process running commands with the same config, on
// the same clock.
func (e *agentEnv) secondCLI() (*CLI, *bytes.Buffer, *bytes.Buffer) {
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	return &CLI{Stdin: strings.NewReader(""), Stdout: out, Stderr: errb, Runner: e.h.runner, ConfigPath: e.h.cli.ConfigPath, clk: e.clk}, out, errb
}

// raceRefresh runs `grants --json` in c1 and c2 at once, with the token
// due for renewal. One takes the lock and its refresh is held at the
// server; once the other waits on the lock (and the holder's heartbeat is
// armed), hold runs. Then the refresh is let through, and once the lock is
// released the waiter's next look is stepped. It returns the exit codes.
func (e *agentEnv) raceRefresh(t *testing.T, c1, c2 *CLI, hold func()) []int {
	t.Helper()
	gate, entered := make(chan struct{}), make(chan struct{}, 1)
	e.mu.Lock()
	e.refreshGate, e.refreshEntered = gate, entered
	e.mu.Unlock()
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, c := range []*CLI{c1, c2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = c.Run(context.Background(), []string{"grants", "--json"})
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-entered:
	case <-done:
		t.Fatal("both commands ended without a refresh")
	case <-time.After(testwait.Ceiling):
		t.Fatalf("no refresh reached the server within %v", testwait.Ceiling)
	}
	// The holder's heartbeat and the waiter's next look at the lock.
	e.clk.BlockUntil(2)
	hold()
	close(gate)
	lock := e.h.tokenFile + ".lock"
	testwait.For(t, "the refresh's lock released", func() bool {
		_, err := os.Stat(lock)
		return os.IsNotExist(err)
	})
	e.clk.Advance(lockStep) // the waiter looks again and takes the lock
	testwait.For(t, "both commands finished", func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	})
	return codes
}

func TestConcurrentRefreshKeepsGrant(t *testing.T) {
	e := newAgentEnv(t, true)
	e.account(t, "dana", api.RoleDeployer)
	e.agentLogin(t, "dana", "read", "deploy")
	before := e.expireSoon(t, 10*time.Second)

	c1, out1, err1 := e.secondCLI()
	c2, out2, err2 := e.secondCLI()
	// The first refresh holds the lock while the second waits on it.
	codes := e.raceRefresh(t, c1, c2, func() {})
	for i, errb := range []*bytes.Buffer{err1, err2} {
		if codes[i] != 0 {
			t.Errorf("command %d: exit %d: %s", i+1, codes[i], errb)
		}
	}
	for i, out := range []*bytes.Buffer{out1, out2} {
		var gs []api.GrantView
		if err := json.Unmarshal(out.Bytes(), &gs); err != nil || len(gs) != 1 {
			t.Errorf("command %d: grants = %s, %v", i+1, out, err)
		}
	}
	// One refresh served both; the grant lives; the file holds the new pair.
	if n := e.refreshes.Load(); n != 1 {
		t.Errorf("refreshes = %d, want 1", n)
	}
	if gs, err := allApps(e.st, api.DefaultOrg).Grants(context.Background(), ""); err != nil || len(gs) != 1 {
		t.Errorf("grants after the race = %v, %v", gs, err)
	}
	after := readAgentFile(t, e.h.tokenFile)
	if after.Refresh == before.Refresh || after.Access == before.Access || after.Expires.Sub(e.clk.Now()) < 50*time.Minute {
		t.Errorf("token file was not renewed: refresh changed %v, access changed %v, expires %v away",
			after.Refresh != before.Refresh, after.Access != before.Access, after.Expires.Sub(e.clk.Now()))
	}
	if _, err := os.Stat(e.h.tokenFile + ".lock"); err == nil {
		t.Error("the lock file was left behind")
	}
	// And the renewed token still works.
	e.h.stdout.Reset()
	if code := e.h.run("grants"); code != 0 {
		t.Errorf("grants with the renewed token: exit %d: %s", code, e.h.stderr)
	}
}

// A refresh slower than the stale age must not let a waiter take the live
// lock and spend the same refresh token again (which ends the grant).
func TestSlowRefreshKeepsLockAndGrant(t *testing.T) {
	old := lockStale
	// A stale age under lockWait, so the refresh can outlast it while the
	// waiter still waits. Fake time: the heartbeat cannot miss a beat.
	lockStale = 40 * time.Second
	t.Cleanup(func() { lockStale = old })
	e := newAgentEnv(t, true)
	e.account(t, "dana", api.RoleDeployer)
	e.agentLogin(t, "dana", "read", "deploy")
	before := e.expireSoon(t, 10*time.Second)

	c1, _, err1 := e.secondCLI()
	c2, _, err2 := e.secondCLI()
	codes := e.raceRefresh(t, c1, c2, func() {
		// The refresh lasts twice the stale age, one heartbeat at a time:
		// each step fires the holder's heartbeat and the waiter's look, and
		// the next waits until both are armed again.
		for range 8 {
			mark := e.clk.Mark()
			e.clk.Advance(lockStale / 4)
			e.clk.BlockUntilNew(mark, 2)
		}
	})
	for i, errb := range []*bytes.Buffer{err1, err2} {
		if codes[i] != 0 {
			t.Errorf("command %d: exit %d: %s", i+1, codes[i], errb)
		}
	}
	if n := e.refreshes.Load(); n != 1 {
		t.Errorf("refreshes = %d, want 1", n)
	}
	if gs, err := allApps(e.st, api.DefaultOrg).Grants(context.Background(), ""); err != nil || len(gs) != 1 {
		t.Errorf("the grant did not survive: %v, %v", gs, err)
	}
	if after := readAgentFile(t, e.h.tokenFile); after.Refresh == before.Refresh {
		t.Error("the token was not renewed")
	}
}

func TestUnlockLeavesAnotherHoldersLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	unlock, err := lockTokenFile(context.Background(), path, clock.NewFake(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	lock := path + ".lock"
	// The lock was broken and taken by someone else meanwhile.
	if err := os.WriteFile(lock, []byte("someone-else"), 0o600); err != nil {
		t.Fatal(err)
	}
	unlock()
	if b, err := os.ReadFile(lock); err != nil || string(b) != "someone-else" {
		t.Errorf("the other holder's lock was removed or changed: %q, %v", b, err)
	}
	unlock() // twice is harmless
}

func TestRefreshBreaksStaleLock(t *testing.T) {
	e := newAgentEnv(t, true)
	e.account(t, "dana", api.RoleDeployer)
	e.agentLogin(t, "dana", "read")
	before := e.expireSoon(t, 5*time.Second)
	lock := e.h.tokenFile + ".lock"
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// A lock left a minute ago: the command waits on it until it is stale.
	old := e.clk.Now().Add(-time.Minute)
	if err := os.Chtimes(lock, old, old); err != nil {
		t.Fatal(err)
	}
	code := make(chan int, 1)
	go func() { code <- e.h.run("grants") }()
	e.clk.BlockUntil(1) // its next look at the lock
	e.clk.Advance(lockStale - time.Minute + time.Second)
	var c int
	select {
	case c = <-code:
	case <-time.After(testwait.Ceiling):
		t.Fatalf("grants behind a stale lock did not finish within %v", testwait.Ceiling)
	}
	if c != 0 {
		t.Fatalf("grants behind a stale lock: exit %d: %s", c, e.h.stderr)
	}
	if after := readAgentFile(t, e.h.tokenFile); after.Refresh == before.Refresh {
		t.Error("the token was not renewed")
	}
	if _, err := os.Stat(lock); err == nil {
		t.Error("the lock file was left behind")
	}
}

func TestRefreshInvalidGrantAsksToLogInAgain(t *testing.T) {
	e := newAgentEnv(t, true)
	e.account(t, "dana", api.RoleDeployer)
	e.agentLogin(t, "dana", "read")
	tf := e.expireSoon(t, 5*time.Second)
	gs, _ := allApps(e.st, api.DefaultOrg).Grants(context.Background(), "")
	if len(gs) != 1 {
		t.Fatalf("grants = %d", len(gs))
	}
	if err := allApps(e.st, api.DefaultOrg).DeleteGrant(context.Background(), gs[0].ID); err != nil { // revoked meanwhile
		t.Fatal(err)
	}
	e.h.stderr.Reset()
	if code := e.h.run("grants"); code == 0 {
		t.Fatal("a command with a revoked grant succeeded")
	}
	msg := e.h.stderr.String()
	if !strings.Contains(msg, "sheerglass login --agent") {
		t.Errorf("stderr = %q", msg)
	}
	for _, secret := range []string{tf.Access, tf.Refresh} {
		if strings.Contains(msg, secret) {
			t.Errorf("stderr carries a token: %q", msg)
		}
	}
}

func TestAgentTokenNotRenewedEarly(t *testing.T) {
	e := newAgentEnv(t, true)
	e.account(t, "dana", api.RoleDeployer)
	e.agentLogin(t, "dana", "read")
	before := readAgentFile(t, e.h.tokenFile)
	if code := e.h.run("grants"); code != 0 {
		t.Fatalf("grants: exit %d: %s", code, e.h.stderr)
	}
	if n := e.refreshes.Load(); n != 0 {
		t.Errorf("refreshes = %d, want 0", n)
	}
	if after := readAgentFile(t, e.h.tokenFile); after != before {
		t.Error("the token file changed")
	}
}

// hashHex is how the server stores a code: the hex SHA-256.
func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// login --agent --app asks for the app as a resource: a person whose role
// is on that app alone approves it on the device page, and the grant, and
// the token the CLI writes, act on that app only.
func TestLoginAgentApp(t *testing.T) {
	e := newAgentEnv(t, true)
	ctx := context.Background()
	all := e.st.For(store.NewScope(api.DefaultOrg, store.AppSet{All: true}))
	for _, app := range []string{"x", "y"} {
		if _, err := all.EnsureApp(ctx, app); err != nil {
			t.Fatal(err)
		}
	}
	e.account(t, "pat", api.RoleViewer)
	owner := api.OwnerActor(api.DefaultOrg, audit.SourceCLI)
	if _, err := e.svc.SetMemberAccess(ctx, owner, "pat", api.AccessRequest{Role: api.RoleDeployer, Apps: []string{"x"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RemoveMemberAccess(ctx, owner, "pat", ""); err != nil {
		t.Fatal(err)
	}
	pat, err := e.st.AccountByName(ctx, "pat")
	if err != nil {
		t.Fatal(err)
	}
	// The consent page, as pat in a web session on the public entry: it
	// shows x, and pat approves it.
	person := api.Actor{Org: api.DefaultOrg, Name: "pat", Account: pat.ID, SessionHash: "sh-pat", Source: "ui"}
	pub := api.WithClientAddr(api.WithPublic(ctx), netip.MustParseAddr("203.0.113.9"))
	sleeps := 0
	var consentErr error
	e.h.cli.Sleep = func(_ context.Context, d time.Duration) error {
		sleeps++
		e.clock.Add(d)
		if sleeps == 2 {
			user := regexp.MustCompile(`\b[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}\b`).FindString(e.h.stdout.String())
			v, err := e.svc.PendingCode(pub, person, user)
			if err != nil || strings.Join(v.AskedApps, ",") != "x" {
				consentErr = fmt.Errorf("device view = %v, %v", v.AskedApps, err)
				return consentErr
			}
			consentErr = e.svc.ConsentDevice(pub, person, user, api.Consent{Label: "test agent", Org: api.DefaultOrg, Scopes: []api.Scope{api.ScopeDeploy},
				OnApps: []string{"x"}, Lifetime: 8 * time.Hour, Approve: true})
			return consentErr
		}
		return nil
	}
	if code := e.h.run("login", "--agent", "--scope", "deploy", "--app", "x"); code != 0 || consentErr != nil {
		t.Fatalf("login --agent --app x: exit %d: %s (consent: %v)", code, e.h.stderr, consentErr)
	}
	tf := readAgentFile(t, e.h.tokenFile)
	a, err := e.svc.Authenticate(ctx, tf.Access)
	if err != nil {
		t.Fatal(err)
	}
	check := api.Check{Perm: authz.Deploy, Kind: api.CheckApp}
	if err := e.svc.Admit(ctx, a, check, "x"); err != nil {
		t.Errorf("the agent deploying x: %v", err)
	}
	if err := e.svc.Admit(ctx, a, check, "y"); err == nil || err.Error() != `app "y" not found` {
		t.Errorf("the agent deploying y: %v, want y not found", err)
	}
	e.h.stdout.Reset()
	if code := e.h.run("grants", "--json"); code != 0 {
		t.Fatalf("grants: exit %d: %s", code, e.h.stderr)
	}
	var gs []api.GrantView
	if err := json.Unmarshal(e.h.stdout.Bytes(), &gs); err != nil || len(gs) != 1 || strings.Join(gs[0].Apps, ",") != "x" {
		t.Errorf("grants = %s, %v, want one limited to x", e.h.stdout, err)
	}
	// --app is for --agent.
	if code := e.h.run("login", "--app", "x"); code == 0 || !strings.Contains(e.h.stderr.String(), "--app is for --agent") {
		t.Errorf("login --app without --agent: exit %d: %s", code, e.h.stderr)
	}
}

// login --agent --name names the access it asks for (sg_label): the
// consent page prefills it, and the person may change it.
func TestLoginAgentName(t *testing.T) {
	e := newAgentEnv(t, true)
	e.account(t, "dana", api.RoleDeployer)
	sleeps := 0
	var asked store.OAuthCode
	e.h.cli.Sleep = func(_ context.Context, d time.Duration) error {
		sleeps++
		e.clock.Add(d)
		if sleeps == 2 {
			e.mu.Lock()
			dc := e.deviceCode
			e.mu.Unlock()
			c, err := e.st.CodeByHash(context.Background(), hashHex(dc))
			if err != nil {
				t.Fatal(err)
			}
			asked = c
			e.approve(t, "dana", "read")
		}
		return nil
	}
	if code := e.h.run("login", "--agent", "--name", "laptop"); code != 0 {
		t.Fatalf("login --agent --name laptop: exit %d: %s", code, e.h.stderr)
	}
	if asked.Label != "laptop" {
		t.Errorf("the code asks label %q, want laptop (sg_label)", asked.Label)
	}
	if code := e.h.run("login", "--name", "laptop"); code == 0 || !strings.Contains(e.h.stderr.String(), "--name is for --agent") {
		t.Errorf("login --name without --agent: exit %d: %s", code, e.h.stderr)
	}
}
