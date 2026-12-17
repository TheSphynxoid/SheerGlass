package sweep

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
	_ "modernc.org/sqlite"
)

// The marked-secret sweep: one server (the real service, store, vault,
// settings and audit log over HTTP), one agent (internal/agent with a fake
// Docker), and a fresh marker sent through the features below. Then the raw
// bytes of state.db, its -wal and -shm, both state folders, the server's and
// the agent's logs and every GET route's answer are searched for every form
// of it. Upgrades and rollbacks are root's and run real programs: Task 23's
// trial runs Search after them.

// The sweep uses two markers. The secret one goes where a secret goes: a
// vault secret, a run's --env value, a channel's URL, a backup repository's
// password, Docker's text quoting a value. The plain one goes where the
// person writes plain configuration: a literal env value, an override, a
// command; members who read the app see those by design, and a value that
// looks like a password is warned of at deploy.

// allowedSecret are the places where the secret marker may be, each with
// why: none. A finding anywhere fails the sweep: it is a bug to fix, not an
// entry here. (Docker's own records are the fake's, in memory.)
var allowedSecret = map[string]string{}

// allowedPlain are the places where the plain marker may be, each with why.
var allowedPlain = map[string]string{
	"GET /v1/apps/{app}":             "the app's spec, to whoever reads the app: plain configuration the person wrote",
	"GET /v1/apps/{app}/env":         "plain env values and overrides, to whoever reads the app; a secret's value is masked there",
	"GET /v1/apps/{app}/runs":        "a run's own command, to whoever may read the run: the person who ran it typed it",
	"GET /v1/runs/{id}":              "a run's own command, to whoever may read the run",
	"GET /v1/runs/{id}/output":       "a run's own output, to whoever may read the run: the program printed it",
	"GET /v1/audit":                  "the spec's digest in deploy.start, to whoever reads the app's log: the spec itself is readable",
	"agent/assignment.json":          "the node's assignment holds plain env as Docker will; secret values in it are sealed to the node's key",
	"agent/assignment.json.applying": "the same assignment, while it is applied",
}

// buffer is a log that both sides write to.
type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.b.Bytes())
}

// fakeDocker is the agent's runtime. What it is given, env included, it keeps
// in memory: the one place outside SheerGlass where the marker is meant to
// be (Docker's own records on a real node).
type fakeDocker struct {
	mu       sync.Mutex
	applied  []*model.Assignment
	running  []runtime.Observed
	runs     map[string]runtime.RunSpec
	applyErr error
}

func (f *fakeDocker) Apply(_ context.Context, a *model.Assignment) (runtime.Report, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, a)
	if f.applyErr != nil {
		return runtime.Report{}, f.applyErr
	}
	f.running = nil
	for _, c := range a.Containers {
		f.running = append(f.running, runtime.Observed{Name: c.Name, State: runtime.StateRunning, ConfigHash: c.ConfigHash})
	}
	return runtime.Report{Containers: slices.Clone(f.running)}, nil
}

// env is every env value and run command the fake was given.
func (f *fakeDocker) env() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var b strings.Builder
	for _, a := range f.applied {
		for _, c := range a.Containers {
			for k, v := range c.Env {
				fmt.Fprintf(&b, "%s %s=%s\n", c.Name, k, v)
			}
		}
	}
	for _, r := range f.runs {
		for k, v := range r.Container.Env {
			fmt.Fprintf(&b, "run %s=%s\n", k, v)
		}
		fmt.Fprintf(&b, "run %v\n", r.Container.Cmd)
	}
	return b.String()
}

func (f *fakeDocker) Exec(context.Context, string, []string, io.Writer) error { return nil }
func (f *fakeDocker) ExecInput(_ context.Context, _ string, _ []string, in io.Reader, _ io.Writer) error {
	_, err := io.Copy(io.Discard, in)
	return err
}
func (f *fakeDocker) ExportFrom(context.Context, string, []string, io.Writer) error { return nil }
func (f *fakeDocker) Running(context.Context) ([]runtime.Observed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.running), nil
}
func (f *fakeDocker) StartRun(_ context.Context, s runtime.RunSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.runs == nil {
		f.runs = map[string]runtime.RunSpec{}
	}
	f.runs[s.ID] = s
	return nil
}

// RunLogs prints the run's command: output that holds the marker.
func (f *fakeDocker) RunLogs(_ context.Context, id string, _ time.Time, w io.Writer) error {
	f.mu.Lock()
	s := f.runs[id]
	f.mu.Unlock()
	_, err := fmt.Fprintln(w, strings.Join(s.Container.Cmd, " "))
	return err
}
func (f *fakeDocker) WaitRun(context.Context, string) (int, error)         { return 0, nil }
func (f *fakeDocker) StopRun(context.Context, string) error                { return nil }
func (f *fakeDocker) RemoveRun(context.Context, string) error              { return nil }
func (f *fakeDocker) Runs(context.Context) ([]runtime.RunContainer, error) { return nil, nil }
func (f *fakeDocker) ContainerLogs(context.Context, string, time.Time, io.Writer) error {
	return runtime.ErrNoContainer
}
func (f *fakeDocker) FollowLogs(context.Context, string, time.Time, io.Writer) error {
	return runtime.ErrNoContainer
}
func (f *fakeDocker) Watch(ctx context.Context, _ func()) error {
	<-ctx.Done()
	return ctx.Err()
}
func (f *fakeDocker) Disks(context.Context) ([]runtime.Disk, error)   { return nil, nil }
func (f *fakeDocker) Images(context.Context) ([]runtime.Image, error) { return nil, nil }
func (f *fakeDocker) UntagImage(context.Context, string, string) (bool, error) {
	return false, runtime.ErrImageKept
}

// resolver says every notification host is a public address; nothing is
// dialled in the sweep.
type resolver struct{}

func (resolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

// sweepBox is the server, the agent and what they write.
type sweepBox struct {
	m                  *Marker
	stateDir, agentDir string
	st                 *store.Store
	svc                *api.Service
	hs                 *httptest.Server
	ownerTok           string
	owner              api.Actor
	docker             *fakeDocker
	serverLog, agentLg *buffer
	stopAgent          func()
	nodeID             string
	did                map[string]bool
}

// step runs one feature of the sweep and records the writes it covers.
func (b *sweepBox) step(t *testing.T, covers []string, fn func() error) {
	t.Helper()
	if err := fn(); err != nil {
		t.Fatalf("%v: %v", covers, err)
	}
	for _, c := range covers {
		b.did[c] = true
	}
}

func newSweepBox(t *testing.T, m *Marker) *sweepBox {
	t.Helper()
	dir := t.TempDir()
	b := &sweepBox{m: m, stateDir: filepath.Join(dir, "state"), agentDir: filepath.Join(dir, "agent"),
		docker: &fakeDocker{}, serverLog: &buffer{}, agentLg: &buffer{}, did: map[string]bool{}}
	for _, d := range []string{b.stateDir, b.agentDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The server's log goes here, to be searched.
	log.SetOutput(b.serverLog)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	st, err := storetest.Open(t, filepath.Join(b.stateDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	b.st = st
	alog := audit.New(st)
	vault := secrets.New(alog)
	ss := settings.NewStore(vault, alog)
	holder := settings.NewHolder(api.DefaultOrg, func(ctx context.Context, org string) (*settings.Snapshot, error) {
		snap, _, err := ss.Load(ctx, st.For(store.NewScope(org, store.AppSet{All: true})))
		return snap, err
	})
	b.svc = api.NewService(api.Options{Store: st, Audit: alog, Vault: vault, Settings: holder, SettingsStore: ss,
		PollTimeout: time.Second, NotifyResolver: resolver{}})
	b.hs = httptest.NewServer(api.NewServer(b.svc).Handler())
	ctx := context.Background()
	if b.ownerTok, err = api.CreateLegacyOwnerToken(ctx, st, alog, api.DefaultOrg); err != nil {
		t.Fatal(err)
	}
	b.owner = api.OwnerActor(api.DefaultOrg, api.SourceCLI)
	b.owner.Operator = true
	join, err := api.CreateJoinToken(ctx, st, alog, api.DefaultOrg, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := api.NewClient(b.hs.URL, "").Register(ctx, join, api.NodeInfo{Name: "box", Arch: "amd64", Location: "datacenter",
		Availability: "always-on", CPUs: 4, MemoryMB: 8192}, "")
	if err != nil {
		t.Fatal(err)
	}
	b.did["route POST /v1/nodes/register"] = true
	b.nodeID = reg.NodeID
	a := agent.New(api.NewClient(b.hs.URL, reg.NodeToken), reg.NodeID, b.agentDir, b.docker)
	a.PollTimeout, a.Backoff, a.MaxBackoff = time.Second, 10*time.Millisecond, 100*time.Millisecond
	a.Logf = func(format string, args ...any) { fmt.Fprintf(b.agentLg, format+"\n", args...) }
	actx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); _ = a.Run(actx) }()
	var once sync.Once
	b.stopAgent = func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(func() {
		if t.Failed() { // the markers are made up: their logs may be shown
			t.Logf("the agent's log:\n%s\nthe server's log:\n%.4000s", b.agentLg.Bytes(), b.serverLog.Bytes())
		}
	})
	t.Cleanup(func() {
		b.stopAgent()
		b.hs.Close()
		st.Close()
	})
	return b
}

func settingsReq(t *testing.T, vals map[string]any) api.SettingsRequest {
	t.Helper()
	req := api.SettingsRequest{Values: map[string]json.RawMessage{}}
	for k, v := range vals {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		req.Values[k] = raw
	}
	return req
}

// appliedWith waits until the fake was given an env holding want.
func (b *sweepBox) appliedWith(t *testing.T, want string) {
	t.Helper()
	testwait.For(t, "the node was given "+want, func() bool { return strings.Contains(b.docker.env(), want) })
}

// sweepCalls are the entries of api.WriteSurface that TestSecretSweep sends
// the marker through; it checks that each ran.
var sweepCalls = []string{
	"method SaveSettings", "route PUT /v1/settings", "method SetSecret", "route PUT /v1/apps/{app}/secrets/{name}",
	"method Deploy", "route POST /v1/apps/{app}/deploy", "method SetEnv", "route PUT /v1/apps/{app}/env/{name}",
	"method StartRun", "route POST /v1/apps/{app}/runs", "method RunJob", "route POST /v1/apps/{app}/jobs/{job}/run",
	"route POST /v1/nodes/{id}/runs/{run}/started", "route POST /v1/nodes/{id}/runs/{run}/output",
	"route POST /v1/nodes/{id}/runs/{run}/finish", "route POST /v1/nodes/{id}/report",
	"method RevealSecret", "route POST /v1/apps/{app}/secrets/{name}/reveal",
	"method CreateChannel", "route POST /v1/notify/channels", "method RenameApp", "route POST /v1/apps/{app}/rename",
	"method MoveApp", "route POST /v1/apps/{app}/move",
	"route POST /v1/nodes/register",
}

// TestSecretSweep sends a fresh marker through every feature, then finds it
// nowhere but where it must be.
func TestSecretSweep(t *testing.T) {
	m, p := New(), New()
	b := newSweepBox(t, m)
	ctx := context.Background()
	mk, pl := m.Value, p.Value
	spec := "name: shop\nservices:\n  web:\n    image: nginx:1.27\n    env:\n      LITERAL: " + pl + "\n    secrets: [API_KEY]\n" +
		"jobs:\n  nightly:\n    service: web\n    command: [echo, " + pl + "]\n    schedule: \"0 3 * * *\"\n    env:\n      FOO: " + pl + "\n"
	p.Contain([]byte(spec))

	cl := api.NewClient(b.hs.URL, b.ownerTok)
	b.step(t, []string{"method SaveSettings", "route PUT /v1/settings"}, func() error {
		for _, vals := range []map[string]any{{"domain": "example.net", "registry": "ghcr.io/example"}, {"ingress.node": "box"}} {
			if _, err := cl.PutSettings(ctx, settingsReq(t, vals).Values, false); err != nil {
				return err
			}
		}
		return nil
	})
	b.step(t, []string{"method SetSecret", "route PUT /v1/apps/{app}/secrets/{name}"}, func() error {
		return cl.SetSecret(ctx, "shop", "API_KEY", mk)
	})
	b.step(t, []string{"method Deploy", "route POST /v1/apps/{app}/deploy"}, func() error {
		_, err := cl.Deploy(ctx, "shop", spec, nil)
		return err
	})
	// A pipe: the secret copied into another app's vault, by reference.
	b.step(t, []string{"pipe"}, func() error { return cl.CopySecret(ctx, "blog", "API_KEY", "shop/API_KEY") })
	b.appliedWith(t, "LITERAL="+pl)
	b.appliedWith(t, "API_KEY="+mk)
	b.step(t, []string{"method SetEnv", "route PUT /v1/apps/{app}/env/{name}"}, func() error { return cl.SetEnv(ctx, "shop", "web.OVERRIDE", pl) })
	// The override goes out with the next deploy (the failing one below).

	var runID string
	b.step(t, []string{"method StartRun", "route POST /v1/apps/{app}/runs"}, func() error {
		cmd := []string{"echo", pl}
		argv, _ := json.Marshal(cmd)
		p.Contain(argv)
		r, err := cl.StartRun(ctx, "shop", api.RunRequest{Service: "web", Command: cmd, Env: map[string]string{"RUN_ENV": mk}})
		runID = r.ID
		return err
	})
	testwait.For(t, "the run ended", func() bool {
		r, err := b.svc.RunInfo(ctx, b.owner, runID)
		return err == nil && (r.State == store.RunSucceeded || r.State == store.RunFailed || r.State == store.RunTimedOut || r.State == store.RunStopped)
	})
	b.step(t, []string{"method RunJob", "route POST /v1/apps/{app}/jobs/{job}/run"}, func() error {
		_, err := cl.RunJob(ctx, "shop", "nightly")
		return err
	})
	// The node ran both, through its own routes.
	for _, c := range []string{"route POST /v1/nodes/{id}/runs/{run}/started", "route POST /v1/nodes/{id}/runs/{run}/output",
		"route POST /v1/nodes/{id}/runs/{run}/finish", "route POST /v1/nodes/{id}/report"} {
		b.did[c] = true
	}
	b.step(t, []string{"method RevealSecret", "route POST /v1/apps/{app}/secrets/{name}/reveal"}, func() error {
		v, err := cl.RevealSecret(ctx, "shop", "API_KEY")
		if err == nil && v != mk {
			err = errors.New("the reveal gave another value")
		}
		return err
	})

	b.step(t, []string{"method CreateChannel", "route POST /v1/notify/channels"}, func() error {
		_, err := cl.CreateChannel(ctx, api.ChannelRequest{Name: "ops", Service: "ntfy", URL: "ntfy://ntfy.example.net/" + mk})
		return err
	})
	b.step(t, []string{"method SaveSettings"}, func() error {
		repo := "rest:https://backup:" + mk + "@backup.example.net/shop"
		m.Contain([]byte(repo))
		_, err := b.svc.SaveSettings(ctx, b.owner, settingsReq(t, map[string]any{
			"backup.targets": []config.TargetConf{{Name: "offsite", Repo: repo, PasswordSecret: "RESTIC_OFFSITE", Offbox: true}}}), false)
		return err
	})

	// A deploy that fails on the node, with Docker's text quoting the marker.
	b.docker.mu.Lock()
	b.docker.applyErr = errors.New("Error response from daemon: invalid env " + mk)
	b.docker.mu.Unlock()
	b.step(t, []string{"method Deploy"}, func() error {
		_, err := b.svc.Deploy(ctx, b.owner, "shop", api.DeployRequest{Spec: strings.Replace(spec, "nginx:1.27", "nginx:1.28", 1)})
		return err
	})
	testwait.For(t, "the node tried the failing deploy", func() bool {
		b.docker.mu.Lock()
		defer b.docker.mu.Unlock()
		for _, a := range b.docker.applied {
			for _, c := range a.Containers {
				if c.Image == "nginx:1.28" {
					return true
				}
			}
		}
		return false
	})
	b.docker.mu.Lock()
	b.docker.applyErr = nil
	b.docker.mu.Unlock()

	b.step(t, []string{"method RenameApp", "route POST /v1/apps/{app}/rename"}, func() error {
		// Refused while the failed deploy is still being reported.
		testwait.ForErr(t, "the rename", func() error {
			_, err := cl.RenameApp(ctx, "shop", "store")
			return err
		})
		return nil
	})

	// The keys are rotated: every value is sealed again.
	if _, err := b.st.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		left, err := b.st.RotateStep(ctx, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			break
		}
	}

	if !strings.Contains(b.docker.env(), mk) || !strings.Contains(b.docker.env(), pl) {
		t.Fatal("the node never got the marker: the sweep proves nothing")
	}

	// An app member: a viewer of store alone, with a token of its own.
	memberTok := b.appMember(t, "store")
	found := map[*Marker][]Finding{}
	readAll := func(toks ...string) {
		for _, tok := range toks {
			b.m = m
			found[m] = append(found[m], b.getRoutes(t, tok, "store", runID)...)
			b.m = p
			found[p] = append(found[p], b.getRoutes(t, tok, "store", runID)...)
		}
	}
	readAll(b.ownerTok, memberTok)
	// A move into another organisation, by an operator who owns both: every
	// sealed value of the app is sealed again under its keys. Then its routes
	// there are read too.
	var acmeTok string
	b.step(t, []string{"method MoveApp", "route POST /v1/apps/{app}/move"}, func() error {
		var err error
		acmeTok, err = b.moveAway(t, "store")
		return err
	})
	readAll(acmeTok)
	// The keys are rotated again, after the move.
	if _, err := b.st.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		left, err := b.st.RotateStep(ctx, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			break
		}
	}
	b.stopAgent()
	for _, mm := range []*Marker{m, p} {
		found[mm] = append(found[mm], mm.Find("the server's log", b.serverLog.Bytes())...)
		found[mm] = append(found[mm], mm.Find("the agent's log", b.agentLg.Bytes())...)
		// The files as they lie: the database with its free pages, its WAL,
		// and both state folders.
		more, err := mm.Search(b.stateDir, b.agentDir)
		if err != nil {
			t.Fatal(err)
		}
		found[mm] = append(found[mm], more...)
	}
	// Once more after the WAL is written back into the file.
	if err := b.st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, mm := range []*Marker{m, p} {
		more, err := mm.Search(b.stateDir)
		if err != nil {
			t.Fatal(err)
		}
		found[mm] = append(found[mm], more...)
	}
	base := filepath.Dir(b.stateDir)
	for mm, allowed := range map[*Marker]map[string]string{m: allowedSecret, p: allowedPlain} {
		kind := "secret"
		if mm == p {
			kind = "plain"
		}
		for _, f := range found[mm] {
			place := f.Place
			if rel, err := filepath.Rel(base, place); err == nil && !strings.HasPrefix(rel, "..") {
				place = filepath.ToSlash(rel)
			}
			if allowed[place] == "" {
				t.Errorf("the %s marker is where it must not be: %s", kind, f)
			}
		}
	}
	if os.Getenv("SWEEP_SHOW") != "" {
		t.Logf("agent log:\n%s", b.agentLg.Bytes())
		a, _ := os.ReadFile(filepath.Join(b.agentDir, "assignment.json"))
		t.Logf("assignment:\n%.3000s", a)
	}
	for _, c := range sweepCalls {
		if !b.did[c] {
			t.Errorf("%s is listed as swept and was not called", c)
		}
	}
	// Kept for the tests of its values, which run after this one.
	db, err := os.ReadFile(filepath.Join(b.stateDir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keepDir, "state.db"), db, 0o600); err != nil {
		t.Fatal(err)
	}
	sweepDB = filepath.Join(keepDir, "state.db")
}

// moveAway moves app to a second organisation (an app moves at most once in
// this release), through the API, as an operator who owns both, and returns
// that operator's token there.
func (b *sweepBox) moveAway(t *testing.T, app string) (string, error) {
	t.Helper()
	ctx := context.Background()
	acme, err := b.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		return "", err
	}
	acc, err := b.st.CreateAccount(ctx, "olga", "hash", true)
	if err != nil {
		return "", err
	}
	if err := b.st.SetAccountTOTP(ctx, acc.ID, 2); err != nil {
		return "", err
	}
	tok := func(org string) (string, error) {
		sc := b.st.For(store.NewScope(org, store.AppSet{All: true}))
		if err := sc.SetMember(ctx, acc.ID, "owner", ""); err != nil {
			return "", err
		}
		t := "olga-" + New().Value
		sum := sha256.Sum256([]byte(t))
		_, err := sc.PutAPIToken(ctx, store.APIToken{Hash: hex.EncodeToString(sum[:]), OrgID: org, AccountID: acc.ID,
			Kind: "personal", Name: "laptop", Scopes: []string{"admin"}})
		return t, err
	}
	here, err := tok(api.DefaultOrg)
	if err != nil {
		return "", err
	}
	there, err := tok(acme.ID)
	if err != nil {
		return "", err
	}
	if err := b.st.GrantNode(ctx, b.nodeID, acme.ID, "test", time.Now()); err != nil {
		return "", err
	}
	move := func(token, from, to string) error {
		cl := api.NewClient(b.hs.URL, token)
		var plan *api.MovePlan
		testwait.ForErr(t, "a move's plan", func() error {
			var err error
			plan, err = cl.PlanMove(ctx, from, to, "")
			return err
		})
		_, err := cl.MoveApp(ctx, from, to, "", plan.Digest)
		return err
	}
	if err := move(here, app, "acme"); err != nil {
		return "", fmt.Errorf("to acme: %w", err)
	}
	return there, nil
}

// appMember makes an account that is a viewer of app alone, and a token of
// it, as SheerGlass stores one (the hash of a random token).
func (b *sweepBox) appMember(t *testing.T, app string) string {
	t.Helper()
	ctx := context.Background()
	sc := b.st.For(store.NewScope(api.DefaultOrg, store.AppSet{All: true}))
	acc, err := b.st.CreateAccount(ctx, "vera", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	appID, err := sc.AppIDByName(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.SetBindings(ctx, acc.ID, []store.RoleBinding{{RoleID: "viewer", ScopeKind: store.ScopeKindApp, ScopeID: appID}}); err != nil {
		t.Fatal(err)
	}
	tok := "vera-" + New().Value
	sum := sha256.Sum256([]byte(tok))
	if _, err := sc.PutAPIToken(ctx, store.APIToken{Hash: hex.EncodeToString(sum[:]), OrgID: api.DefaultOrg, AccountID: acc.ID,
		Kind: "personal", Name: "laptop", Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	return tok
}

// sweepDB is the database TestSecretSweep left, for the tests of its values,
// in keepDir, which outlives each test and goes with the test binary.
var sweepDB, keepDir string

func TestMain(m *testing.M) {
	var err error
	if keepDir, err = os.MkdirTemp("", "sheerglass-sweep-"); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(keepDir)
	os.Exit(code)
}

// pathParam is a route's {param}.
var pathParam = regexp.MustCompile(`\{[a-z$]*\}`)

// getRoutes reads every GET route as the owner and returns where the marker
// is, by route.
func (b *sweepBox) getRoutes(t *testing.T, tok, app, runID string) []Finding {
	t.Helper()
	fill := map[string]string{"{app}": app, "{name}": "API_KEY", "{node}": "box", "{job}": "nightly", "{id}": runID,
		"{service}": "web", "{org}": api.DefaultOrg, "{slug}": api.DefaultOrg, "{$}": ""}
	var out []Finding
	read := 0
	for _, r := range api.Routes() {
		method, pattern, _ := strings.Cut(r, " ")
		if method != http.MethodGet || strings.Contains(pattern, "follow") || strings.HasPrefix(pattern, "/v1/nodes/") {
			continue // a stream, or a node's own route
		}
		path := pathParam.ReplaceAllStringFunc(pattern, func(p string) string {
			if v, ok := fill[p]; ok {
				return v
			}
			return "x"
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, b.hs.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(req)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				read++
			}
			found := b.m.Find(r, body)
			if len(found) > 0 && os.Getenv("SWEEP_SHOW") != "" {
				t.Logf("%s:\n%.2500s", r, body)
			}
			out = append(out, found...)
		}
		cancel()
	}
	if read < 10 {
		t.Errorf("only %d GET routes answered: the sweep read little", read)
	}
	return out
}

// Each form, planted in each kind of place the sweep searches, is found: a
// file deep in a folder, a log or an answer, the WAL, and a free page of a
// database, which SQL no longer shows.
func TestSweepFindsPlantedMarkers(t *testing.T) {
	m := Of(`mk<"/+ é>`)
	m.Contain([]byte("spec holding " + m.Value))
	forms := m.Forms()
	names := map[string]bool{}
	for _, f := range forms {
		names[f.Name] = true
	}
	for _, want := range []string{"as it is", "base64, aligned 0", "base64, aligned 1", "base64, aligned 2",
		"hex", "HEX", "URL-encoded", "URL path-encoded", "JSON-escaped", "SHA-256, hex", "SHA-256, base64",
		"SHA-256 of text 0, hex", "SHA-256 of text 0, first 8 bytes"} {
		if !names[want] {
			t.Errorf("no form %q", want)
		}
	}
	for _, f := range forms {
		t.Run(f.Name, func(t *testing.T) {
			dir := t.TempDir()
			blob := append(append([]byte("prefix:"), f.Bytes...), ":suffix"...)
			if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "a", "b", "file"), blob, 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := m.Search(dir); err != nil || len(got) == 0 {
				t.Errorf("in a file: %v %v", got, err)
			}
			if got := m.Find("log", blob); len(got) == 0 {
				t.Error("in a log or an answer: not found")
			}
			db := filepath.Join(t.TempDir(), "x.db")
			d, err := sql.Open("sqlite", db)
			if err != nil {
				t.Fatal(err)
			}
			d.SetMaxOpenConns(1)
			for _, q := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA secure_delete=OFF`, `CREATE TABLE t (v BLOB)`} {
				if _, err := d.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := d.Exec(`INSERT INTO t VALUES (?)`, blob); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Exec(`DELETE FROM t`); err != nil {
				t.Fatal(err)
			}
			if got, err := m.Search(db + "-wal"); err != nil || len(got) == 0 {
				t.Errorf("in the WAL: %v %v", got, err)
			}
			if _, err := d.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
				t.Fatal(err)
			}
			var n int
			if err := d.QueryRow(`SELECT COUNT(*) FROM t`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("rows %d %v", n, err)
			}
			d.Close()
			if got, err := m.Search(db); err != nil || len(got) == 0 {
				t.Errorf("in a free page of the file: %v %v", got, err)
			}
		})
	}
	// base64 of the marker inside longer values, at each offset, is found.
	for k := range 6 {
		for _, enc := range []func([]byte) string{b64std, b64url} {
			s := enc(append(bytes.Repeat([]byte{0xA5}, k), append([]byte(m.Value), "tail"...)...))
			if got := m.Find("b64", []byte(s)); len(got) == 0 {
				t.Errorf("base64 at offset %d: not found", k)
			}
		}
	}
}

// TestSweepCoversEveryWrite: each entry of api.WriteSurface is sent the
// marker by TestSecretSweep, or is listed in notSwept with the code that
// keeps the marker out of it; no entry is listed that no longer exists.
func TestSweepCoversEveryWrite(t *testing.T) {
	surface := api.WriteSurface()
	accounted := map[string]string{}
	for _, c := range sweepCalls {
		accounted[c] = "swept"
	}
	for _, g := range notSwept {
		if len(strings.Fields(g.why)) < 6 || !strings.Contains(g.why, "(") {
			t.Errorf("the reason %q names no code that holds it", g.why)
		}
		for _, e := range strings.Split(g.entries, "\n") {
			if e = strings.TrimSpace(e); e == "" {
				continue
			}
			if was, ok := accounted[e]; ok {
				t.Errorf("%s is listed twice (%s)", e, was)
			}
			accounted[e] = g.why
		}
	}
	for _, e := range surface {
		if accounted[e] == "" {
			t.Errorf("%s writes, and is neither swept nor listed with a reason", e)
		}
	}
	for e := range accounted {
		if !slices.Contains(surface, e) {
			t.Errorf("%s is accounted for and is no write any more", e)
		}
	}
}

// openSweepDB opens the database TestSecretSweep left, read-only and raw.
func openSweepDB(t *testing.T) *sql.DB {
	t.Helper()
	if sweepDB == "" {
		t.Skip("needs TestSecretSweep's database: run the package whole")
	}
	d, err := sql.Open("sqlite", "file:"+filepath.ToSlash(sweepDB)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// digestSalted is the first digest version whose hashes are salted (Task 33,
// on the branch audit-chain): older entries keep their hashes sealed only.
const digestSalted = 4

// TestNoUnsaltedAuditHash: in the sweep's database every filled audit.hash is
// of a salted version's entry, and no filled prev_hash follows an older
// version's entry.
func TestNoUnsaltedAuditHash(t *testing.T) {
	d := openSweepDB(t)
	rows, err := d.Query(`SELECT org_id, seq, digest_version, hash, prev_hash FROM audit ORDER BY org_id, seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	prevVersion := map[string]int{}
	n := 0
	for rows.Next() {
		var org, hash, prev string
		var seq int64
		var v int
		if err := rows.Scan(&org, &seq, &v, &hash, &prev); err != nil {
			t.Fatal(err)
		}
		n++
		if hash != "" && v < digestSalted {
			t.Errorf("%s entry %d (version %d) has an unsalted hash in the clear", org, seq, v)
		}
		if pv, ok := prevVersion[org]; prev != "" && ok && pv < digestSalted {
			t.Errorf("%s entry %d's prev_hash is the unsalted hash of a version %d entry", org, seq, pv)
		}
		prevVersion[org] = v
	}
	if n == 0 {
		t.Fatal("no audit entry: the sweep wrote nothing")
	}
}

// TestColumnValuesMatchTheirKind: in the sweep's database, keyed hashes start
// with h1., hashes of random tokens are 64 hex characters, and encrypted
// values are in SheerGlass's format.
func TestColumnValuesMatchTheirKind(t *testing.T) {
	d := openSweepDB(t)
	checked := map[string]int{}
	for table, cs := range store.Columns {
		for col, c := range cs {
			if c.Kind == store.KindPublic {
				continue
			}
			rows, err := d.Query(`SELECT ` + col + ` FROM ` + table + ` WHERE ` + col + ` IS NOT NULL AND ` + col + ` <> ''`)
			if err != nil {
				t.Fatalf("%s.%s: %v", table, col, err)
			}
			for rows.Next() {
				var v []byte
				if err := rows.Scan(&v); err != nil {
					t.Fatal(err)
				}
				checked[c.Kind]++
				switch c.Kind {
				case store.KindKeyedHash:
					if !bytes.HasPrefix(v, []byte("h1.")) {
						t.Errorf("%s.%s: a keyed hash that doesn't start with h1.", table, col)
					}
				case store.KindRandomHash:
					if _, err := hex.DecodeString(string(v)); err != nil || len(v) != 64 {
						t.Errorf("%s.%s: a value that isn't 64 hex characters", table, col)
					}
				case store.KindEncrypted:
					if table != "data_keys" && (len(v) < 3 || v[0] != 'S' || v[1] != 'G' || v[2] < 1 || v[2] > 31) {
						t.Errorf("%s.%s: a value that isn't SheerGlass's format", table, col)
					}
				}
			}
			rows.Close()
		}
	}
	for _, k := range []string{store.KindEncrypted, store.KindRandomHash} {
		if checked[k] == 0 {
			t.Errorf("no value of kind %s was looked at", k)
		}
	}
}
