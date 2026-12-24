package sweep

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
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
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
	"github.com/TheSphynxoid/sheerglass/internal/ui"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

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
	// dumpErr is what pg_dump in an import's source fails with (nil: it
	// writes dump); restored is what pg_restore was given.
	dumpErr  error
	dump     []byte
	restored []byte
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
		o := runtime.Observed{Name: c.Name, State: runtime.StateRunning, ConfigHash: c.ConfigHash}
		if c.Health != nil {
			o.Health = runtime.HealthOK
		}
		f.running = append(f.running, o)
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

// last is the last assignment the fake was given.
func (f *fakeDocker) last() *model.Assignment {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.applied) == 0 {
		return nil
	}
	return f.applied[len(f.applied)-1]
}

// psql answers an import's queries: no table in the target, one table of
// one row in the source and, once restored, in the target.
func psql(cmd []string, w io.Writer) {
	if len(cmd) == 0 {
		return
	}
	switch q := cmd[len(cmd)-1]; {
	case strings.Contains(q, "query_to_xml"):
		fmt.Fprint(w, "items\x001\n")
	case strings.Contains(q, "count(*) FROM information_schema.tables"):
		fmt.Fprintln(w, "0")
	}
}

func (f *fakeDocker) Exec(_ context.Context, _ string, cmd []string, w io.Writer) error {
	psql(cmd, w)
	return nil
}

// ExecInput takes what pg_restore is given, until ctx ends, as Docker's
// does.
func (f *fakeDocker) ExecInput(ctx context.Context, _ string, _ []string, in io.Reader, _ io.Writer) error {
	type read struct {
		b   []byte
		err error
	}
	done := make(chan read, 1)
	go func() {
		b, err := io.ReadAll(in)
		done <- read{b, err}
	}()
	select {
	case r := <-done:
		f.mu.Lock()
		f.restored = append(f.restored, r.b...)
		f.mu.Unlock()
		return r.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ExportFrom is an import's source: pg_dump writes the dump (or fails with
// dumpErr), psql answers the row counts.
func (f *fakeDocker) ExportFrom(_ context.Context, _ string, cmd []string, w io.Writer) error {
	f.mu.Lock()
	dumpErr, dump := f.dumpErr, slices.Clone(f.dump)
	f.mu.Unlock()
	if len(cmd) > 0 && cmd[0] == "pg_dump" {
		if dumpErr != nil {
			return dumpErr
		}
		_, err := w.Write(dump)
		return err
	}
	psql(cmd, w)
	return nil
}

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

// noRestic is the node's restic: there is none, and the sweep runs no
// backup. Imports need the agent's backup scheduler, not restic.
type noRestic struct{}

func (noRestic) Run(context.Context, backup.Cmd) error {
	return errors.New("restic is not on this node")
}

// resolver says every notification host is a public address; nothing is
// dialled in the sweep.
type resolver struct{}

func (resolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

// recorder looks for the markers in every answer the API gives the sweep's
// clients and the agent (review M1): the answers to writes, and, for the
// agent, its polls. An answer is named by its route ("answer to POST
// /v1/apps/{app}/runs").
type recorder struct {
	mu      sync.Mutex
	markers []*Marker
	found   map[*Marker][]Finding
	routes  *http.ServeMux
}

func newRecorder(ms ...*Marker) *recorder {
	r := &recorder{markers: ms, found: map[*Marker][]Finding{}, routes: http.NewServeMux()}
	for _, rt := range api.Routes() {
		r.routes.HandleFunc(rt, func(http.ResponseWriter, *http.Request) {})
	}
	return r
}

// see looks for each marker in data, named place.
func (r *recorder) see(place string, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.markers {
		r.found[m] = append(r.found[m], m.Find(place, data)...)
	}
}

// seeValue looks in what a service method returned, as JSON.
func (r *recorder) seeValue(place string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	r.see(place, b)
}

func (r *recorder) findings(m *Marker) []Finding {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.found[m])
}

// client is an HTTP client whose answers r sees: every answer but a GET's,
// and a GET's too when gets.
func (r *recorder) client(gets bool) *http.Client {
	return &http.Client{Transport: recording{r, gets}}
}

type recording struct {
	r    *recorder
	gets bool
}

func (t recording) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil || (req.Method == http.MethodGet && !t.gets) {
		return res, err
	}
	_, pattern := t.r.routes.Handler(req)
	if pattern == "" {
		pattern = req.Method + " " + req.URL.Path
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	res.Body = io.NopCloser(bytes.NewReader(body))
	t.r.see("answer to "+pattern, body)
	return res, err
}

// sweepBox is the server, the agent, the UI and what they write.
type sweepBox struct {
	m, p                        *Marker
	stateDir, agentDir, dataDir string
	st                          *store.Store
	svc                         *api.Service
	vault                       *secrets.Vault
	hs, uiSrv                   *httptest.Server
	sessions                    *session.Store
	rec                         *recorder
	ownerTok                    string
	owner                       api.Actor
	docker                      *fakeDocker
	serverLog, agentLg          *buffer
	stopAgent                   func()
	nodeID                      string
	did                         map[string]bool
	// ids fill the {id} of the GET routes that take one, by route.
	ids map[string]string
	// answered is every status each GET route and UI page answered, over
	// every reader of the sweep, by the route (and its query, or settings
	// group): what no reader could read is checked against sweepUnread.
	answered map[string][]int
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

func newSweepBox(t *testing.T, m, p *Marker) *sweepBox {
	t.Helper()
	dir := t.TempDir()
	b := &sweepBox{m: m, p: p, stateDir: filepath.Join(dir, "state"), agentDir: filepath.Join(dir, "agent"),
		dataDir: filepath.Join(dir, "data"), docker: &fakeDocker{}, serverLog: &buffer{}, agentLg: &buffer{},
		did: map[string]bool{}, ids: map[string]string{}, answered: map[string][]int{}, rec: newRecorder(m, p)}
	for _, d := range []string{b.stateDir, b.agentDir, b.dataDir} {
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
	b.vault = vault
	ss := settings.NewStore(vault, alog)
	holder := settings.NewHolder(api.DefaultOrg, func(ctx context.Context, org string) (*settings.Snapshot, error) {
		snap, _, err := ss.Load(ctx, st.For(store.NewScope(org, store.AppSet{All: true})))
		return snap, err
	})
	// Managed Postgres, its passwords in the vault, as sheerglassd's.
	data := postgres.New(vault.Orgs(func(org string) *store.Scoped { return st.For(store.NewScope(org, store.AppSet{All: true})) }),
		postgres.Options{})
	b.svc = api.NewService(api.Options{Store: st, Audit: alog, Vault: vault, Data: data, Settings: holder, SettingsStore: ss,
		PollTimeout: time.Second, NotifyResolver: resolver{}})
	b.hs = httptest.NewServer(api.NewServer(b.svc).Handler())
	// The UI, read as its people read it (review M2).
	assets, err := ui.LoadAssets()
	if err != nil {
		t.Fatal(err)
	}
	b.sessions = session.New(st, alog)
	u := ui.New(ui.Options{Service: b.svc, Sessions: b.sessions, Assets: assets, Version: "test", Surface: api.PrivateSurface()})
	mux := http.NewServeMux()
	mux.Handle("/assets/", u.AssetHandler())
	mux.Handle("/", u.Handler())
	b.uiSrv = httptest.NewServer(mux)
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
	reg, err := b.client("").Register(ctx, join, api.NodeInfo{Name: "box", Arch: "amd64", Location: "datacenter",
		Availability: "always-on", CPUs: 4, MemoryMB: 8192}, "")
	if err != nil {
		t.Fatal(err)
	}
	b.did["route POST /v1/nodes/register"] = true
	b.nodeID = reg.NodeID
	nc := api.NewClient(b.hs.URL, reg.NodeToken)
	nc.HTTP = b.rec.client(true) // the agent's polls are answers too
	a := agent.New(nc, reg.NodeID, b.agentDir, b.docker)
	// Longer than the server holds a poll (1 s): a poll never times out.
	a.PollTimeout, a.Backoff, a.MaxBackoff = 10*time.Second, 10*time.Millisecond, 100*time.Millisecond
	a.DataRoot = b.dataDir
	a.Logf = func(format string, args ...any) { fmt.Fprintf(b.agentLg, format+"\n", args...) }
	a.EnableBackups(&backup.Restic{Runner: noRestic{}, DataRoot: b.dataDir})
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
		b.uiSrv.Close()
		b.hs.Close()
		st.Close()
	})
	return b
}

// client is an API client of tok whose answers to writes the recorder sees.
func (b *sweepBox) client(tok string) *api.Client {
	cl := api.NewClient(b.hs.URL, tok)
	cl.HTTP = b.rec.client(false)
	return cl
}

// call sends a raw request with tok and returns the status and the body; the
// recorder sees the answer.
func (b *sweepBox) call(t *testing.T, tok, method, path, body string, hdr map[string]string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, b.hs.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := b.rec.client(false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

// appliedWith waits until the fake was given an env holding want.
func (b *sweepBox) appliedWith(t *testing.T, want string) {
	t.Helper()
	testwait.For(t, "the node was given "+want, func() bool { return strings.Contains(b.docker.env(), want) })
}

// randomToken is a token's random part.
func randomToken() string {
	k := make([]byte, 24)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return hex.EncodeToString(k)
}

func hashOf(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// person is an account signed in to the web UI, with its session's cookie
// and its actor (whose session proved its authenticator just now).
type person struct {
	id, cookie string
	actor      api.Actor
}

// signIn makes account name, an owner of org (role ""), or a viewer of app
// alone, with a confirmed authenticator, and a UI session of it.
func (b *sweepBox) signIn(t *testing.T, name, org, app string) *person {
	t.Helper()
	ctx := context.Background()
	acc, err := b.st.AccountByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		if acc, err = b.st.CreateAccount(ctx, name, "hash", false); err == nil {
			err = b.st.SetAccountTOTP(ctx, acc.ID, 2)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	sc := b.st.For(store.NewScope(org, store.AppSet{All: true}))
	if app == "" {
		err = sc.SetMember(ctx, acc.ID, "owner", "")
	} else {
		var appID string
		if appID, err = sc.AppIDByName(ctx, app); err == nil {
			err = sc.SetBindings(ctx, acc.ID, []store.RoleBinding{{RoleID: "viewer", ScopeKind: store.ScopeKindApp, ScopeID: appID}})
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := b.sessions.Create(ctx, org, acc.ID, name)
	if err != nil {
		t.Fatal(err)
	}
	a, err := b.svc.SessionActor(ctx, acc.ID, org)
	if err != nil {
		t.Fatal(err)
	}
	a.SessionHash = hashOf(cookie)
	if err := b.st.SetReauth(ctx, a.SessionHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	return &person{id: acc.ID, cookie: cookie, actor: a}
}

// agentToken is an OAuth agent token of p in org, as the OAuth flows leave
// one: a grant and an access token of it, stored as its hash.
func (b *sweepBox) agentToken(t *testing.T, p *person, org string) string {
	t.Helper()
	ctx := context.Background()
	if err := b.st.PutOAuthClient(ctx, store.OAuthClient{ID: "client-1", Name: "Agent"}); err != nil && !errors.Is(err, store.ErrExists) {
		t.Fatal(err)
	}
	scopes := []string{"read", "deploy", "secrets", "write"}
	sc := b.st.For(store.NewScope(org, store.AppSet{All: true}))
	gid := randomToken()
	if err := sc.PutGrant(ctx, store.AgentGrant{ID: gid, OrgID: org, AccountID: p.id, ClientID: "client-1", Scopes: scopes,
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC()}); err != nil {
		t.Fatal(err)
	}
	tok := "sga_" + randomToken()
	if _, err := sc.PutAPIToken(ctx, store.APIToken{Hash: hashOf(tok), OrgID: org, AccountID: p.id, Kind: "agent",
		Name: "agent", Scopes: scopes, GrantID: gid, ExpiresAt: time.Now().Add(time.Hour).UTC()}); err != nil {
		t.Fatal(err)
	}
	return tok
}

// held sends an agent's request and returns the id of the hold it is
// answered with.
func (b *sweepBox) held(t *testing.T, tok, method, path, body string) string {
	t.Helper()
	code, out := b.call(t, tok, method, path, body, nil)
	var hb struct {
		ApprovalID string `json:"approval_id"`
	}
	if code != http.StatusForbidden || json.Unmarshal([]byte(out), &hb) != nil || hb.ApprovalID == "" {
		t.Fatalf("%s %s = %d %s, want a hold", method, path, code, out)
	}
	return hb.ApprovalID
}

// pathParam is a route's {param}.
var pathParam = regexp.MustCompile(`\{[a-z$]*\}`)

// fill is pattern's path with its parameters filled from params, by name,
// and "x" where none is given.
func fill(pattern string, params map[string]string) string {
	return pathParam.ReplaceAllStringFunc(pattern, func(p string) string {
		if v, ok := params[p]; ok {
			return v
		}
		return "x"
	})
}

// queries are the query parameters a GET route is read with besides none,
// by route: the views an option gives (review M5).
func queries(app string) map[string][]string {
	return map[string][]string{
		"GET /v1/audit":                             {"verify=true", "app=" + app, "order=asc&limit=1000"},
		"GET /v1/apps/{app}/runs":                   {"job=nightly"},
		"GET /v1/apps/{app}/deployments":            {"limit=100"},
		"GET /v1/apps/{app}/metrics":                {"range=1h"},
		"GET /v1/apps/{app}/logs":                   {"service=web"},
		"GET /v1/apps/{app}/move":                   {"to=acme"},
		"GET /v1/apps/{app}/volumes/{volume}/files": {"path=secret.txt&max=4096"},
		"GET /v1/ps":                                {"app=" + app},
		"GET /v1/platform/ps":                       {"app=" + app},
		"GET /v1/notifications":                     {"unread=false&limit=100"},
		"GET /v1/platform/audit":                    {"order=asc&limit=1000"},
		"GET /v1/runs/{id}/output":                  {"from=0"},
	}
}

// getRoutes reads every GET route of the API with tok and returns where the
// marker m is, by route. Each {id} is filled with a record of its kind, and
// each route is read with its options too. Routes that did not answer 200
// are logged by name (review M5), and what no reader reads fails the sweep
// (checkUnread); a route of a record is to answer 200 for
// mustRead's reader.
func (b *sweepBox) getRoutes(t *testing.T, m *Marker, who, tok, app, runID string, mustRead bool) []Finding {
	t.Helper()
	params := map[string]string{"{app}": app, "{name}": "API_KEY", "{node}": "box", "{job}": "nightly",
		"{service}": "web", "{org}": api.DefaultOrg, "{slug}": api.DefaultOrg, "{$}": "", "{volume}": "files",
		"{key}": "backup.targets"}
	ids := map[string]string{"GET /v1/runs/{id}": runID, "GET /v1/runs/{id}/output": runID}
	for k, v := range b.ids {
		ids[k] = v
	}
	var out []Finding
	var unread []string
	read := 0
	qs := queries(app)
	for _, r := range api.Routes() {
		method, pattern, _ := strings.Cut(r, " ")
		if method != http.MethodGet || strings.Contains(pattern, "follow") || strings.HasPrefix(pattern, "/v1/nodes/") {
			continue // a stream, or a node's own route (the agent's polls are recorded)
		}
		ps := maps(params)
		if id, ok := ids[r]; ok {
			ps["{id}"] = id
		} else if strings.Contains(pattern, "{id}") {
			b.answered[r] = append(b.answered[r], 0)
			unread = append(unread, r+" (no record of its kind)")
			continue
		}
		path := fill(pattern, ps)
		for _, q := range append([]string{""}, qs[r]...) {
			full := path
			if q != "" {
				full += "?" + q
			}
			code, body := b.get(t, b.hs.URL+full, "Bearer "+tok, "")
			b.answered[r+"?"+q] = append(b.answered[r+"?"+q], code)
			if code == http.StatusOK {
				read++
			} else {
				unread = append(unread, fmt.Sprintf("%s?%s (%d)", r, q, code))
				if mustRead && ids[r] != "" && r != "GET /v1/approvals/{id}" { // an agent's (read as it)
					t.Errorf("%s as %s: %s answered %d", r, who, full, code)
				}
			}
			out = append(out, m.Find(r, body)...)
		}
	}
	t.Logf("GET routes read as %s: %d answered 200; not read: %s", who, read, strings.Join(unread, ", "))
	if read < 10 {
		t.Errorf("only %d GET routes answered as %s: the sweep read little", read, who)
	}
	return out
}

// uiPages reads every page of the UI (its GET routes but the event
// streams) as p, and returns where the marker m is, by route.
func (b *sweepBox) uiPages(t *testing.T, m *Marker, who string, p *person, app, runID string) []Finding {
	t.Helper()
	params := map[string]string{"{app}": app, "{slug}": api.DefaultOrg, "{$}": "", "{code}": "x", "{node}": "box", "{name}": "API_KEY"}
	ids := map[string]string{"/apps/{app}/runs/{id}": runID, "/apps/{app}/runs/{id}/output": runID,
		"/approvals/{id}": b.ids["GET /v1/approvals/{id}"]}
	var out []Finding
	var unread []string
	read := 0
	for _, r := range (&ui.UI{}).Routes() {
		if r.Method != http.MethodGet || strings.Contains(r.Pattern, "stream") || strings.Contains(r.Pattern, "events") {
			continue // a stream that does not end
		}
		ps := maps(params)
		ps["{id}"] = ids[r.Pattern]
		paths := []string{fill(r.Pattern, ps)}
		keys := []string{"UI GET " + r.Pattern}
		if strings.Contains(r.Pattern, "{group}") {
			paths, keys = nil, nil
			for _, g := range settings.Groups() {
				path := strings.Replace(r.Pattern, "{group}", url.PathEscape(string(g)), 1)
				paths, keys = append(paths, path), append(keys, "UI GET "+path)
			}
		}
		for i, path := range paths {
			code, body := b.get(t, b.uiSrv.URL+path, "", p.cookie)
			b.answered[keys[i]] = append(b.answered[keys[i]], code)
			if code == http.StatusOK {
				read++
			} else {
				unread = append(unread, fmt.Sprintf("%s (%d)", path, code))
			}
			out = append(out, m.Find("UI GET "+r.Pattern, body)...)
		}
	}
	t.Logf("UI pages read as %s: %d answered 200; not read: %s", who, read, strings.Join(unread, ", "))
	if read < 10 {
		t.Errorf("only %d UI pages answered as %s: the sweep read little", read, who)
	}
	return out
}

// uiPost posts form to the UI's path as the browser of the session cookie
// does (its Origin and CSRF token); the recorder sees the answer, which is
// not followed. It returns the status.
func (b *sweepBox) uiPost(t *testing.T, path string, form url.Values, cookie string) int {
	t.Helper()
	form = maps2(form)
	sess, err := b.sessions.Lookup(context.Background(), cookie)
	if err != nil {
		t.Fatal(err)
	}
	form.Set("csrf", session.CSRFToken(cookie, sess.Org))
	req, err := http.NewRequest(http.MethodPost, b.uiSrv.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", b.uiSrv.URL)
	req.AddCookie(&http.Cookie{Name: session.CookieName, Value: cookie})
	client := b.rec.client(true)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

func maps2(v url.Values) url.Values {
	out := url.Values{}
	for k, vs := range v {
		out[k] = append([]string(nil), vs...)
	}
	return out
}

// get reads url with an Authorization header or a session cookie.
func (b *sweepBox) get(t *testing.T, url, auth, cookie string) (int, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: session.CookieName, Value: cookie})
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return 0, nil
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	return res.StatusCode, body
}

func maps(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// sweepUnread are the GET routes (with the query they were read with) and
// UI pages that no reader of the sweep reads with a 200, each with why: the
// sweep sees nothing of what they answer. Anything else that no reader read
// fails the sweep, as does an entry here that some reader did read.
var sweepUnread = map[string]string{
	"GET /v1/apps/{app}/metrics?":                                        "telemetry is off on the sweep's box: the metrics come from its collector, which the sweep does not run",
	"GET /v1/apps/{app}/metrics?range=1h":                                "telemetry is off on the sweep's box, as above",
	"UI GET /apps/{app}/metrics.json":                                    "telemetry is off on the sweep's box, as above",
	"UI GET /logs/metrics.json":                                          "needs ?app= (the sweep reads pages without a query), and telemetry is off, as above",
	"GET /v1/apps/{app}/move?":                                           "the plan of a move needs ?to=: see to=acme",
	"GET /v1/apps/{app}/move?to=acme":                                    "acme does not exist before the move, and holds the app after it: moveAway reads the plan, and the recorder sweeps its answer",
	"GET /v1/apps/{app}/remove?":                                         "the plan of a removal is refused for an app that was deployed, as the sweep's is",
	"UI GET /apps/{app}/remove":                                          "the plan of a removal is refused for an app that was deployed, as the sweep's is",
	"GET /v1/apps/{app}/volumes/{volume}/files?path=secret.txt&max=4096": "the fake node holds no file in the volume; the listing without a path is read",
	"GET /v1/backups/secrets/{name}/delete?":                             "the plan of deleting an organisation's own secret: the box has none named API_KEY",
	"UI GET /secrets/{name}/delete":                                      "the plan of deleting an organisation's own secret: the box has none named API_KEY",
	"GET /v1/platform/secrets/{name}/delete?":                            "the plan of deleting a box secret: API_KEY is not one",
	"UI GET /secrets/box/{name}/delete":                                  "the plan of deleting a box secret: API_KEY is not one",
	"GET /v1/zones?":                                                     "lists Cloudflare's zones, which needs a Cloudflare token the sweep's box does not set",
	"UI GET /device":                                                     "a consent page of agent access, served on the public entry only; the sweep's UI is the private listener",
	"UI GET /oauth/authorize":                                            "a consent page of agent access, served on the public entry only; the sweep's UI is the private listener",
	"UI GET /sign-in":                                                    "sends a person who is signed in home; every reader is",
}

// checkUnread fails on a GET route or UI page that no reader of the sweep
// read (answered 200), unless sweepUnread lists it, on an entry there that
// was read or names nothing the sweep reads, and on any answer of 500 or
// more.
func (b *sweepBox) checkUnread(t *testing.T) {
	t.Helper()
	for key, codes := range b.answered {
		if slices.ContainsFunc(codes, func(c int) bool { return c >= 500 }) {
			t.Errorf("%s answered %v: a server error is never a reason not to read", key, codes)
		}
		why, listed := sweepUnread[key]
		switch read := slices.Contains(codes, http.StatusOK); {
		case read && listed:
			t.Errorf("%s is read now (%v): take it off sweepUnread (%s)", key, codes, why)
		case !read && !listed:
			t.Errorf("%s answered %v to every reader: the sweep cannot see what it shows; make one reader read it, or list it in sweepUnread with why", key, codes)
		}
	}
	for key := range sweepUnread {
		if _, ok := b.answered[key]; !ok {
			t.Errorf("sweepUnread lists %s, which the sweep does not read: take it off", key)
		}
	}
}
