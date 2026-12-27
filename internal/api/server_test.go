package api

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const (
	org           = "default"
	sessionSecret = "s3ss10n-s3cr3t-value"
	dbPassword    = "db-p4ssw0rd-value"
)

type fakeDriver struct{}

func (fakeDriver) Containers(_ context.Context, nm *names.Table, id store.DataIdentity, _, _, name string, r spec.Resource) ([]model.Container, []model.VolumeSpec, error) {
	vol := nm.Name(names.Volume, name+"-data")
	return []model.Container{{
			Name:      nm.Name(names.Container, name),
			Image:     "postgres:" + r.Postgres,
			Env:       map[string]string{"POSTGRES_PASSWORD": dbPassword},
			SecretEnv: []string{"POSTGRES_PASSWORD"},
			Mounts:    []model.Mount{{Volume: vol, ContainerPath: "/var/lib/postgresql/data"}},
		}},
		[]model.VolumeSpec{{Name: vol, Path: id.Org + "/" + id.Name + "/" + name}}, nil
}

// Outputs are the postgres driver's: the resource is reached by its name.
func (fakeDriver) Outputs(_ context.Context, _ *names.Table, id store.DataIdentity, _, _, name string, _ spec.Resource) (map[string]data.Output, error) {
	host, app := name, id.Name
	return map[string]data.Output{
		"url":      {Value: "postgres://" + app + ":" + dbPassword + "@" + host + ":5432/" + app, Secret: true},
		"host":     {Value: host},
		"port":     {Value: "5432"},
		"user":     {Value: app},
		"database": {Value: app},
	}, nil
}

var galerieImages = map[string]string{
	"api":   "ghcr.io/x/galerie-api@sha256:aaa",
	"web":   "ghcr.io/x/galerie-web@sha256:bbb",
	"caddy": "ghcr.io/x/galerie-caddy@sha256:ccc",
}

const blogSpec = `name: blog
services:
  site:
    image: nginx:1.27
`

type fixture struct {
	st       *store.Store
	log      *audit.Log
	vault    *secrets.Vault
	settings *settings.Store
	holder   *settings.Holder
	srv      *Server
	http     *httptest.Server
	owner    *Client
	node     *Client
	nodeID   string
	nodeTok  string
	opts     Options       // the server's, for reopened
	waits    *attemptWaits // the sign-in attempts' waits, recorded in place of waited
}

func galerieSpec(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../spec/testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// testClient is a Client of its own HTTP transport (not
// http.DefaultTransport, which tests share), closed when the test ends.
func testClient(t *testing.T, url, token string) *Client {
	t.Helper()
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	c := NewClient(url, token)
	c.HTTP = &http.Client{Transport: tr}
	return c
}

func newFixture(t *testing.T, poll time.Duration) *fixture {
	t.Helper()
	return newFixtureWith(t, poll, nil)
}

// fixtureConf is what a test may change before the fixture's server
// starts: its options and the settings seeded (setting key to a Go value;
// nil leaves the key unset).
type fixtureConf struct {
	Options
	Settings map[string]any
}

// defaultSettings are the fixture's settings: domain, registry, and
// ingress on the fixture's node "box".
const zoneIDExample = "00000000000000000000000000000000"

func defaultSettings() map[string]any {
	return map[string]any{"domain": "example.com", "registry": "ghcr.io/example", "ingress.node": "box"}
}

// newFixtureWith lets a test change the server options and the seeded
// settings (defaultSettings).
func newFixtureWith(t *testing.T, poll time.Duration, opt func(*fixtureConf)) *fixture {
	t.Helper()
	ctx := context.Background()
	st, err := storetest.Open(t, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	vault := secrets.New(log)
	ss := settings.NewStore(vault, log)
	holder := settings.NewHolder(org, settingsLoad(ss, st))
	conf := fixtureConf{
		Options:  Options{Store: st, Audit: log, Vault: vault, Data: fakeDriver{}, PollTimeout: poll, Settings: holder, SettingsStore: ss},
		Settings: defaultSettings(),
	}
	if opt != nil {
		opt(&conf)
	}
	if conf.DirectLookup == nil {
		// No test asks the real resolver: in direct mode every name is
		// unknown unless a test gives its own (useDirectFakes).
		conf.DirectLookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
	}
	if conf.Cloudflare != nil && conf.Settings["cloudflare.zones"] == nil {
		// A test client stands in for Cloudflare: the zones holding the
		// hosts the tests deploy, as ticked in Settings.
		conf.Settings["cloudflare.zones"] = []config.ZoneConf{
			{ID: zoneIDExample, Name: "example.com"}, {ID: zoneIDTest, Name: "example.test"}, {ID: zoneIDGalerie, Name: "example.net"}}
	}
	seedSettings(t, ss, st, conf.Settings)
	opts := conf.Options
	srv := New(opts)
	waits := &attemptWaits{}
	srv.Service().attemptClk = waits
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)

	ownerTok, err := CreateLegacyOwnerToken(ctx, st, log, org)
	if err != nil {
		t.Fatal(err)
	}
	joinTok, err := CreateJoinToken(ctx, st, log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{st: st, log: log, vault: vault, settings: ss, holder: holder, srv: srv, http: hs, owner: testClient(t, hs.URL, ownerTok), opts: opts, waits: waits}
	reg, err := NewClient(hs.URL, "").Register(ctx, joinTok, NodeInfo{
		Name: "box", Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 4, MemoryMB: 8192,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	f.nodeID = reg.NodeID
	if conf.PublicListen != "" {
		// The fixture's node reported its sg-edge gateway: public_listen's.
		host, _, _ := net.SplitHostPort(conf.PublicListen)
		srv.service.edgeGW.note(f.nodeID, host, edgeGatewaysOf(config.DefaultEdgeSubnet))
	}
	f.node = testClient(t, hs.URL, reg.NodeToken)
	f.nodeTok = reg.NodeToken
	if err := vault.Set(ctx, allApps(st, org), "galerie", "SESSION_SECRET", sessionSecret, "owner"); err != nil {
		t.Fatal(err)
	}
	return f
}

// reopened is a server started on the database at path, a copy of f's:
// nothing is in memory yet, no setting and no key.
func (f *fixture) reopened(t *testing.T, path string) *fixture {
	t.Helper()
	st, err := storetest.Open(t, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	vault := secrets.New(log)
	ss := settings.NewStore(vault, log)
	holder := settings.NewHolder(org, settingsLoad(ss, st))
	opts := f.opts
	opts.Store, opts.Audit, opts.Vault, opts.Settings, opts.SettingsStore = st, log, vault, holder, ss
	if opts.Cloudflare != nil {
		opts.Cloudflare = newFakeCloudflare()
	}
	srv := New(opts)
	srv.Service().attemptClk = f.waits
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return &fixture{st: st, log: log, vault: vault, settings: ss, holder: holder, srv: srv, http: hs, opts: opts, waits: f.waits,
		owner: testClient(t, hs.URL, f.owner.Token), node: testClient(t, hs.URL, f.node.Token), nodeID: f.nodeID, nodeTok: f.nodeTok}
}

// seedSettings stores values (setting key to a Go value; nil is skipped)
// in the default org, one Commit per group, before the server reads them.
func seedSettings(t *testing.T, ss *settings.Store, st *store.Store, values map[string]any) {
	t.Helper()
	byGroup := map[settings.Group]map[string]json.RawMessage{}
	for k, v := range values {
		if v == nil {
			continue
		}
		e, ok := settings.Lookup(k)
		if !ok {
			t.Fatalf("seed: unknown setting %s", k)
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if byGroup[e.Group] == nil {
			byGroup[e.Group] = map[string]json.RawMessage{}
		}
		byGroup[e.Group][k] = b
	}
	for _, g := range settings.Groups() {
		if vs := byGroup[g]; vs != nil {
			if _, _, err := ss.Commit(context.Background(), "owner", allApps(st, org), vs); err != nil {
				t.Fatalf("seed %s: %v", g, err)
			}
		}
	}
}

func (f *fixture) auditActions(t *testing.T) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, org), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// platformActions is the platform log, where a node's own entries go
// (node.*, its upgrade.* outcomes): a node is the box's.
func (f *fixture) platformActions(t *testing.T) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, platformOrg), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// platformCount is how many platform log entries have action.
func (f *fixture) platformCount(t *testing.T, action string) int {
	n := 0
	for _, e := range f.platformActions(t) {
		if e.Action == action {
			n++
		}
	}
	return n
}

func findEntry(es []audit.Entry, action string) (audit.Entry, bool) {
	for _, e := range es {
		if e.Action == action {
			return e, true
		}
	}
	return audit.Entry{}, false
}

func containerNames(a *model.Assignment) []string {
	var out []string
	for _, c := range a.Containers {
		out = append(out, c.Name)
	}
	return out
}

func wantStatus(t *testing.T, err error, code int) {
	t.Helper()
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != code {
		t.Fatalf("err = %v, want HTTP %d", err, code)
	}
	if ae.Message == "" {
		t.Errorf("HTTP %d with empty error message", code)
	}
	if s := codeStatus(ae.Code); s != code {
		t.Errorf("HTTP %d with code %q (of status %d)", code, ae.Code, s)
	}
}

func TestDeployCreatesAssignmentAndAudit(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()

	depID, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages)
	if err != nil {
		t.Fatal(err)
	}
	if depID == "" {
		t.Fatal("empty deployment id")
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if a == nil || a.Generation < 1 || a.NodeID != f.nodeID {
		t.Fatalf("assignment = %+v", a)
	}
	for _, n := range []string{objName(t, f.st, org, "galerie", "api"), objName(t, f.st, org, "galerie", "web"), objName(t, f.st, org, "galerie", "caddy"), objName(t, f.st, org, "galerie", "db")} {
		if !slices.Contains(containerNames(a), n) {
			t.Errorf("assignment lacks %s: %v", n, containerNames(a))
		}
	}

	es := f.auditActions(t)
	start, ok := findEntry(es, "deploy.start")
	if !ok || start.Actor != "owner" || start.Target != "galerie" || start.Data["deployment"] != depID {
		t.Errorf("deploy.start = %+v (found %v)", start, ok)
	}
	if e, ok := findEntry(es, "spec.put"); !ok || e.Actor != "owner" {
		t.Errorf("spec.put = %+v (found %v)", e, ok)
	}
	for _, e := range es {
		if s := e.Action + e.Target + toJSON(t, e.Data); strings.Contains(s, sessionSecret) || strings.Contains(s, dbPassword) {
			t.Errorf("secret in audit entry %+v", e)
		}
	}

	st, err := f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Apps) != 1 || st.Apps[0].Name != "galerie" || st.Apps[0].LatestDeployment == nil ||
		st.Apps[0].LatestDeployment.ID != depID || st.Apps[0].LatestDeployment.State != "running" {
		t.Errorf("status apps = %+v", st.Apps)
	}
	if len(st.Nodes) != 1 || st.Nodes[0].Name != "box" || st.Nodes[0].LastSeen.IsZero() {
		t.Errorf("status nodes = %+v", st.Nodes)
	}
	// Both resources are backed up from the deploy on, unverified until run.
	if len(st.Backups) != 2 || st.Backups[0].Resource != "galerie/db" || st.Backups[0].State != "unverified" ||
		st.Backups[1].Resource != "galerie/media" || st.Backups[1].State != "unverified" {
		t.Errorf("status backups = %+v", st.Backups)
	}
}

func TestAssignmentIsUnionOfApps(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	names := containerNames(a)
	if !slices.Contains(names, objName(t, f.st, org, "blog", "site")) || !slices.Contains(names, objName(t, f.st, org, "galerie", "api")) {
		t.Fatalf("union lacks an app: %v", names)
	}
	// Sorted by app: blog before galerie.
	if slices.Index(names, objName(t, f.st, org, "blog", "site")) > slices.Index(names, objName(t, f.st, org, "galerie", "api")) {
		t.Errorf("containers not ordered by app: %v", names)
	}
	var nets []string
	for _, n := range a.Networks {
		nets = append(nets, n.Name)
	}
	if !slices.Contains(nets, objName(t, f.st, org, "blog", "default")) || !slices.Contains(nets, objName(t, f.st, org, "galerie", "default")) {
		t.Errorf("networks = %v", nets)
	}

	// Redeploying blog replaces only blog's fragment.
	g := a.Generation
	if _, err := f.owner.Deploy(ctx, "blog", strings.Replace(blogSpec, "nginx:1.27", "nginx:1.28", 1), nil); err != nil {
		t.Fatal(err)
	}
	b, err := f.node.Assignment(ctx, f.nodeID, g)
	if err != nil {
		t.Fatal(err)
	}
	if b == nil || b.Generation <= g {
		t.Fatalf("generation did not advance: %+v", b)
	}
	var site model.Container
	for _, c := range b.Containers {
		if c.Name == objName(t, f.st, org, "blog", "site") {
			site = c
		}
	}
	if site.Image != "nginx:1.28" {
		t.Errorf("blog site image = %q", site.Image)
	}
	if len(b.Containers) != len(a.Containers) || !slices.Contains(containerNames(b), objName(t, f.st, org, "galerie", "api")) {
		t.Errorf("galerie fragment changed: %v", containerNames(b))
	}
}

func TestDeployFailureAudited(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	before, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Validation error: unknown size.
	_, err = f.owner.Deploy(ctx, "blog", strings.Replace(blogSpec, "image: nginx:1.27", "image: nginx:1.27\n    size: huge", 1), nil)
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "huge") {
		t.Errorf("error lacks validation text: %v", err)
	}
	// Resolve error: built service without image.
	_, err = f.owner.Deploy(ctx, "galerie", galerieSpec(t), nil)
	wantStatus(t, err, http.StatusBadRequest)
	// App name mismatch.
	_, err = f.owner.Deploy(ctx, "other", blogSpec, nil)
	wantStatus(t, err, http.StatusBadRequest)

	after, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if after.Generation != before.Generation {
		t.Errorf("failed deploys changed the assignment: gen %d -> %d", before.Generation, after.Generation)
	}
	n := 0
	for _, e := range f.auditActions(t) {
		if e.Action == "deploy.failed" {
			n++
			if e.Actor != "owner" {
				t.Errorf("deploy.failed actor = %q", e.Actor)
			}
		}
	}
	if n != 3 {
		t.Errorf("deploy.failed entries = %d, want 3", n)
	}
}

func TestReportCompletesDeployment(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	depID, err := f.owner.Deploy(ctx, "blog", blogSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	// An older generation does not complete it.
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation - 1,
		Containers: []ContainerState{{Name: objName(t, f.st, org, "blog", "site"), State: "running"}}}); err != nil {
		t.Fatal(err)
	}
	if d := latest(t, f, "blog"); d.State != "running" {
		t.Fatalf("state after stale report = %q", d.State)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
		Containers: []ContainerState{{Name: objName(t, f.st, org, "blog", "site"), State: "running", Health: "healthy"}}}); err != nil {
		t.Fatal(err)
	}
	if d := latest(t, f, "blog"); d.ID != depID || d.State != "done" || d.FinishedAt.IsZero() {
		t.Fatalf("deployment = %+v", d)
	}
	if e, ok := findEntry(f.auditActions(t), "deploy.done"); !ok || e.Data["deployment"] != depID {
		t.Errorf("deploy.done = %+v (found %v)", e, ok)
	}

	// A container error fails the next deployment.
	dep2, err := f.owner.Deploy(ctx, "blog", strings.Replace(blogSpec, "1.27", "1.28", 1), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.node.Assignment(ctx, f.nodeID, a.Generation)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: b.Generation,
		Containers: []ContainerState{{Name: objName(t, f.st, org, "blog", "site"), State: "exited", Error: "pull failed"}},
		Events:     []Event{{Kind: "apply.error", Message: "pull failed"}}}); err != nil {
		t.Fatal(err)
	}
	if d := latest(t, f, "blog"); d.ID != dep2 || d.State != "failed" || !strings.Contains(d.Error, reasonUnknown) {
		t.Fatalf("deployment = %+v", d)
	}
	e, ok := findEntry(f.auditActions(t), "deploy.failed")
	if !ok || e.Data["deployment"] != dep2 || e.Actor != "node:box" {
		t.Errorf("deploy.failed = %+v (found %v)", e, ok)
	}
}

func latest(t *testing.T, f *fixture, app string) Deployment {
	t.Helper()
	st, err := f.owner.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range st.Apps {
		if a.Name == app && a.LatestDeployment != nil {
			return *a.LatestDeployment
		}
	}
	t.Fatalf("no deployment for %s in %+v", app, st.Apps)
	return Deployment{}
}

func TestUnauthenticatedRejected(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	for _, c := range []*Client{NewClient(f.http.URL, ""), NewClient(f.http.URL, "not-a-token")} {
		_, err := c.Status(ctx)
		wantStatus(t, err, http.StatusUnauthorized)
		_, err = c.Deploy(ctx, "blog", blogSpec, nil)
		wantStatus(t, err, http.StatusUnauthorized)
		_, err = c.Assignment(ctx, f.nodeID, 0)
		wantStatus(t, err, http.StatusUnauthorized)
		_, err = c.RevealSecret(ctx, "galerie", "SESSION_SECRET")
		wantStatus(t, err, http.StatusUnauthorized)
		_, err = c.Audit(ctx, true)
		wantStatus(t, err, http.StatusUnauthorized)
	}
	// Raw request: JSON error body, no WWW details leaking.
	resp, err := http.Get(f.http.URL + "/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Errorf("status %d content-type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}

func TestNodeTokenCannotDeploy(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	_, err := f.node.Deploy(ctx, "blog", blogSpec, nil)
	wantStatus(t, err, http.StatusForbidden)
	err = f.node.SetEnv(ctx, "blog", "site.FOO", "bar")
	wantStatus(t, err, http.StatusForbidden)
	err = f.node.SetSecret(ctx, "blog", "TOKEN", "x")
	wantStatus(t, err, http.StatusForbidden)
	_, err = f.node.Status(ctx)
	wantStatus(t, err, http.StatusForbidden)
	// A node cannot read another node's assignment.
	_, err = f.node.Assignment(ctx, "someone-else", 0)
	wantStatus(t, err, http.StatusForbidden)
	if _, ok := findEntry(f.auditActions(t), "deploy.start"); ok {
		t.Error("node deploy reached deploy.start")
	}
}

// The long-poll's timeout runs on a fake clock that is never stepped: its
// answer came from the change.
func TestAssignmentLongPollReturnsOnChange(t *testing.T) {
	f := newFixture(t, 5*time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	fk := onFakeClock(f)

	type res struct {
		a   *model.Assignment
		err error
	}
	ch := make(chan res, 1)
	go func() {
		got, err := f.node.Assignment(ctx, f.nodeID, a.Generation)
		ch <- res{got, err}
	}()
	fk.BlockUntil(1) // the long-poll is under way
	select {
	case r := <-ch:
		t.Fatalf("long-poll returned before a change: %+v", r)
	default:
	}
	if _, err := f.owner.Deploy(ctx, "blog", strings.Replace(blogSpec, "1.27", "1.28", 1), nil); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-ch:
		if r.err != nil || r.a == nil || r.a.Generation <= a.Generation {
			t.Fatalf("long-poll = %+v", r)
		}
	case <-time.After(testwait.Ceiling):
		t.Fatal("long-poll did not return on change")
	}
}

func TestAssignmentLongPollTimesOut(t *testing.T) {
	f := newFixture(t, 150*time.Millisecond)
	ctx := context.Background()
	start := time.Now()
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil || a != nil {
		t.Fatalf("assignment = %+v, %v; want nil (204)", a, err)
	}
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Errorf("returned after %v, want a wait", d)
	}
}

func TestRevealRequiresOwner(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	_, err := f.node.RevealSecret(ctx, "galerie", "SESSION_SECRET")
	wantStatus(t, err, http.StatusForbidden)
	if _, ok := findEntry(f.auditActions(t), "secret.reveal"); ok {
		t.Fatal("node reveal was audited as a reveal")
	}
	v, err := f.owner.RevealSecret(ctx, "galerie", "SESSION_SECRET")
	if err != nil || v != sessionSecret {
		t.Fatalf("reveal = %q, %v", v, err)
	}
	if e, ok := findEntry(f.auditActions(t), "secret.reveal"); !ok || e.Actor != "owner" {
		t.Errorf("secret.reveal = %+v (found %v)", e, ok)
	}
	_, err = f.owner.RevealSecret(ctx, "galerie", "MISSING")
	wantStatus(t, err, http.StatusNotFound)
}

func TestSecretsAndEnvOverrides(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if err := f.owner.SetSecret(ctx, "galerie", "SESSION_SECRET", "rotated-value"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	if err := f.owner.SetEnv(ctx, "galerie", "api.WARN_DAYS", "45"); err != nil {
		t.Fatal(err)
	}
	err := f.owner.SetEnv(ctx, "galerie", "api.SESSION_SECRET", "x")
	wantStatus(t, err, http.StatusBadRequest)
	err = f.owner.SetEnv(ctx, "galerie", "nodot", "x")
	wantStatus(t, err, http.StatusBadRequest)

	env, err := f.owner.Env(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	var warn, sess *EnvVar
	for i, v := range env["api"] {
		switch v.Name {
		case "WARN_DAYS":
			warn = &env["api"][i]
		case "SESSION_SECRET":
			sess = &env["api"][i]
		}
	}
	if warn == nil || warn.Value != "45" || warn.Source != "dashboard" || !warn.Conflict {
		t.Errorf("WARN_DAYS = %+v", warn)
	}
	if sess == nil || sess.Value != secrets.MaskedDisplay || !sess.Secret {
		t.Errorf("SESSION_SECRET = %+v", sess)
	}
	if s := toJSON(t, env); strings.Contains(s, "rotated-value") || strings.Contains(s, dbPassword) {
		t.Errorf("secret value in env view: %s", s)
	}
	es := f.auditActions(t)
	if e, ok := findEntry(es, "env.set"); !ok || e.Actor != "owner" || e.Target != "galerie/api.WARN_DAYS" {
		t.Errorf("env.set = %+v (found %v)", e, ok)
	}
	if e, ok := findEntry(es, "secret.set"); !ok || toJSON(t, e.Data) == "" || strings.Contains(toJSON(t, e.Data), "rotated-value") {
		t.Errorf("secret.set = %+v", e)
	}
}

func TestRegisterConsumesJoinToken(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	join, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(f.http.URL, "")
	reg, err := c.Register(ctx, join, NodeInfo{Name: "edge", Arch: "arm64", Location: "home"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if reg.NodeID == "" || reg.NodeToken == "" || reg.NodeID == f.nodeID {
		t.Fatalf("register = %+v", reg)
	}
	_, err = c.Register(ctx, join, NodeInfo{Name: "edge2", Arch: "arm64"}, "")
	wantStatus(t, err, http.StatusUnauthorized)
	// The owner token is not a join token.
	_, err = c.Register(ctx, f.owner.Token, NodeInfo{Name: "edge3", Arch: "arm64"}, "")
	wantStatus(t, err, http.StatusUnauthorized)

	if e, ok := findEntry(f.auditActions(t), "node.register"); !ok || !strings.HasPrefix(e.Actor, "node:") {
		t.Errorf("node.register = %+v (found %v)", e, ok)
	}
	// Tokens are stored hashed.
	for _, tbl := range []string{"api_tokens", "node_tokens", "join_tokens"} {
		rows, err := store.Unscoped(f.st, "test").QueryContext(context.Background(), `SELECT hash FROM `+tbl)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var h string
			if err := rows.Scan(&h); err != nil {
				t.Fatal(err)
			}
			if h == join || h == reg.NodeToken || h == f.owner.Token || len(h) != 64 {
				t.Errorf("%s stores %q, not a sha256 hex", tbl, h)
			}
		}
		rows.Close()
	}
}

// A join token cannot take over a registered node name; only a token minted
// to replace that name can, and it keeps the node's id.
func TestRegisterExistingNameNeedsReplaceToken(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	c := NewClient(f.http.URL, "")
	join, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Register(ctx, join, NodeInfo{Name: "box", Arch: "amd64"}, "")
	wantStatus(t, err, http.StatusConflict)
	var ae *Error
	if errors.As(err, &ae) && !strings.Contains(ae.Message, "--replace box") {
		t.Errorf("refusal %q does not name --replace box", ae.Message)
	}
	// The refused token is still unused, and the old node token still works.
	if err := f.node.Report(ctx, f.nodeID, Report{}); err != nil {
		t.Fatalf("node token after refused takeover: %v", err)
	}
	if reg, err := c.Register(ctx, join, NodeInfo{Name: "box2", Arch: "amd64"}, ""); err != nil || reg.NodeID == f.nodeID {
		t.Fatalf("refused token not reusable for a new name: %+v, %v", reg, err)
	}

	if _, err := CreateReplaceJoinToken(ctx, f.st, f.log, org, "nosuch", "sheerglass", ""); err == nil {
		t.Error("replace token minted for an unknown node")
	}
	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, org, "box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	// A replace token binds only the name it was minted for.
	_, err = c.Register(ctx, repl, NodeInfo{Name: "box2", Arch: "amd64"}, "")
	wantStatus(t, err, http.StatusConflict)
	_, err = c.Register(ctx, repl, NodeInfo{Name: "box3", Arch: "amd64"}, "")
	wantStatus(t, err, http.StatusConflict)
	reg, err := c.Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if reg.NodeID != f.nodeID {
		t.Errorf("replaced node id = %s, want %s", reg.NodeID, f.nodeID)
	}
	err = f.node.Report(ctx, f.nodeID, Report{})
	wantStatus(t, err, http.StatusUnauthorized)
	if _, err := c.Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, ""); err == nil {
		t.Error("replace token used twice")
	}
	found := false
	for _, e := range f.auditActions(t) {
		if e.Action == "token.join.create" && strings.Contains(toJSON(t, e.Data), `"replace":"box"`) {
			found = true
		}
	}
	if !found {
		t.Error("no token.join.create audit entry naming replace box")
	}
}

func TestAuditEndpointVerifies(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	r, err := f.owner.Audit(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if r.Verified == nil || !*r.Verified || r.FirstBad != 0 || len(r.Entries) == 0 {
		t.Errorf("audit = %+v", r)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE audit SET actor='mallory' WHERE seq=1`); err != nil {
		t.Fatal(err)
	}
	r, err = f.owner.Audit(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if r.Verified == nil || *r.Verified || r.FirstBad != 1 {
		t.Errorf("tampered audit = verified %v first_bad %d", r.Verified, r.FirstBad)
	}
}

func TestAuditVerifyEndpoint(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	r, err := f.owner.VerifyAudit(ctx)
	if err != nil || !r.Verified || r.FirstBad != 0 {
		t.Fatalf("intact chain = %+v, %v", r, err)
	}
	// An edited row below the head leaves the head seq unchanged: the
	// endpoint must still see it.
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE audit SET actor='mallory' WHERE seq=1`); err != nil {
		t.Fatal(err)
	}
	r, err = f.owner.VerifyAudit(ctx)
	if err != nil || r.Verified || r.FirstBad != 1 {
		t.Errorf("tampered chain = %+v, %v", r, err)
	}
	// ?verify=1 on /v1/audit keeps working.
	if a, err := f.owner.Audit(ctx, true); err != nil || a.Verified == nil || *a.Verified || a.FirstBad != 1 {
		t.Errorf("audit?verify=1 = %+v, %v", a, err)
	}
}

func TestListenRefusesWildcard(t *testing.T) {
	for _, addr := range []string{":7700", "0.0.0.0:7700", "[::]:7700", "", "7700"} {
		if err := CheckListen(addr); err == nil {
			t.Errorf("CheckListen(%q) = nil, want error", addr)
		}
	}
	for _, addr := range []string{"100.64.0.1:7700", "[fd7a:115c:a1e0::1]:7700"} {
		if err := CheckListen(addr); err != nil {
			t.Errorf("CheckListen(%q) = %v", addr, err)
		}
	}
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRedeploySupersedesRunningDeployment(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	first, err := f.owner.Deploy(ctx, "blog", blogSpec, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.owner.Deploy(ctx, "blog", strings.Replace(blogSpec, "1.27", "1.28", 1), nil)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := allApps(f.st, org).Deployments(ctx, "blog")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range ds {
		switch d.ID {
		case first:
			if d.State != DeployFailed || d.Error != "superseded by "+second || d.FinishedAt.IsZero() {
				t.Errorf("first deployment = %+v", d)
			}
		case second:
			if d.State != DeployRunning {
				t.Errorf("second deployment = %+v", d)
			}
		}
	}
	e, ok := findEntry(f.auditActions(t), "deploy.failed")
	if !ok || e.Data["deployment"] != first || e.Actor != "owner" || e.Data["error"] != "superseded by "+second {
		t.Errorf("deploy.failed = %+v (found %v)", e, ok)
	}
}

func TestHealthCheckedContainerNeedsHealthy(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	withHealth := blogSpec + "    health: {cmd: [curl, -f, http://localhost/]}\n"
	if _, err := f.owner.Deploy(ctx, "blog", withHealth, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"", "starting", "unhealthy"} {
		if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
			Containers: []ContainerState{{Name: objName(t, f.st, org, "blog", "site"), State: "running", Health: h}}}); err != nil {
			t.Fatal(err)
		}
		if d := latest(t, f, "blog"); d.State != DeployRunning {
			t.Fatalf("health %q: state = %q, want running", h, d.State)
		}
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
		Containers: []ContainerState{{Name: objName(t, f.st, org, "blog", "site"), State: "running", Health: HealthOK}}}); err != nil {
		t.Fatal(err)
	}
	if d := latest(t, f, "blog"); d.State != DeployDone {
		t.Fatalf("state = %q, want done", d.State)
	}
}

// A deployment whose health check passes only after the agent applied it
// (a new postgres resource starts as "starting") waits on a report the
// agent does not send by itself: every poll answer asks for one until a
// report settles it.
func TestPollAsksForAReportWhileADeploymentWaits(t *testing.T) {
	f := newFixture(t, 50*time.Millisecond)
	ctx := context.Background()
	reportGateway(t, f, "10.254.254.1") // heard from: no ask for its gateway
	poll := func(step string, want bool) {
		t.Helper()
		ans, err := f.node.Poll(ctx, f.nodeID, 1<<40, "")
		if err != nil {
			t.Fatal(err)
		}
		if ans.ReportRequested != want {
			t.Errorf("%s: report requested = %v, want %v", step, ans.ReportRequested, want)
		}
	}
	poll("nothing deployed", false)
	withHealth := blogSpec + "    health: {cmd: [curl, -f, http://localhost/]}\n"
	if _, err := f.owner.Deploy(ctx, "blog", withHealth, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	site := objName(t, f.st, org, "blog", "site")
	report := func(health string) {
		t.Helper()
		if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
			Containers: []ContainerState{{Name: site, State: StateRunning, Health: health}}}); err != nil {
			t.Fatal(err)
		}
	}
	poll("deployed, not yet reported", true)
	report("starting")
	poll("reported starting", true)
	poll("still starting", true)
	report(HealthOK)
	if d := latest(t, f, "blog"); d.State != DeployDone {
		t.Fatalf("state = %q, want done", d.State)
	}
	poll("after deploy.done", false)

	// A deployment that ends without a report (superseded, failed) asks
	// nothing more once the next one settles.
	if _, err := f.owner.Deploy(ctx, "blog", strings.Replace(withHealth, "1.27", "1.28", 1), nil); err != nil {
		t.Fatal(err)
	}
	poll("second deployment waits", true)
	if a, err = f.node.Assignment(ctx, f.nodeID, 0); err != nil {
		t.Fatal(err)
	}
	report("unhealthy")
	poll("second deployment unhealthy", true)
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
		Containers: []ContainerState{{Name: site, State: StateRunning, Error: "exited 1"}}}); err != nil {
		t.Fatal(err)
	}
	if d := latest(t, f, "blog"); d.State != DeployFailed {
		t.Fatalf("state = %q, want failed", d.State)
	}
	poll("after deploy.failed", false)
}

func TestReportRaisesGenerationAfterReset(t *testing.T) {
	// A fresh control plane (e.g. restored from an old backup) meets an
	// agent that already applied generation 7.
	f := newFixture(t, 50*time.Millisecond)
	ctx := context.Background()
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: 7, Containers: []ContainerState{}}); err != nil {
		t.Fatal(err)
	}
	e, ok := findEntry(f.platformActions(t), "node.generation_raised")
	if !ok || e.Target != f.nodeID || e.Data["old"] != float64(0) || e.Data["new"] != float64(7) {
		t.Fatalf("node.generation_raised = %+v (found %v)", e, ok)
	}
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 7)
	if err != nil || a == nil || a.Generation != 8 || !slices.Contains(containerNames(a), objName(t, f.st, org, "blog", "site")) {
		t.Fatalf("assignment after raise = %+v, %v; want generation 8", a, err)
	}
	// A report at or below the stored generation raises nothing.
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: 8, ContainersUnknown: true}); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range f.platformActions(t) {
		if e.Action == "node.generation_raised" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d node.generation_raised entries, want 1", n)
	}
}

// A rollback of the server's upgrade can lose a deploy that a node has already
// applied: the restored database's counter is behind the node. The node's next
// report raises it, also when the node refused an assignment as not newer
// meanwhile, and the deploy after that is applied.
func TestRollbackThatLostADeployStopsNoNode(t *testing.T) {
	f := newFixture(t, 50*time.Millisecond)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil || a == nil || a.Generation != 1 {
		t.Fatalf("first assignment = %+v, %v", a, err)
	}
	// The node applied generation 2, a deploy that the rollback lost, and
	// refused a 2 that the server, back at 1, offered meanwhile.
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: 2, Seen: 2, Containers: []ContainerState{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err = f.node.Assignment(ctx, f.nodeID, 2)
	if err != nil || a == nil || a.Generation <= 2 || !slices.Contains(containerNames(a), objName(t, f.st, org, "blog", "site")) {
		t.Fatalf("assignment after the report = %+v, %v; want one newer than 2", a, err)
	}
}

func TestReportRaisesGenerationToSeen(t *testing.T) {
	// The agent applied 7 and rejected 9; the next assignment must be 10.
	f := newFixture(t, 50*time.Millisecond)
	ctx := context.Background()
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: 7, Seen: 9, Containers: []ContainerState{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 9)
	if err != nil || a == nil || a.Generation != 10 {
		t.Fatalf("assignment = %+v, %v; want generation 10", a, err)
	}
}

// A report cannot push the generation counter toward overflow: each report
// raises it by at most maxGenerationRaise above the stored generation, and
// the next assignment still gets a larger generation.
func TestReportGenerationRaiseIsBounded(t *testing.T) {
	f := newFixture(t, 50*time.Millisecond)
	ctx := context.Background()
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: math.MaxInt64, Seen: math.MaxInt64, Containers: []ContainerState{}}); err != nil {
		t.Fatal(err)
	}
	e, ok := findEntry(f.platformActions(t), "node.generation_raised")
	if !ok || e.Data["old"] != float64(0) || e.Data["new"] != float64(maxGenerationRaise) {
		t.Fatalf("node.generation_raised = %+v (found %v), want new %d", e, ok, maxGenerationRaise)
	}
	_, g, err := f.st.Assignment(ctx, f.nodeID)
	if err != nil || g != maxGenerationRaise {
		t.Fatalf("stored generation %d, %v; want %d", g, err, maxGenerationRaise)
	}
	// A second forged report climbs one more step only.
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: 1, Seen: math.MaxInt64, Containers: []ContainerState{}}); err != nil {
		t.Fatal(err)
	}
	if _, g, _ = f.st.Assignment(ctx, f.nodeID); g != 2*maxGenerationRaise {
		t.Fatalf("stored generation %d after a second report, want %d", g, 2*maxGenerationRaise)
	}
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 2*maxGenerationRaise)
	if err != nil || a == nil || a.Generation != 2*maxGenerationRaise+1 {
		t.Fatalf("assignment = %+v, %v; want generation %d", a, err, 2*maxGenerationRaise+1)
	}
}

func TestContainersUnknownIsNoInformation(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Unknown containers neither fail nor complete the deployment.
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation, ContainersUnknown: true}); err != nil {
		t.Fatal(err)
	}
	if d := latest(t, f, "blog"); d.State != "running" {
		t.Fatalf("state after unknown report = %q", d.State)
	}
	// The fragment is still pending: a real report completes it.
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
		Containers: []ContainerState{{Name: objName(t, f.st, org, "blog", "site"), State: "running"}}}); err != nil {
		t.Fatal(err)
	}
	if d := latest(t, f, "blog"); d.State != "done" {
		t.Fatalf("state after real report = %q", d.State)
	}
}

func TestAuditSourceFromTransport(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation,
		Events: []Event{{Kind: "restart", Message: "x"}}}); err != nil {
		t.Fatal(err)
	}
	es := f.auditActions(t)
	if e, ok := findEntry(es, "deploy.start"); !ok || e.Source != audit.SourceCLI || e.DigestVersion != audit.DigestV4 {
		t.Errorf("deploy.start = %+v (found %v)", e, ok)
	}
	if e, ok := findEntry(f.platformActions(t), "node.event"); !ok || e.Source != audit.SourceAgent {
		t.Errorf("node.event = %+v (found %v)", e, ok)
	}
	if bad, err := f.log.Verify(ctx, allApps(f.st, org)); err != nil || bad.FirstBad != 0 {
		t.Errorf("verify %+v %v", bad, err)
	}
	// The API exposes source and filters on it, newest first, with a cursor.
	res, err := f.owner.AuditList(ctx, AuditQuery{Source: "agent", Newest: true})
	if err != nil || len(res.Entries) == 0 {
		t.Fatalf("AuditList agent: %+v %v", res, err)
	}
	for _, e := range res.Entries {
		if e.Source != "agent" {
			t.Errorf("entry %+v is not agent", e)
		}
	}
	res, err = f.owner.AuditList(ctx, AuditQuery{App: "blog", Newest: true, Limit: 1})
	if err != nil || len(res.Entries) != 1 || res.Entries[0].Target != "blog" {
		t.Fatalf("AuditList app: %+v %v", res, err)
	}
	next, err := f.owner.AuditList(ctx, AuditQuery{Newest: true, Before: res.Entries[0].Seq, Limit: 1})
	if err != nil || len(next.Entries) != 1 || next.Entries[0].Seq >= res.Entries[0].Seq {
		t.Fatalf("AuditList before: %+v %v", next, err)
	}
	if _, err := f.owner.AuditList(ctx, AuditQuery{App: "50%_"}); err == nil {
		t.Error("invalid app accepted")
	}
}

func TestRegistryLoginFromReport(t *testing.T) {
	f := newFixture(t, time.Second) // registry ghcr.io/example
	ctx := context.Background()
	login := func() *bool {
		t.Helper()
		st, err := f.owner.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.Nodes) != 1 {
			t.Fatalf("nodes = %+v", st.Nodes)
		}
		return st.Nodes[0].RegistryLogin
	}
	// A report without the field (an older agent): unknown.
	if err := f.node.Report(ctx, f.nodeID, Report{}); err != nil {
		t.Fatal(err)
	}
	if got := login(); got != nil {
		t.Errorf("report without registry_hosts: RegistryLogin = %v, want nil", *got)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{RegistryHosts: []string{"docker.io"}}); err != nil {
		t.Fatal(err)
	}
	if got := login(); got == nil || *got {
		t.Errorf("hosts [docker.io] for ghcr.io/example: RegistryLogin = %v, want false", got)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{RegistryHosts: []string{}}); err != nil {
		t.Fatal(err)
	}
	if got := login(); got == nil || *got {
		t.Errorf("no hosts: RegistryLogin = %v, want false", got)
	}
	if err := f.node.Report(ctx, f.nodeID, Report{RegistryHosts: []string{"docker.io", "ghcr.io"}}); err != nil {
		t.Fatal(err)
	}
	if got := login(); got == nil || !*got {
		t.Errorf("hosts [docker.io ghcr.io]: RegistryLogin = %v, want true", got)
	}
	// The same through the nodes list the UI reads.
	ns, err := f.srv.Nodes(ctx, org)
	if err != nil || len(ns) != 1 || ns[0].RegistryLogin == nil || !*ns[0].RegistryLogin {
		t.Errorf("Service.Nodes = %+v, %v", ns, err)
	}
}

// A request in flight when Serve's context ends is not cut off: it runs to
// the end with its context alive, and its effect stands.
func TestServeDrainsRequestsInFlightAtShutdown(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	inside := make(chan struct{})
	var effect atomic.Bool
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(inside)
		time.Sleep(300 * time.Millisecond)
		if r.Context().Err() == nil {
			effect.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, addr, h) }()
	status := make(chan int, 1)
	go func() {
		var res *http.Response
		var err error
		for end := time.Now().Add(testwait.Ceiling); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if res, err = http.Post("http://"+addr+"/", "text/plain", nil); err == nil {
				break
			}
		}
		if err != nil {
			status <- -1
			return
		}
		res.Body.Close()
		status <- res.StatusCode
	}()
	<-inside
	cancel()
	if got := <-status; got != http.StatusOK {
		t.Errorf("in-flight request: status %d, want 200", got)
	}
	if !effect.Load() {
		t.Error("the request's context was cancelled at shutdown, or its effect was lost")
	}
	if err := <-done; err != nil {
		t.Errorf("Serve: %v", err)
	}
}

// An unused join token expires JoinTokenTTL after it was minted (tokens
// minted before expiry existed included). The refusal says so and how to
// mint a new one, and the row stays unused.
func TestExpiredJoinTokenRefused(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	c := NewClient(f.http.URL, "")
	for _, replace := range []bool{false, true} {
		var join string
		var err error
		if replace {
			join, err = CreateReplaceJoinToken(ctx, f.st, f.log, org, "box", "sheerglass", "")
		} else {
			join, err = CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
		}
		if err != nil {
			t.Fatal(err)
		}
		aged := time.Now().Add(-JoinTokenTTL - time.Minute).UnixNano()
		if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE join_tokens SET created_at=? WHERE hash=?`, aged, hashToken(join)); err != nil {
			t.Fatal(err)
		}
		name := "edge"
		if replace {
			name = "box"
		}
		_, err = c.Register(ctx, join, NodeInfo{Name: name, Arch: "arm64"}, "")
		wantStatus(t, err, http.StatusUnauthorized)
		var ae *Error
		if !errors.As(err, &ae) || !strings.Contains(ae.Message, "expired") || !strings.Contains(ae.Message, "24 hours") ||
			!strings.Contains(ae.Message, "sheerglass join-token") {
			t.Errorf("replace=%v: refusal = %v", replace, err)
		}
		var used int64
		if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT used_at FROM join_tokens WHERE hash=?`, hashToken(join)).Scan(&used); err != nil || used != 0 {
			t.Errorf("replace=%v: used_at = %d, %v; want the token left unused", replace, used, err)
		}
	}
	// A token just inside the window still works.
	join, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	fresh := time.Now().Add(-JoinTokenTTL + time.Minute).UnixNano()
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE join_tokens SET created_at=? WHERE hash=?`, fresh, hashToken(join)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Register(ctx, join, NodeInfo{Name: "edge", Arch: "arm64"}, ""); err != nil {
		t.Fatalf("a token inside the window: %v", err)
	}
}

// Every /v1 answer says nosniff, whatever its status or type: the API
// shares its origin with the UI, whose CSP allows same-origin scripts.
func TestAPIResponsesNoSniff(t *testing.T) {
	f := newFixture(t, time.Second)
	for _, c := range []struct {
		method, path, token string
	}{
		{http.MethodGet, "/v1/info", f.owner.Token},
		{http.MethodGet, "/v1/info", ""},
		{http.MethodGet, "/v1/no-such-route", f.owner.Token},
		{http.MethodDelete, "/v1/info", f.owner.Token},
	} {
		req, err := http.NewRequest(c.method, f.http.URL+c.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if got := res.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s %s (status %d): X-Content-Type-Options = %q", c.method, c.path, res.StatusCode, got)
		}
	}
}

// The registry pull login is served to a node for images on the configured
// registry only, and never shown or audited.
// deployImage deploys app, one service web running image, on f's node: a
// node is handed a pull login only for an image its organisations use.
func deployImage(t *testing.T, owner *Client, app, image string) {
	t.Helper()
	if _, err := owner.Deploy(context.Background(), app, "name: "+app+"\nservices:\n  web:\n    image: "+image+"\n", nil); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryLoginIsServedForTheRegistryOnly(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	const img = "ghcr.io/example/galerie-api@sha256:0000000000000000000000000000000000000000000000000000000000000000"
	deployImage(t, f.owner, "api", img)
	if l, err := loginFor(ctx, f.node, f.nodeID, img, org); err != nil || l != nil {
		t.Fatalf("without a token: %+v %v", l, err)
	}
	const token = "pull-token-value-xyz"
	if _, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"registry.pull_token": token}), false); err != nil {
		t.Fatal(err)
	}
	l, err := loginFor(ctx, f.node, f.nodeID, img, org)
	if err != nil || l == nil || *l != (model.RegistryAuth{Host: "ghcr.io", Username: DefaultRegistryUser, Password: token}) {
		t.Fatalf("login = %+v %v", l, err)
	}
	for _, other := range []string{"caddy:2", "docker.io/library/postgres:17", "ghcr.io.evil.example/x:1", "evil.example/ghcr.io/x:1"} {
		if l, err := loginFor(ctx, f.node, f.nodeID, other, org); err != nil || l != nil {
			t.Errorf("%s: %+v %v", other, l, err)
		}
	}
	if _, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"registry.username": "bot", "registry.pull_token": token}), false); err != nil {
		t.Fatal(err)
	}
	if l, _ = loginFor(ctx, f.node, f.nodeID, img, org); l == nil || l.Username != "bot" {
		t.Fatalf("login = %+v", l)
	}
	// Another registry without a user: nothing is served.
	if _, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"registry.username": "", "registry": "registry.example/team"}), false); err != nil {
		t.Fatal(err)
	}
	deployImage(t, f.owner, "team", "registry.example/team/x:1")
	if l, err := loginFor(ctx, f.node, f.nodeID, "registry.example/team/x:1", org); err != nil || l != nil {
		t.Fatalf("no user on registry.example: %+v %v", l, err)
	}
	// Only nodes may ask.
	if _, err := loginFor(ctx, f.owner, f.nodeID, img, org); err == nil {
		t.Error("the owner token was served a node login")
	}
	for _, e := range f.auditActions(t) {
		if strings.Contains(e.Action+e.Target+toJSON(t, e.Data), token) {
			t.Errorf("token in audit entry %+v", e)
		}
	}
	r, err := f.owner.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(toJSON(t, r), token) {
		t.Error("token in the settings view")
	}
}
