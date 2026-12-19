package upgrade

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/units"
)

const listen = "100.64.0.1:7700"

var (
	oldServer = []byte("\x7fELF old server")
	newServer = []byte("\x7fELF new server")
	oldAgent  = []byte("\x7fELF old agent")
	newAgent  = []byte("\x7fELF new agent")
)

// fakeSystemd records systemctl calls; onStart runs when sheerglassd starts.
type fakeSystemd struct {
	calls   []string
	active  map[string]bool
	onStart func()
	fail    map[string]error
}

func (f *fakeSystemd) Systemctl(_ context.Context, args ...string) error {
	c := strings.Join(args, " ")
	f.calls = append(f.calls, c)
	if err := f.fail[c]; err != nil {
		return err
	}
	switch args[0] {
	case "start", "restart":
		for _, u := range args[1:] {
			f.active[u] = true
			if u == units.Server && f.onStart != nil {
				f.onStart()
			}
		}
	case "stop":
		for _, u := range args[1:] {
			f.active[u] = false
		}
	}
	return nil
}

func (f *fakeSystemd) IsActive(_ context.Context, unit string) bool { return f.active[unit] }

type fakeCheck struct {
	version string
	server  func() error
	node    func(time.Time) error
	nodes   []string
	events  []Event
	late    []Event // those of events recorded late (RecordLate)
	noAudit bool    // the release predates upgrade records
}

func (f *fakeCheck) RecordLate(ctx context.Context, ev Event) error {
	if err := f.Record(ctx, ev); err != nil {
		return err
	}
	f.late = append(f.late, ev)
	return nil
}

func (f *fakeCheck) Record(_ context.Context, ev Event) error {
	if f.noAudit {
		return errors.New("404 not found")
	}
	f.events = append(f.events, ev)
	return nil
}

func (f *fakeCheck) Server(context.Context) (string, error) { return f.version, f.server() }
func (f *fakeCheck) NodeSeenSince(_ context.Context, node string, t time.Time) error {
	f.nodes = append(f.nodes, node)
	return f.node(t)
}

type box struct {
	t     *testing.T
	paths Paths
	stage string
	sd    *fakeSystemd
	chk   *fakeCheck
	// differ: the new release's audit tables differ (signingBox).
	differ bool
	// signs: the new release's start signs the log (serve).
	signs bool
}

func newBox(t *testing.T) *box {
	t.Helper()
	root := t.TempDir()
	b := &box{t: t, paths: Paths{
		Bin:       filepath.Join(root, "bin"),
		Releases:  filepath.Join(root, "releases"),
		UnitDir:   filepath.Join(root, "units"),
		StateDB:   filepath.Join(root, "state", "state.db"),
		MasterKey: filepath.Join(root, "state", "master.key"),
		Backups:   filepath.Join(root, "backups"),
	}, stage: filepath.Join(root, "stage")}
	for _, d := range []string{b.paths.Bin, b.paths.UnitDir, filepath.Dir(b.paths.StateDB), b.stage} {
		must(t, os.MkdirAll(d, 0o755))
	}
	st, err := store.Open(b.paths.StateDB, store.Options{Master: storetest.Master})
	must(t, err)
	must(t, st.Close())
	write(t, b.paths.MasterKey, string(storetest.Master))
	write(t, filepath.Join(b.paths.Bin, ServerBin), string(oldServer))
	write(t, filepath.Join(b.paths.Bin, AgentBin), string(oldAgent))
	// The old release: a service that binds its address itself, no socket.
	write(t, filepath.Join(b.paths.UnitDir, units.Server), "old server unit")
	write(t, filepath.Join(b.paths.UnitDir, units.Agent), "old agent unit")
	write(t, filepath.Join(b.stage, ServerBin), string(newServer))
	write(t, filepath.Join(b.stage, AgentBin), string(newAgent))
	b.sd = &fakeSystemd{active: map[string]bool{units.Server: true, units.Agent: true}, fail: map[string]error{}}
	b.chk = &fakeCheck{server: func() error { return nil }, node: func(time.Time) error { return nil }}
	return b
}

func (b *box) upgrader(server, agent bool) *Upgrader {
	return &Upgrader{
		Paths: b.paths, Systemd: b.sd, Check: b.chk,
		DBOptions: func(master []byte) store.Options { return store.Options{Master: master} },
		Opts: Options{Stage: b.stage, Server: server, Agent: agent, Listen: listen, Node: "box1",
			HealthTimeout: 60 * time.Millisecond, Settle: time.Millisecond, NodeTimeout: 60 * time.Millisecond, Poll: 5 * time.Millisecond},
	}
}

func (b *box) read(p string) []byte {
	b.t.Helper()
	data, err := os.ReadFile(p)
	must(b.t, err)
	return data
}

func (b *box) backups() []string {
	ents, _ := os.ReadDir(b.paths.Backups)
	var out []string
	for _, e := range ents {
		if !e.IsDir() {
			continue // recovery-key-checked
		}
		out = append(out, e.Name())
	}
	return out
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, p, s string) {
	t.Helper()
	must(t, os.WriteFile(p, []byte(s), 0o644))
}

func TestFirstUpgradeMovesServerOntoSocketThenAgent(t *testing.T) {
	b := newBox(t)
	if err := b.upgrader(true, true).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) || !bytes.Equal(b.read(filepath.Join(b.paths.Bin, AgentBin)), newAgent) {
		t.Fatal("binaries not swapped")
	}
	want, _ := units.All(listen, "")
	for _, u := range want {
		if string(b.read(filepath.Join(b.paths.UnitDir, u.Name))) != u.Content {
			t.Errorf("%s not installed", u.Name)
		}
	}
	got := strings.Join(b.sd.calls, "|")
	wantCalls := "daemon-reload|stop sheerglassd.socket sheerglassd.service|start sheerglassd.socket|start sheerglassd.service|" +
		"enable sheerglassd.socket sheerglassd.service|enable --now sheerglass-update.path sheerglass-update-check.timer sheerglass-update-check.path|" +
		"daemon-reload|restart sheerglass-agent.service|enable sheerglass-agent.service"
	if got != wantCalls {
		t.Fatalf("systemctl calls:\n got %s\nwant %s", got, wantCalls)
	}
	if len(b.chk.nodes) == 0 || b.chk.nodes[0] != "box1" {
		t.Fatalf("node check = %v", b.chk.nodes)
	}
	bk := b.backups()
	if len(bk) != 1 {
		t.Fatalf("backups = %v", bk)
	}
	dir := filepath.Join(b.paths.Backups, bk[0])
	for _, f := range []string{ServerBin, AgentBin, units.Server, units.Agent, encryptedDB, manifestV2, LogName} {
		if !fileExists(filepath.Join(dir, f)) {
			t.Errorf("backup lacks %s", f)
		}
	}
	if fileExists(filepath.Join(dir, units.Socket)) {
		t.Error("backup holds a socket unit that did not exist")
	}
	if !bytes.Equal(b.read(filepath.Join(dir, ServerBin)), oldServer) {
		t.Error("backup holds the wrong server binary")
	}
}

func TestLaterUpgradeRestartsBehindTheSocket(t *testing.T) {
	b := newBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	write(t, filepath.Join(b.stage, ServerBin), "\x7fELF newer server")
	b.sd.calls = nil
	time.Sleep(1100 * time.Millisecond) // backup directories are named by the second
	must(t, b.upgrader(true, false).Run(context.Background()))
	if got := strings.Join(b.sd.calls, "|"); got != "daemon-reload|restart sheerglassd.service|enable sheerglassd.socket sheerglassd.service" {
		t.Fatalf("calls = %s", got)
	}
}

func TestFailedHealthCheckRollsBackBinaryUnitsAndDatabase(t *testing.T) {
	b := newBox(t)
	before, err := store.SchemaVersion(context.Background(), b.paths.StateDB)
	must(t, err)
	// The new server migrates the database when it starts, then never
	// answers its health check.
	b.sd.onStart = func() {
		if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			return
		}
		st, err := store.Open(b.paths.StateDB, store.Options{Master: storetest.Master})
		must(t, err)
		_, err = store.Unscoped(st, "test").ExecContext(context.Background(), `INSERT INTO schema_migrations(version,name,applied_at) VALUES(500,'new',0)`)
		must(t, err)
		must(t, st.Close())
	}
	b.chk.server = func() error {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			return errors.New("connection refused")
		}
		return nil
	}
	err = b.upgrader(true, true).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rolled back") || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err = %v", err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), oldServer) {
		t.Fatal("server binary not restored")
	}
	if string(b.read(filepath.Join(b.paths.UnitDir, units.Server))) != "old server unit" {
		t.Fatal("server unit not restored")
	}
	if fileExists(filepath.Join(b.paths.UnitDir, units.Socket)) {
		t.Fatal("socket unit that did not exist before was left behind")
	}
	after, err := store.SchemaVersion(context.Background(), b.paths.StateDB)
	must(t, err)
	if after != before {
		t.Fatalf("schema after rollback = %d, want %d (the new release's migration must be undone)", after, before)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, AgentBin)), oldAgent) {
		t.Fatal("the agent was upgraded after the server failed")
	}
	calls := strings.Join(b.sd.calls, "|")
	if !strings.Contains(calls, "stop sheerglassd.socket sheerglassd.service") || !strings.Contains(calls, "disable sheerglassd.socket") {
		t.Fatalf("rollback calls = %s", calls)
	}
	if !strings.HasSuffix(calls, "start sheerglassd.service") {
		t.Fatalf("the old server was not started again: %s", calls)
	}
}

func TestServerThatDiesAfterAnsweringRollsBack(t *testing.T) {
	b := newBox(t)
	b.chk.server = func() error {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			b.sd.active[units.Server] = false // answers once, then crashes
		}
		return nil
	}
	err := b.upgrader(true, false).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "stopped running") {
		t.Fatalf("err = %v", err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), oldServer) {
		t.Fatal("server binary not restored")
	}
}

func TestRefusesADowngrade(t *testing.T) {
	b := newBox(t)
	st, err := store.Open(b.paths.StateDB, store.Options{Master: storetest.Master})
	must(t, err)
	_, err = store.Unscoped(st, "test").ExecContext(context.Background(), `INSERT INTO schema_migrations(version,name,applied_at) VALUES(9999,'future',0)`)
	must(t, err)
	must(t, st.Close())
	err = b.upgrader(true, true).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("err = %v", err)
	}
	if len(b.sd.calls) != 0 || len(b.backups()) != 0 {
		t.Fatalf("a refused upgrade changed something: calls %v backups %v", b.sd.calls, b.backups())
	}
}

func TestUpToDateChangesNothing(t *testing.T) {
	b := newBox(t)
	must(t, b.upgrader(true, true).Run(context.Background()))
	b.sd.calls = nil
	n := len(b.backups())
	must(t, b.upgrader(true, true).Run(context.Background()))
	if len(b.sd.calls) != 0 || len(b.backups()) != n {
		t.Fatalf("calls %v, backups %d -> %d", b.sd.calls, n, len(b.backups()))
	}
}

func TestAgentThatNeverReportsIsRolledBackAlone(t *testing.T) {
	b := newBox(t)
	start := time.Now()
	// The agent reported before the upgrade, never after its restart.
	b.chk.node = func(since time.Time) error {
		if since.Before(start) {
			return nil
		}
		return errors.New("not seen")
	}
	err := b.upgrader(true, true).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "agent upgrade failed") || !strings.Contains(err.Error(), "server upgrade, if any, stands") {
		t.Fatalf("err = %v", err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, AgentBin)), oldAgent) {
		t.Fatal("agent binary not restored")
	}
	if string(b.read(filepath.Join(b.paths.UnitDir, units.Agent))) != "old agent unit" {
		t.Fatal("agent unit not restored")
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
		t.Fatal("the healthy server upgrade was undone")
	}
}

func TestPruneKeepsTheNewest(t *testing.T) {
	b := newBox(t)
	must(t, os.MkdirAll(b.paths.Backups, 0o700))
	for _, d := range []string{"20260101T000000Z", "20260102T000000Z", "20260103T000000Z", "keep-me"} {
		must(t, os.Mkdir(filepath.Join(b.paths.Backups, d), 0o700))
	}
	u := b.upgrader(true, true)
	u.Opts.Keep = 2
	must(t, u.Run(context.Background()))
	got := strings.Join(b.backups(), ",")
	if strings.Contains(got, "20260101") || strings.Contains(got, "20260102") || !strings.Contains(got, "20260103") || !strings.Contains(got, "keep-me") {
		t.Fatalf("backups after prune = %s", got)
	}
}

func TestStagedBinaryMustBeLinux(t *testing.T) {
	b := newBox(t)
	write(t, filepath.Join(b.stage, ServerBin), "MZ windows")
	if err := b.upgrader(true, false).Run(context.Background()); err == nil || !strings.Contains(err.Error(), "not a Linux executable") {
		t.Fatalf("err = %v", err)
	}
}

func TestRefusesWhenTheRunningReleaseIsUnhealthy(t *testing.T) {
	b := newBox(t)
	b.chk.server = func() error { return errors.New("401 unauthorized") }
	err := b.upgrader(true, true).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "running release fails its health check") {
		t.Fatalf("err = %v", err)
	}
	if len(b.sd.calls) != 0 || len(b.backups()) != 0 {
		t.Fatalf("changed something: %v %v", b.sd.calls, b.backups())
	}
}

func TestRefusesAgentUpgradeWhenTheNodeIsSilent(t *testing.T) {
	b := newBox(t)
	b.chk.node = func(time.Time) error { return errors.New("last seen yesterday") }
	err := b.upgrader(false, true).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "--server-only") {
		t.Fatalf("err = %v", err)
	}
}

func TestChangedListenRestartsTheSocket(t *testing.T) {
	b := newBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	b.sd.calls = nil
	time.Sleep(1100 * time.Millisecond)
	u := b.upgrader(true, false)
	u.Opts.Listen = "100.64.0.2:7700"
	// Nothing answers on the new address before the upgrade: the running
	// release is checked where it listens now.
	newAddr := &fakeCheck{server: func() error { return errors.New("connection refused") }, node: b.chk.node}
	u.Current, u.Check = u.Check, newAddr
	newAddr.server = func() error {
		if len(b.sd.calls) == 0 {
			return errors.New("connection refused")
		}
		return nil
	}
	must(t, u.Run(context.Background()))
	want := "daemon-reload|stop sheerglassd.socket sheerglassd.service|start sheerglassd.socket|start sheerglassd.service|enable sheerglassd.socket sheerglassd.service"
	if got := strings.Join(b.sd.calls, "|"); got != want {
		t.Fatalf("calls = %s", got)
	}
	if !strings.Contains(string(b.read(filepath.Join(b.paths.UnitDir, units.Socket))), "100.64.0.2:7700") {
		t.Fatal("socket unit not rewritten")
	}
}

func TestRollbackTouchesNothingWhenTheServerWillNotStop(t *testing.T) {
	b := newBox(t)
	b.chk.server = func() error {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			b.sd.fail["stop sheerglassd.socket sheerglassd.service"] = errors.New("job timed out")
			return errors.New("not answering")
		}
		return nil
	}
	err := b.upgrader(true, false).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no file was restored") || !strings.Contains(err.Error(), "restore by hand") {
		t.Fatalf("err = %v", err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
		t.Fatal("files were restored under a running server")
	}
}

func TestWrongVersionAfterRestartRollsBack(t *testing.T) {
	b := newBox(t)
	b.chk.version = "v1-old"
	u := b.upgrader(true, false)
	u.Opts.Version = "v2"
	err := u.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), `reports version "v1-old", not "v2"`) {
		t.Fatalf("err = %v", err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), oldServer) {
		t.Fatal("not rolled back")
	}
}

// A lost connection or Ctrl-C after the copy aside must not stop the
// upgrade halfway: the rollback still runs to the end.
func TestCancelledCallerStillGetsACompleteRollback(t *testing.T) {
	b := newBox(t)
	ctx, cancel := context.WithCancel(context.Background())
	b.sd.onStart = cancel
	b.chk.server = func() error {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			return errors.New("not answering")
		}
		return nil
	}
	err := b.upgrader(true, false).Run(ctx)
	if err == nil || !strings.Contains(err.Error(), "rolled back to the previous release") {
		t.Fatalf("err = %v", err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), oldServer) {
		t.Fatal("rollback did not finish")
	}
}

// After a change of listen, a failed release rolls back to the previous
// binary on a socket for the new listen: the previous server refuses a
// socket that differs from listen, so the old socket would crash-loop it.
func TestRollbackAfterAListenChangeKeepsTheNewSocket(t *testing.T) {
	b := newBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	time.Sleep(1100 * time.Millisecond)
	bad := []byte("\x7fELF broken release")
	write(t, filepath.Join(b.stage, ServerBin), string(bad))
	b.chk.server = func() error {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), bad) {
			return errors.New("not answering")
		}
		return nil
	}
	u := b.upgrader(true, false)
	u.Opts.Listen = "100.64.0.2:7700"
	err := u.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rolled back to the previous release") {
		t.Fatalf("err = %v", err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
		t.Fatal("binary not rolled back")
	}
	if got := units.ListenStream(string(b.read(filepath.Join(b.paths.UnitDir, units.Socket)))); got != "100.64.0.2:7700" {
		t.Fatalf("socket after rollback listens on %q", got)
	}
}

func linkTarget(t *testing.T, p string) string {
	t.Helper()
	target, err := os.Readlink(p)
	if err != nil {
		t.Fatalf("%s is not a link: %v", p, err)
	}
	return target
}

// Each release lives in its own directory, which a later failed upgrade
// never touches: rolling back switches the link back to it.
func TestReleasesAreNeverOverwrittenAndRollbackRelinks(t *testing.T) {
	b := newBox(t)
	u := b.upgrader(true, true)
	u.Opts.Version = "v0.3.0"
	b.chk.version = "v0.3.0"
	must(t, u.Run(context.Background()))
	v030 := filepath.Join(b.paths.Releases, "v0.3.0")
	if got := linkTarget(t, filepath.Join(b.paths.Bin, ServerBin)); got != filepath.Join(v030, ServerBin) {
		t.Fatalf("sheerglassd -> %s", got)
	}
	if got := linkTarget(t, filepath.Join(b.paths.Bin, AgentBin)); got != filepath.Join(v030, AgentBin) {
		t.Fatalf("sheerglass-agent -> %s", got)
	}

	time.Sleep(1100 * time.Millisecond)
	bad := []byte("\x7fELF v0.4.0, broken")
	write(t, filepath.Join(b.stage, ServerBin), string(bad))
	b.chk.server = func() error {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), bad) {
			return errors.New("not answering")
		}
		return nil
	}
	u = b.upgrader(true, false)
	u.Opts.Version = "v0.4.0"
	if err := u.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v", err)
	}
	if got := linkTarget(t, filepath.Join(b.paths.Bin, ServerBin)); got != filepath.Join(v030, ServerBin) {
		t.Fatalf("after rollback sheerglassd -> %s", got)
	}
	if !bytes.Equal(b.read(filepath.Join(v030, ServerBin)), newServer) {
		t.Fatal("the previous release's binary was changed")
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Releases, "v0.4.0", ServerBin)), bad) {
		t.Fatal("the failed release is not kept in its own directory")
	}
}

// A release directory with the same name but other binaries (a rebuilt
// dev version) is left alone: the new one gets the binaries' digest.
func TestAReleaseDirectoryIsNeverReused(t *testing.T) {
	b := newBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	time.Sleep(1100 * time.Millisecond)
	rebuilt := []byte("\x7fELF new server, rebuilt")
	write(t, filepath.Join(b.stage, ServerBin), string(rebuilt))
	must(t, b.upgrader(true, false).Run(context.Background()))
	if !bytes.Equal(b.read(filepath.Join(b.paths.Releases, "dev", ServerBin)), newServer) {
		t.Fatal("the first dev release was overwritten")
	}
	target := linkTarget(t, filepath.Join(b.paths.Bin, ServerBin))
	if !strings.HasPrefix(filepath.Base(filepath.Dir(target)), "dev.") || !bytes.Equal(b.read(target), rebuilt) {
		t.Fatalf("sheerglassd -> %s", target)
	}
}

func TestUpgradeIsAudited(t *testing.T) {
	b := newBox(t)
	b.chk.version = "v0.2.1"
	cur := &fakeCheck{version: "v0.2.1", server: func() error { return nil }, node: b.chk.node}
	u := b.upgrader(true, false)
	u.Current = cur
	u.Opts.Version = "v0.3.0"
	b.chk.server = func() error {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			return errors.New("never answers")
		}
		return nil
	}
	if err := u.Run(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if len(cur.events) != 1 || cur.events[0].Event != EventStarted || cur.events[0].From != "v0.2.1" || cur.events[0].To != "v0.3.0" || cur.events[0].Node != "box1" {
		t.Fatalf("started recorded through the running release: %+v", cur.events)
	}
	if len(b.chk.events) != 1 {
		t.Fatalf("outcome events: %+v", b.chk.events)
	}
	ev := b.chk.events[0]
	if ev.Event != EventFailed || ev.Server != PartRolledBack || ev.Agent != PartUnchanged || !strings.Contains(ev.Error, "never answers") || ev.Backup == "" {
		t.Fatalf("outcome = %+v", ev)
	}

	time.Sleep(1100 * time.Millisecond)
	b.chk.events, cur.events = nil, nil
	b.chk.server = func() error { return nil }
	b.chk.version = "v0.3.0"
	must(t, u.Run(context.Background()))
	if len(b.chk.events) != 1 || b.chk.events[0].Event != EventCompleted || b.chk.events[0].Server != PartUpgraded {
		t.Fatalf("outcome = %+v", b.chk.events)
	}
}

// A release that predates upgrade records cannot record them; the upgrade
// goes on and its log says so.
func TestUpgradeGoesOnWhenTheAuditCannotRecord(t *testing.T) {
	b := newBox(t)
	b.chk.noAudit = true
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	must(t, u.Run(context.Background()))
	if !strings.Contains(log.String(), "could not record upgrade.started in the audit log") {
		t.Fatalf("log: %s", log.String())
	}
}

func TestRefusesASemverDowngrade(t *testing.T) {
	b := newBox(t)
	b.chk.version = "v0.3.0"
	u := b.upgrader(true, false)
	u.Opts.Version = "v0.2.1"
	err := u.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "v0.2.1 is older than the running v0.3.0") {
		t.Fatalf("err = %v", err)
	}
	if len(b.sd.calls) != 0 || len(b.backups()) != 0 {
		t.Fatal("changed something")
	}
	// Build metadata is not newer: v0.3.0+4.gabc is the same release line.
	u.Opts.Version = "v0.3.0+4.gabc1234"
	b.chk.version = "v0.3.0+4.gabc1234"
	must(t, u.Run(context.Background()))
	// --allow-downgrade lets an older one through the version check.
	time.Sleep(1100 * time.Millisecond)
	write(t, filepath.Join(b.stage, ServerBin), "\x7fELF v0.2.1")
	u.Opts.Version, u.Opts.AllowDowngrade = "v0.2.1", true
	b.chk.version = "v0.2.1"
	must(t, u.Run(context.Background()))
}

// After an upgrade that went through, rollback puts back the previous
// release, its database snapshot included, and records it.
func TestManualRollbackPutsThePreviousReleaseBack(t *testing.T) {
	b := newBox(t)
	b.sd.onStart = func() {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			st, err := store.Open(b.paths.StateDB, store.Options{Master: storetest.Master}) // the new release migrates
			must(t, err)
			_, err = store.Unscoped(st, "test").ExecContext(context.Background(), `CREATE TABLE IF NOT EXISTS from_the_new_release (x)`)
			must(t, err)
			must(t, st.Close())
		}
	}
	must(t, b.upgrader(true, true).Run(context.Background()))
	u := b.upgrader(true, true)
	rp, err := u.PlanRollback("", false, false)
	must(t, err)
	if !rp.Server || !rp.Agent {
		t.Fatalf("plan = %+v", rp)
	}
	b.chk.events = nil
	must(t, u.Rollback(context.Background(), rp))
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), oldServer) || !bytes.Equal(b.read(filepath.Join(b.paths.Bin, AgentBin)), oldAgent) {
		t.Fatal("binaries not rolled back")
	}
	st, err := store.Open(b.paths.StateDB, store.Options{Master: storetest.Master})
	must(t, err)
	defer st.Close()
	var n int
	must(t, store.Unscoped(st, "test").QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE name = 'from_the_new_release'`).Scan(&n))
	if n != 0 {
		t.Fatal("the database was not restored")
	}
	if len(b.chk.events) != 1 || b.chk.events[0].Event != EventRolledBack || b.chk.events[0].Server != PartRolledBack || b.chk.events[0].Agent != PartRolledBack {
		t.Fatalf("events = %+v", b.chk.events)
	}
	if _, err := u.PlanRollback("", false, false); err == nil {
		t.Fatal("rolled back twice")
	}
}

// Release directories no binary and no kept backup refers to are removed.
func TestPruneRemovesUnusedReleases(t *testing.T) {
	b := newBox(t)
	for i := 1; i <= 4; i++ {
		write(t, filepath.Join(b.stage, ServerBin), "\x7fELF server "+strings.Repeat("v", i))
		u := b.upgrader(true, false)
		u.Opts.Version, u.Opts.Keep = "v0.0."+string(rune('0'+i)), 2
		b.chk.version = u.Opts.Version
		must(t, u.Run(context.Background()))
		time.Sleep(1100 * time.Millisecond)
	}
	ents, err := os.ReadDir(b.paths.Releases)
	must(t, err)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	// Kept backups: those of the upgrades to v0.0.3 and v0.0.4, which
	// refer to the releases before them (v0.0.2, v0.0.3) and to their own.
	if got := strings.Join(names, " "); got != "v0.0.2 v0.0.3 v0.0.4" {
		t.Fatalf("releases = %s", got)
	}
}

func (b *box) dirs() []string {
	var out []string
	for _, d := range b.backups() {
		out = append(out, filepath.Join(b.paths.Backups, d))
	}
	return out
}

func (b *box) upgradeTo(version, server string) {
	b.t.Helper()
	write(b.t, filepath.Join(b.stage, ServerBin), server)
	u := b.upgrader(true, false)
	u.Opts.Version = version
	b.chk.version = version
	must(b.t, u.Run(context.Background()))
	time.Sleep(1100 * time.Millisecond)
}

// An upgrade killed mid-switch leaves its part "upgrading": rollback picks
// that upgrade, not the one before it.
func TestRollbackPicksAnUpgradeCutShort(t *testing.T) {
	b := newBox(t)
	b.upgradeTo("v0.3.0", "\x7fELF v0.3.0")
	b.upgradeTo("v0.3.1", "\x7fELF v0.3.1")
	ds := b.dirs()
	m, err := readManifest(ds[1])
	must(t, err)
	m.Server = PartUpgrading // as a reboot mid-upgrade would leave it
	must(t, writeManifest(ds[1], m))
	rp, err := b.upgrader(true, false).PlanRollback("", false, false)
	must(t, err)
	if rp.Dir != ds[1] || !rp.Server {
		t.Fatalf("plan = %+v, want %s", rp, ds[1])
	}
}

// Rollbacks go one step at a time: an older upgrade is refused while a
// newer one still stands.
func TestRollbackRefusesAnUpgradeTheBoxNoLongerRuns(t *testing.T) {
	b := newBox(t)
	b.upgradeTo("v0.3.0", "\x7fELF v0.3.0")
	b.upgradeTo("v0.3.1", "\x7fELF v0.3.1")
	ds := b.dirs()
	u := b.upgrader(true, false)
	if _, err := u.PlanRollback(ds[0], false, false); err == nil || !strings.Contains(err.Error(), "roll back the newest upgrade first") {
		t.Fatalf("err = %v", err)
	}
	rp, err := u.PlanRollback("", false, false)
	must(t, err)
	must(t, u.Rollback(context.Background(), rp))
	// Now the box runs v0.3.0 again: the older upgrade is next.
	rp, err = u.PlanRollback("", false, false)
	must(t, err)
	if rp.Dir != ds[0] {
		t.Fatalf("next = %s", rp.Dir)
	}
}

func TestRollbackAgentOnlyLeavesTheServer(t *testing.T) {
	b := newBox(t)
	must(t, b.upgrader(true, true).Run(context.Background()))
	u := b.upgrader(true, true)
	rp, err := u.PlanRollback("", false, true)
	must(t, err)
	if rp.Server || !rp.Agent || !rp.Time.IsZero() {
		t.Fatalf("plan = %+v", rp)
	}
	must(t, u.Rollback(context.Background(), rp))
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, AgentBin)), oldAgent) || !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
		t.Fatal("wrong parts rolled back")
	}
	if ev := b.chk.events[len(b.chk.events)-1]; ev.Server != "" || ev.Agent != PartRolledBack {
		t.Fatalf("record = %+v", ev)
	}
}

// A server whose rollback failed before the snapshot can still be rolled
// back; its database is left alone.
func TestRollbackWithoutASnapshotLeavesTheDatabase(t *testing.T) {
	b := newBox(t)
	b.upgradeTo("v0.3.0", "\x7fELF v0.3.0")
	ds := b.dirs()
	m, err := readManifest(ds[0])
	must(t, err)
	m.Server, m.DB = PartRollbackFailed, false
	must(t, writeManifest(ds[0], m))
	must(t, os.Remove(filepath.Join(ds[0], encryptedDB)))
	u := b.upgrader(true, false)
	rp, err := u.PlanRollback("", false, false)
	must(t, err)
	if !rp.Server || !rp.Time.IsZero() {
		t.Fatalf("plan = %+v", rp)
	}
	must(t, u.Rollback(context.Background(), rp))
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), oldServer) {
		t.Fatal("server not rolled back")
	}
}

// A double failure (the upgrade and then its own rollback fail) is what the
// error message sends to `rollback`: it must be accepted, whether the link
// was switched or not.
func TestRollbackAfterADoubleFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(b *box)
	}{
		{"after the switch: the restart of the previous release fails", func(b *box) {
			b.chk.server = func() error {
				if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), []byte("\x7fELF v0.3.1")) {
					return errors.New("not answering")
				}
				return nil
			}
			b.sd.fail["start "+units.Server] = errors.New("job failed")
		}},
		{"before the snapshot: stopping fails, then so does the rollback's stop", func(b *box) {
			b.sd.fail["stop "+units.Socket+" "+units.Server] = errors.New("timed out")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBox(t)
			b.upgradeTo("v0.3.0", "\x7fELF v0.3.0")
			b.sd.active[units.Socket] = true
			write(t, filepath.Join(b.stage, ServerBin), "\x7fELF v0.3.1")
			// A changed socket takes the stop path, so the second case fails
			// before the snapshot.
			if strings.HasPrefix(tc.name, "before") {
				write(t, filepath.Join(b.paths.UnitDir, units.Socket), "old socket")
			}
			tc.setup(b)
			u := b.upgrader(true, false)
			u.Opts.Version = "v0.3.1"
			b.chk.version = "v0.3.1"
			err := u.Run(context.Background())
			if strings.HasPrefix(tc.name, "after") {
				// Every file of v0.3.0 is back; only its start failed: a
				// rollback, said as one, and nothing left to roll back.
				if err == nil || strings.Contains(err.Error(), "the rollback failed too") || !strings.Contains(err.Error(), "hasn't started or answered its health check yet") {
					t.Fatalf("err = %v", err)
				}
				if got := linkTarget(t, filepath.Join(b.paths.Bin, ServerBin)); got != filepath.Join(b.paths.Releases, "v0.3.0", ServerBin) {
					t.Fatalf("sheerglassd -> %s", got)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "the rollback failed too") {
				t.Fatalf("err = %v", err)
			}
			b.sd.fail = map[string]error{}
			b.chk.server = func() error { return nil }
			rp, err := u.PlanRollback("", true, false)
			if err != nil {
				t.Fatalf("plan refused: %v", err)
			}
			must(t, u.Rollback(context.Background(), rp))
			if got := linkTarget(t, filepath.Join(b.paths.Bin, ServerBin)); got != filepath.Join(b.paths.Releases, "v0.3.0", ServerBin) {
				t.Fatalf("sheerglassd -> %s", got)
			}
		})
	}
}

// An agent following the server stages only the agent, on a node with no
// server and no listen address.
func TestAgentOnlyStageWithoutTheServer(t *testing.T) {
	b := newBox(t)
	must(t, os.Remove(filepath.Join(b.stage, ServerBin)))
	u := b.upgrader(false, true)
	u.Opts.Listen = ""
	if err := u.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, AgentBin)), newAgent) {
		t.Fatal("agent not upgraded")
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), oldServer) {
		t.Fatal("server touched")
	}
}

// A server-only request stages only sheerglassd.
func TestServerOnlyStageWithoutTheAgent(t *testing.T) {
	b := newBox(t)
	must(t, os.Remove(filepath.Join(b.stage, AgentBin)))
	if err := b.upgrader(true, false).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
		t.Fatal("server not upgraded")
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, AgentBin)), oldAgent) {
		t.Fatal("agent touched")
	}
}

// fakeBackup writes a backup directory with a manifest, as an upgrade
// would have left it.
func (b *box) fakeBackup(name string, agentOnly bool) {
	b.t.Helper()
	d := filepath.Join(b.paths.Backups, name)
	must(b.t, os.MkdirAll(d, 0o700))
	m := &manifest{Server: PartUpgraded, Agent: PartUpgraded, AgentOnly: agentOnly}
	if agentOnly {
		m.Server = PartUnchanged
	}
	must(b.t, writeManifest(d, m))
}

// The agent upgrading itself, release after release, must not prune the
// backups the server could roll back to: each kind keeps Keep.
func TestPruneCountsAgentOnlyBackupsApart(t *testing.T) {
	b := newBox(t)
	for _, d := range []string{"20260101T000000Z", "20260102T000000Z", "20260103T000000Z"} {
		b.fakeBackup(d, false)
	}
	for _, d := range []string{"20260104T000000Z", "20260105T000000Z", "20260106T000000Z"} {
		b.fakeBackup(d, true)
	}
	u := b.upgrader(false, true)
	u.Opts.Keep = 2
	must(t, u.Run(context.Background()))
	got := b.backups()
	if len(got) != 4 || got[0] != "20260102T000000Z" || got[1] != "20260103T000000Z" || got[2] != "20260106T000000Z" {
		t.Fatalf("backups after an agent-only upgrade = %v", got)
	}
	m, err := readManifest(filepath.Join(b.paths.Backups, got[3]))
	must(t, err)
	if !m.AgentOnly {
		t.Fatalf("the agent-only upgrade's manifest = %+v", m)
	}

	// A server upgrade trims only the others.
	time.Sleep(1100 * time.Millisecond)
	write(t, filepath.Join(b.stage, ServerBin), "\x7fELF server again")
	us := b.upgrader(true, false)
	us.Opts.Keep = 2
	must(t, us.Run(context.Background()))
	got = b.backups()
	if len(got) != 4 || got[0] != "20260103T000000Z" || got[1] != "20260106T000000Z" {
		t.Fatalf("backups after a server upgrade = %v", got)
	}
	m, err = readManifest(filepath.Join(b.paths.Backups, got[3]))
	must(t, err)
	if m.AgentOnly {
		t.Fatalf("the server upgrade's manifest = %+v", m)
	}
}

// Without --agent-only, a rollback goes for the newest server upgrade even
// when the agent upgraded itself since; with it, for the agent's.
func TestRollbackPrefersTheServerOverANewerAgentOnlyUpgrade(t *testing.T) {
	b := newBox(t)
	must(t, os.Remove(filepath.Join(b.stage, AgentBin)))
	must(t, b.upgrader(true, false).Run(context.Background()))
	time.Sleep(1100 * time.Millisecond)
	write(t, filepath.Join(b.stage, AgentBin), string(newAgent))
	must(t, os.Remove(filepath.Join(b.stage, ServerBin)))
	ua := b.upgrader(false, true)
	ua.Opts.Listen = ""
	must(t, ua.Run(context.Background()))
	ds := b.dirs()
	if len(ds) != 2 {
		t.Fatalf("backups = %v", ds)
	}
	u := b.upgrader(true, true)
	rp, err := u.PlanRollback("", false, false)
	must(t, err)
	if rp.Dir != ds[0] || !rp.Server || rp.Agent {
		t.Fatalf("plan = %+v, want the server upgrade %s", rp, ds[0])
	}
	rp, err = u.PlanRollback("", false, true)
	must(t, err)
	if rp.Dir != ds[1] || rp.Server || !rp.Agent {
		t.Fatalf("agent-only plan = %+v, want %s", rp, ds[1])
	}
	// With no server upgrade left to roll back, the agent's is next.
	rp, err = u.PlanRollback("", false, false)
	must(t, err)
	must(t, u.Rollback(context.Background(), rp))
	rp, err = u.PlanRollback("", false, false)
	must(t, err)
	if rp.Dir != ds[1] || !rp.Agent {
		t.Fatalf("plan after the server rollback = %+v", rp)
	}
}

// Only a directory that is there already hints at another upgrade: a full
// disk does not.
func TestBackupDirErrorNamesTheCause(t *testing.T) {
	full := backupDirError(&os.PathError{Op: "mkdir", Path: "/b/1", Err: syscall.ENOSPC})
	if strings.Contains(full.Error(), "another upgrade") || !errors.Is(full, syscall.ENOSPC) {
		t.Errorf("full disk: %v", full)
	}
	there := backupDirError(&os.PathError{Op: "mkdir", Path: "/b/1", Err: os.ErrExist})
	if !strings.Contains(there.Error(), "is another upgrade running?") {
		t.Errorf("there already: %v", there)
	}
}
