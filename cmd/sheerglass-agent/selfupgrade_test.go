package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/units"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

const fakeToken = "ghp_secretreleasetoken"

type fakeSource struct {
	fetched []string
	names   []string
	err     error
}

func (f *fakeSource) Fetch(_ context.Context, version string, names []string, dir string) (*release.Manifest, error) {
	f.fetched = append(f.fetched, version)
	f.names = names
	if f.err != nil {
		return nil, f.err
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("\x7fELF agent "+version), 0o600); err != nil {
			return nil, err
		}
	}
	return &release.Manifest{Version: version}, nil
}

// fakeSystemd records systemctl calls; onRestart runs when the agent
// restarts.
type fakeSystemd struct {
	mu        sync.Mutex
	calls     []string
	onRestart func()
}

func (f *fakeSystemd) Systemctl(_ context.Context, args ...string) error {
	f.mu.Lock()
	f.calls = append(f.calls, strings.Join(args, " "))
	f.mu.Unlock()
	if args[0] == "restart" && args[1] == units.Agent && f.onRestart != nil {
		f.onRestart()
	}
	return nil
}

func (f *fakeSystemd) IsActive(context.Context, string) bool { return true }

// clock advances a second each time it is read.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(time.Second)
	return c.t
}

type selfBox struct {
	t          *testing.T
	s          *selfUpgrader
	src        *fakeSource
	sd         *fakeSystemd
	clk        *clock
	out        *bytes.Buffer
	locked     bool // the upgrade lock is held elsewhere
	locks      int
	held       bool // this process holds the lock
	execs      [][]string
	heldAtExec []bool
	state      string // the agent's state dir
}

func newSelfBox(t *testing.T, version string) *selfBox {
	t.Helper()
	root := t.TempDir()
	b := &selfBox{t: t, src: &fakeSource{}, sd: &fakeSystemd{}, out: &bytes.Buffer{},
		clk: &clock{t: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}, state: filepath.Join(root, "state")}
	for _, d := range []string{"bin", "units", "update", "state", "etc"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(root, "etc", "agent.yaml")
	body := "node_name: box2\ndata_root: /srv/sheerglass\nserver: http://unused.invalid\nlocation: home\n" +
		"state_dir: " + filepath.ToSlash(b.state) + "\ntoken_file: " + filepath.ToSlash(filepath.Join(root, "etc", "agent.token")) + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	// The running agent: a plain file, as a hand install leaves it, and the
	// current unit.
	if err := os.WriteFile(filepath.Join(root, "bin", upgrade.AgentBin), []byte("\x7fELF agent v0.5.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	all, err := units.All("127.0.0.1:7700", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range all {
		if u.Name == units.Agent {
			if err := os.WriteFile(filepath.Join(root, "units", u.Name), []byte(u.Content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	b.s = &selfUpgrader{
		version:       version,
		arch:          "amd64",
		agentConfig:   cfg,
		releaseConfig: filepath.Join(root, "etc", "release.yaml"),
		updateDir:     filepath.Join(root, "update"),
		paths: upgrade.Paths{Bin: filepath.Join(root, "bin"), Releases: filepath.Join(root, "releases"),
			UnitDir: filepath.Join(root, "units"), Backups: filepath.Join(root, "backups")},
		systemd:   b.sd,
		now:       b.clk.now,
		preflight: func() error { return nil },
		lock: func() (func(), error) {
			if b.locked {
				return nil, errors.New("another upgrade is already running on this box")
			}
			b.locks++
			b.held = true
			return func() { b.held = false }, nil
		},
		source: func() (releaseFetcher, string, error) { return b.src, fakeToken, nil },
		exec: func(path string, argv, env []string) error {
			b.execs = append(b.execs, argv)
			b.heldAtExec = append(b.heldAtExec, b.held)
			return nil
		},
		environ:     func() []string { return nil },
		nodeTimeout: 2 * time.Minute,
		settle:      time.Millisecond,
		poll:        time.Millisecond,
		log:         b.out,
	}
	return b
}

func (b *selfBox) writeLastReport(at time.Time, version string) {
	b.t.Helper()
	if err := agent.WriteLastReport(filepath.Join(b.state, agent.LastReportFile), agent.LastReport{At: at, Version: version}); err != nil {
		b.t.Fatal(err)
	}
}

func TestSelfUpgradeToWhileLockedFetchesNothing(t *testing.T) {
	b := newSelfBox(t, "v0.5.0")
	b.locked = true
	if err := b.s.fetchAndStage(context.Background(), "v0.6.0"); err == nil {
		t.Fatal("no error while the lock is held")
	}
	if len(b.src.fetched) != 0 || len(b.execs) != 0 {
		t.Fatalf("fetched %v, exec'd %v", b.src.fetched, b.execs)
	}
	if ents, _ := os.ReadDir(b.s.updateDir); len(ents) != 0 {
		t.Fatalf("left %v", ents)
	}
}

func TestSelfUpgradeToRefusesWhatIsNotNewer(t *testing.T) {
	for _, tc := range []struct{ running, to string }{{"v0.5.0", "v0.5.0"}, {"v0.5.0", "v0.4.0"}, {"dev", "v0.6.0"}, {"v0.5.0", "v0.6"}} {
		b := newSelfBox(t, tc.running)
		if err := b.s.fetchAndStage(context.Background(), tc.to); err == nil {
			t.Errorf("%s -> %s: no error", tc.running, tc.to)
		}
		if b.locks != 0 || len(b.src.fetched) != 0 {
			t.Errorf("%s -> %s: locked %d, fetched %v", tc.running, tc.to, b.locks, b.src.fetched)
		}
	}
}

func TestSelfUpgradeToStagesTheVerifiedAgentAndHandsOver(t *testing.T) {
	b := newSelfBox(t, "v0.5.0")
	if err := b.s.fetchAndStage(context.Background(), "v0.6.0"); err != nil {
		t.Fatal(err)
	}
	if len(b.src.names) != 1 || b.src.names[0] != "sheerglass-agent-linux-amd64" {
		t.Fatalf("fetched %v", b.src.names)
	}
	if len(b.execs) != 1 {
		t.Fatalf("execs %v", b.execs)
	}
	argv := b.execs[0]
	stage := filepath.Dir(argv[0])
	if filepath.Dir(stage) != b.s.updateDir || !agentStageRe.MatchString(filepath.Base(stage)) {
		t.Fatalf("stage %s", stage)
	}
	want := []string{filepath.Join(stage, upgrade.AgentBin), "self-upgrade", "--stage", stage}
	if strings.Join(argv, " ") != strings.Join(want, " ") {
		t.Fatalf("argv %q, want %q", argv, want)
	}
	if b.heldAtExec[0] {
		t.Fatal("the lock was still held at the hand-over: the new binary could not take it")
	}
	got, err := os.ReadFile(argv[0])
	if err != nil || string(got) != "\x7fELF agent v0.6.0" {
		t.Fatalf("staged %q, %v; want the fetched bytes", got, err)
	}
	fi, err := os.Stat(argv[0])
	if err != nil {
		t.Fatal(err)
	}
	if goruntime.GOOS != "windows" {
		if fi.Mode().Perm() != 0o755 {
			t.Fatalf("staged binary mode %v", fi.Mode().Perm())
		}
		if di, _ := os.Stat(stage); di.Mode().Perm() != 0o700 {
			t.Fatalf("stage mode %v", di.Mode().Perm())
		}
	}
}

func TestSelfUpgradeToNeverLogsTheToken(t *testing.T) {
	b := newSelfBox(t, "v0.5.0")
	b.src.err = errors.New("GET https://api.github.com: 401 for token " + fakeToken)
	err := b.s.fetchAndStage(context.Background(), "v0.6.0")
	if err == nil {
		t.Fatal("no error")
	}
	if strings.Contains(err.Error(), fakeToken) || strings.Contains(b.out.String(), fakeToken) {
		t.Fatalf("the token leaked: %v / %s", err, b.out.String())
	}
	if ents, _ := os.ReadDir(b.s.updateDir); len(ents) != 0 {
		t.Fatalf("stage left behind: %v", ents)
	}
}

// stage puts a verified new agent in an agent stage directory.
func (b *selfBox) stage(version string) string {
	b.t.Helper()
	dir, err := os.MkdirTemp(b.s.updateDir, "agent-stage-")
	if err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, upgrade.AgentBin), []byte("\x7fELF agent "+version), 0o755); err != nil {
		b.t.Fatal(err)
	}
	return dir
}

func TestSelfUpgradeRollsBackWithoutAFreshReport(t *testing.T) {
	b := newSelfBox(t, "v0.6.0")
	b.writeLastReport(b.clk.t.Add(-time.Minute), "v0.5.0") // the old agent, before the restart
	stage := b.stage("v0.6.0")
	err := b.s.install(context.Background(), stage)
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v", err)
	}
	bin := filepath.Join(b.s.paths.Bin, upgrade.AgentBin)
	if got, _ := os.ReadFile(bin); string(got) != "\x7fELF agent v0.5.0" {
		t.Fatalf("agent after rollback: %q", got)
	}
	res, rerr := agent.ReadUpgradeResult(filepath.Join(b.state, agent.UpgradeResultFile))
	if rerr != nil {
		t.Fatal(rerr)
	}
	if res.Event != "rolled_back" || res.From != "v0.5.0" || res.To != "v0.6.0" || res.Agent != upgrade.PartRolledBack || res.Backup == "" || res.Reported {
		t.Fatalf("result %+v", res)
	}
	restarts := 0
	for _, c := range b.sd.calls {
		if c == "restart "+units.Agent {
			restarts++
		}
	}
	if restarts != 2 {
		t.Fatalf("restarts %d (calls %v)", restarts, b.sd.calls)
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Fatalf("stage not removed: %v", err)
	}
}

func TestSelfUpgradeSwapsTheLinkWhenTheNewAgentReports(t *testing.T) {
	b := newSelfBox(t, "v0.6.0")
	b.writeLastReport(b.clk.t.Add(-time.Minute), "v0.5.0")
	b.sd.onRestart = func() { b.writeLastReport(b.clk.t.Add(time.Hour), "v0.6.0") }
	stage := b.stage("v0.6.0")
	if err := b.s.install(context.Background(), stage); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(b.s.paths.Bin, upgrade.AgentBin)
	target, err := os.Readlink(bin)
	if err != nil {
		t.Fatalf("not a link: %v", err)
	}
	if filepath.Dir(filepath.Dir(target)) != b.s.paths.Releases {
		t.Fatalf("link to %s", target)
	}
	if got, _ := os.ReadFile(bin); string(got) != "\x7fELF agent v0.6.0" {
		t.Fatalf("agent: %q", got)
	}
	res, err := agent.ReadUpgradeResult(filepath.Join(b.state, agent.UpgradeResultFile))
	if err != nil || res.Event != "completed" || res.To != "v0.6.0" || res.Agent != upgrade.PartUpgraded {
		t.Fatalf("result %+v, %v", res, err)
	}
}

func TestSelfUpgradeStageWhileLockedChangesNothing(t *testing.T) {
	b := newSelfBox(t, "v0.6.0")
	b.locked = true
	b.writeLastReport(b.clk.t.Add(-time.Minute), "v0.5.0")
	if err := b.s.install(context.Background(), b.stage("v0.6.0")); err == nil {
		t.Fatal("no error")
	}
	if len(b.sd.calls) != 0 {
		t.Fatalf("systemctl %v", b.sd.calls)
	}
}

func (b *selfBox) result() *agent.UpgradeResult {
	b.t.Helper()
	res, err := agent.ReadUpgradeResult(filepath.Join(b.state, agent.UpgradeResultFile))
	if err != nil {
		return nil
	}
	return res
}

func TestSelfUpgradeToRecordsAFailureBeforeAnyChange(t *testing.T) {
	b := newSelfBox(t, "v0.5.0")
	b.src.err = errors.New("no asset sheerglass-agent-linux-amd64 for token " + fakeToken)
	for i := 1; i <= 2; i++ {
		if err := b.s.fetchAndStage(context.Background(), "v0.6.0"); err == nil {
			t.Fatal("no error")
		}
		res := b.result()
		if res == nil || res.Event != "failed" || res.To != "v0.6.0" || res.Backup != "" || res.Attempts != i || res.Reported {
			t.Fatalf("attempt %d: result %+v", i, res)
		}
		if strings.Contains(res.Error, fakeToken) {
			t.Fatal("the token reached the result")
		}
	}
	// Another version starts the count again.
	if err := b.s.fetchAndStage(context.Background(), "v0.6.1"); err == nil {
		t.Fatal("no error")
	}
	if res := b.result(); res.To != "v0.6.1" || res.Attempts != 1 {
		t.Fatalf("result %+v", res)
	}
}

func TestSelfUpgradeToBusyIsNotAFailure(t *testing.T) {
	b := newSelfBox(t, "v0.5.0")
	b.locked = true
	if err := b.s.fetchAndStage(context.Background(), "v0.6.0"); err == nil {
		t.Fatal("no error")
	}
	if res := b.result(); res != nil {
		t.Fatalf("a busy lock was recorded: %+v", res)
	}
}

func TestSelfUpgradeRefusedBeforeAnyChangeCountsAsAFailure(t *testing.T) {
	b := newSelfBox(t, "v0.6.0")
	b.writeLastReport(b.clk.t.Add(-time.Hour), "v0.5.0") // silent for an hour: refused
	if err := b.s.install(context.Background(), b.stage("v0.6.0")); err == nil {
		t.Fatal("no error")
	}
	if got, _ := os.ReadFile(filepath.Join(b.s.paths.Bin, upgrade.AgentBin)); string(got) != "\x7fELF agent v0.5.0" {
		t.Fatalf("agent changed: %q", got)
	}
	res := b.result()
	if res == nil || res.Event != "failed" || res.Backup != "" || res.Attempts != 1 {
		t.Fatalf("result %+v", res)
	}
}

// A box upgrade dated in the future says nothing about whether one runs:
// the lock, which the self-upgrade takes next, does.
func TestSelfUpgradeToAfterAStatusFromTheFuture(t *testing.T) {
	for _, locked := range []bool{false, true} {
		b := newSelfBox(t, "v0.5.0")
		b.locked = locked
		if err := upgrade.WriteStatus(filepath.Join(b.s.updateDir, updateStatus),
			upgrade.Status{State: upgrade.StateUpgrading, At: b.s.now().Add(30 * 24 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		err := b.s.fetchAndStage(context.Background(), "v0.6.0")
		if locked != (err != nil) || locked != (len(b.execs) == 0) {
			t.Errorf("locked %v: %v, execs %v", locked, err, b.execs)
		}
	}
}

// A stage from when the clock was ahead is old too.
func TestSelfUpgradePrunesAStageFromTheFuture(t *testing.T) {
	b := newSelfBox(t, "v0.5.0")
	for name, age := range map[string]time.Duration{"agent-stage-1": -30 * 24 * time.Hour, "agent-stage-2": time.Hour} {
		p := filepath.Join(b.s.updateDir, name)
		at := b.s.now().Add(-age)
		if err := errors.Join(os.Mkdir(p, 0o700), os.Chtimes(p, at, at)); err != nil {
			t.Fatal(err)
		}
	}
	b.s.pruneStages()
	if ents, _ := os.ReadDir(b.s.updateDir); len(ents) != 1 || ents[0].Name() != "agent-stage-2" {
		t.Fatalf("left %v", ents)
	}
}

// A box upgrade runs and the clock was set back: its status says nothing,
// and the lock still keeps the agent's own upgrade out. Cut off, it doesn't.
func TestSelfUpgradeToWithAStatusFromTheFuture(t *testing.T) {
	for _, locked := range []bool{true, false} {
		b := newSelfBox(t, "v0.5.0")
		b.locked = locked
		if err := upgrade.WriteStatus(filepath.Join(b.s.updateDir, updateStatus),
			upgrade.Status{State: upgrade.StateUpgrading, At: b.s.now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		err := b.s.fetchAndStage(context.Background(), "v0.6.0")
		if locked != (err != nil) || locked != (len(b.execs) == 0) || locked != (len(b.src.fetched) == 0) {
			t.Errorf("locked %v: %v, fetched %v, started %v", locked, err, b.src.fetched, b.execs)
		}
	}
}

// Root removes whole only a path that is exactly a stage of the update
// folder: anything else given as --stage is left as it is, whatever the
// install made of it.
func TestSelfUpgradeRemovesOnlyItsOwnStage(t *testing.T) {
	b := newSelfBox(t, "v0.5.0")
	up := b.s.updateDir
	outside := t.TempDir()
	foreign := map[string]string{
		"another folder":        filepath.Join(outside, "agent-stage-abc"),
		"a folder in a stage":   filepath.Join(up, "agent-stage-abc", "agent-stage-def"),
		"a folder beside one":   filepath.Join(up, "sub", "agent-stage-abc"),
		"another name":          filepath.Join(up, "stage-abc"),
		"a name with more":      filepath.Join(up, "agent-stage-abc.old"),
		"no name after":         filepath.Join(up, "agent-stage-"),
		"the update folder":     up,
		"a path not cleaned":    up + string(filepath.Separator) + "." + string(filepath.Separator) + "agent-stage-ghi",
		"a path that goes back": filepath.Join(up, "agent-stage-jkl") + string(filepath.Separator) + ".." + string(filepath.Separator) + "agent-stage-mno",
		"a relative path":       filepath.Join("update", "agent-stage-pqr"),
	}
	for what, p := range foreign {
		if b.s.isAgentStage(p) {
			t.Errorf("%s (%s) is taken for a stage", what, p)
		}
	}
	for what, p := range foreign {
		if strings.HasPrefix(p, "update") {
			continue // relative: not made, it would be the test's folder
		}
		keep := filepath.Join(p, "keep")
		if err := errors.Join(os.MkdirAll(p, 0o700), os.WriteFile(keep, []byte("x"), 0o600)); err != nil {
			t.Fatal(err)
		}
		_ = b.s.install(context.Background(), p)
		if _, err := os.Stat(keep); err != nil {
			t.Errorf("%s (%s) was removed: %v", what, p, err)
		}
	}
	// What is a stage is: it is removed once installed from.
	stage := filepath.Join(up, "agent-stage-stu")
	if !b.s.isAgentStage(stage) {
		t.Fatalf("%s is not taken for a stage", stage)
	}
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = b.s.install(context.Background(), stage)
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the stage installed from is still there: %v", err)
	}
}

// Pruning removes old stage folders, real ones only: a file or a link that
// carries a stage's name is left, and so is what a link points at.
func TestSelfUpgradePrunesOnlyRealStageFolders(t *testing.T) {
	b := newSelfBox(t, "v0.5.0")
	b.clk.t = time.Now().Add(365 * 24 * time.Hour) // everything on disk is old
	up := b.s.updateDir
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := errors.Join(os.Mkdir(target, 0o700), os.WriteFile(filepath.Join(target, "keep"), []byte("x"), 0o600),
		os.Mkdir(filepath.Join(up, "agent-stage-old"), 0o700),
		os.WriteFile(filepath.Join(up, "agent-stage-file"), []byte("x"), 0o600)); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(up, "agent-stage-link")
	if err := os.Symlink(target, link); err != nil {
		if goruntime.GOOS == "windows" {
			t.Skipf("no symbolic link here (%v): the agent runs on Linux, where this test runs", err)
		}
		t.Fatal(err)
	}
	b.s.pruneStages()
	if _, err := os.Stat(filepath.Join(up, "agent-stage-old")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an old stage folder is still there: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(up, "agent-stage-file")); err != nil {
		t.Errorf("a file with a stage's name was removed: %v", err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("a link with a stage's name was removed or changed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "keep")); err != nil {
		t.Errorf("what a link with a stage's name points at was removed: %v", err)
	}
}
