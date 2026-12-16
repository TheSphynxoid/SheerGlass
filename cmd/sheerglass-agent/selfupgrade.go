package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/units"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// Where an agent following its server works (docs/install.md, Agents on
// other nodes). The stage directories sit next to sheerglassd's.
const (
	updateStateDir  = "/var/lib/sheerglass-update"
	updateStatus    = "status.json"
	defaultBin      = "/usr/local/bin"
	defaultReleases = "/usr/local/lib/sheerglass/releases"
	defaultBackups  = "/root/sheerglass-backups"
	// selfNodeTimeout is how long the new agent has to reach the server.
	selfNodeTimeout = 2 * time.Minute
	// agentStageMaxAge is when a stage left behind is pruned.
	agentStageMaxAge = 24 * time.Hour
)

var agentStageRe = regexp.MustCompile(`^agent-stage-[A-Za-z0-9]+$`)

// releaseFetcher fetches and verifies release assets (release.Source).
type releaseFetcher interface {
	Fetch(ctx context.Context, version string, names []string, dir string) (*release.Manifest, error)
}

// selfUpgrader is `sheerglass-agent self-upgrade`, run as root in the
// transient unit agent.UpdateUnit. Everything that touches the network,
// the lock, systemd or exec is a field, so it runs in tests on any OS.
type selfUpgrader struct {
	version       string // this binary's version
	arch          string
	agentConfig   string // agent.yaml: the state dir and the node name
	releaseConfig string // release.yaml
	updateDir     string // where the stage directories go
	paths         upgrade.Paths
	systemd       upgrade.Systemd
	now           func() time.Time
	preflight     func() error // root on Linux
	lock          func() (func(), error)
	// source loads release.yaml and the token; nil reads releaseConfig.
	source      func() (releaseFetcher, string, error)
	exec        func(path string, argv, env []string) error
	environ     func() []string
	nodeTimeout time.Duration
	settle      time.Duration
	poll        time.Duration
	log         io.Writer

	token string // the release token once loaded: scrubbed from all output
}

func newSelfUpgrader(out io.Writer) *selfUpgrader {
	return &selfUpgrader{
		version: version, arch: runtime.GOARCH,
		agentConfig: defaultConfig, releaseConfig: config.DefaultReleaseFile, updateDir: updateStateDir,
		paths:   upgrade.Paths{Bin: defaultBin, Releases: defaultReleases, UnitDir: units.Dir, Backups: defaultBackups},
		systemd: upgrade.Systemctl{},
		now:     time.Now,
		preflight: func() error {
			if runtime.GOOS != "linux" || os.Geteuid() != 0 {
				return errors.New("self-upgrade runs as root on the box (started by the agent in " + agent.UpdateUnit + ")")
			}
			return nil
		},
		lock: upgrade.Lock, exec: upgrade.Exec, environ: os.Environ,
		nodeTimeout: selfNodeTimeout,
		log:         out,
	}
}

// runSelfUpgrade is `sheerglass-agent self-upgrade --to <version>` (fetch,
// verify, stage, hand over) or `--stage <dir>` (install from the stage).
func runSelfUpgrade(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("self-upgrade", flag.ContinueOnError)
	to := fs.String("to", "", "fetch and verify this release's agent, then install it")
	stage := fs.String("stage", "", "install the verified agent in this stage directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || (*to == "") == (*stage == "") {
		return errors.New("self-upgrade takes exactly one of --to <version> or --stage <dir>")
	}
	// A lost journal pipe must not stop it halfway.
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := newSelfUpgrader(out)
	if *to != "" {
		return s.fetchAndStage(ctx, *to)
	}
	return s.install(ctx, *stage)
}

func (s *selfUpgrader) logf(format string, args ...any) {
	if s.log != nil {
		fmt.Fprintln(s.log, s.scrub(fmt.Sprintf(format, args...)))
	}
}

// scrub removes the release token from msg.
func (s *selfUpgrader) scrub(msg string) string {
	if s.token == "" {
		return msg
	}
	return strings.ReplaceAll(msg, s.token, "***")
}

// fail logs msg and returns it as the error (scrubbed).
func (s *selfUpgrader) fail(format string, args ...any) error {
	msg := s.scrub(fmt.Sprintf(format, args...))
	s.logf("self-upgrade: %s", msg)
	return errors.New(msg)
}

// boxUpgradeRunning reports whether status.json says an upgrade of the box
// runs (sheerglassd's request path drops the lock while it hands over). When
// its date says nothing, the lock, which is taken next, decides.
func (s *selfUpgrader) boxUpgradeRunning() bool {
	st, err := upgrade.ReadStatus(filepath.Join(s.updateDir, updateStatus))
	return err == nil && upgrade.RunningByDate(st, s.now())
}

// fetchAndStage is --to: it takes the upgrade lock, fetches and verifies
// the release's agent into a fresh stage directory and executes it with
// --stage. The lock is released just before: the new binary takes it.
func (s *selfUpgrader) fetchAndStage(ctx context.Context, to string) error {
	if err := s.preflight(); err != nil {
		return err
	}
	if !release.ValidVersion(to) {
		return s.fail("%q is not a release version (vMAJOR.MINOR.PATCH)", to)
	}
	if !release.ValidVersion(s.version) {
		return s.fail("this agent has no release version (%s); upgrade it by hand", s.version)
	}
	if semver.Compare(to, s.version) <= 0 {
		return s.fail("%s is not newer than this agent's %s; nothing to do", to, s.version)
	}
	if s.arch != "amd64" && s.arch != "arm64" {
		return s.failedBefore(to, "there are no releases for this node's architecture (%s)", s.arch)
	}
	if s.boxUpgradeRunning() {
		return s.fail("an upgrade of this box is running; the agent follows at a later poll")
	}
	unlock, err := s.lock()
	if err != nil {
		return s.fail("%v; the agent follows at a later poll", err)
	}
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()
	s.pruneStages()
	load := s.source
	if load == nil {
		load = s.loadSource
	}
	src, token, err := load()
	s.token = token
	if err != nil {
		return s.failedBefore(to, "%v", err)
	}
	if err := os.MkdirAll(s.updateDir, 0o755); err != nil {
		return s.failedBefore(to, "create %s: %v", s.updateDir, err)
	}
	stage, err := s.makeStage()
	if err != nil {
		return s.failedBefore(to, "create the stage directory: %v", err)
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(stage)
		}
	}()
	name := upgrade.AgentBin + "-linux-" + s.arch
	s.logf("self-upgrade: fetching %s %s into %s", to, name, stage)
	if _, err := src.Fetch(ctx, to, []string{name}, stage); err != nil {
		if ctx.Err() != nil { // stopped, not a failure of the release
			return s.fail("fetch %s: %v", to, err)
		}
		return s.failedBefore(to, "fetch %s: %v", to, err)
	}
	bin := filepath.Join(stage, upgrade.AgentBin)
	if err := os.Rename(filepath.Join(stage, name), bin); err != nil {
		return s.failedBefore(to, "stage the release: %v", err)
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		return s.failedBefore(to, "stage the release: %v", err)
	}
	unlock()
	locked = false
	s.logf("self-upgrade: %s verified; handing over to %s", to, bin)
	if err := s.exec(bin, []string{bin, "self-upgrade", "--stage", stage}, s.environ()); err != nil {
		return s.failedBefore(to, "start the new agent's self-upgrade: %v", err)
	}
	// Only a test's exec returns: the stage belongs to the new binary now.
	keep = true
	return nil
}

// failedBefore is fail for a self-upgrade to version that failed before
// the box changed (an architecture without releases, a release that does
// not load, fetch or verify): it also records the failure in the agent's
// upgrade-result.json, so the agent backs off this version (1h, 6h, 24h)
// instead of fetching it again every few minutes. A busy lock or a
// running upgrade is not such a failure.
func (s *selfUpgrader) failedBefore(version, format string, args ...any) error {
	err := s.fail(format, args...)
	cfg, cerr := config.LoadAgent(s.agentConfig)
	if cerr != nil {
		s.logf("self-upgrade: cannot record the failure: %v", cerr)
		return err
	}
	p := filepath.Join(cfg.StateDir, agent.UpgradeResultFile)
	prev, _ := agent.ReadUpgradeResult(p)
	res := agent.FailedBefore(prev, api.UpgradeRecord{From: s.version, To: version, Error: err.Error()}, s.now().UTC())
	if werr := agent.WriteUpgradeResult(p, res); werr != nil {
		s.logf("self-upgrade: writing %s: %v", p, werr)
	} else {
		s.logf("self-upgrade: failure %d for %s recorded; the agent tries it again after %s", res.Attempts, version, agent.FailedBackoff(res.Attempts))
	}
	return err
}

// makeStage creates a fresh stage directory, root only.
func (s *selfUpgrader) makeStage() (string, error) {
	dir, err := os.MkdirTemp(s.updateDir, "agent-stage-")
	if err != nil {
		return "", err
	}
	if !agentStageRe.MatchString(filepath.Base(dir)) {
		os.RemoveAll(dir)
		return "", fmt.Errorf("unexpected stage directory name %s", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// isAgentStage reports whether p is exactly an agent stage directory: the
// only kind of path self-upgrade removes whole.
func (s *selfUpgrader) isAgentStage(p string) bool {
	if p == "" || filepath.Clean(p) != p || filepath.Dir(p) != filepath.Clean(s.updateDir) {
		return false
	}
	return agentStageRe.MatchString(filepath.Base(p))
}

// pruneStages removes agent stage directories older than agentStageMaxAge
// (left by a killed self-upgrade): real directories only.
func (s *selfUpgrader) pruneStages() {
	entries, err := os.ReadDir(s.updateDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !agentStageRe.MatchString(e.Name()) || e.Type()&os.ModeSymlink != 0 || !e.IsDir() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		// One dated in the future is from when the clock was ahead.
		if age, ok := upgrade.Age(fi.ModTime(), s.now()); ok && age < agentStageMaxAge {
			continue
		}
		p := filepath.Join(s.updateDir, e.Name())
		if err := os.RemoveAll(p); err != nil {
			s.logf("self-upgrade: pruning %s: %v", p, err)
		}
	}
}

// loadSource reads release.yaml and, when it names one, the token file.
func (s *selfUpgrader) loadSource() (releaseFetcher, string, error) {
	r, err := config.LoadRelease(s.releaseConfig)
	if err != nil {
		return nil, "", err
	}
	keys, err := r.Keys()
	if err != nil {
		return nil, "", err
	}
	tok := ""
	if r.TokenFile != "" {
		if tok, err = config.ReadReleaseToken(r.TokenFile); err != nil {
			return nil, "", err
		}
	}
	return release.Source{APIURL: r.APIURL, Repo: r.Repo, Token: tok, Roots: keys}, tok, nil
}

// install is --stage: it upgrades the agent from the stage with the
// upgrade package's agent swap (backup, release directory, link, restart),
// waits up to nodeTimeout for the new agent to write last-report, else
// swaps back, and writes the outcome for the agent to report.
func (s *selfUpgrader) install(ctx context.Context, stage string) (err error) {
	if err := s.preflight(); err != nil {
		return err
	}
	defer func() {
		if s.isAgentStage(stage) {
			if rerr := os.RemoveAll(stage); rerr != nil {
				s.logf("self-upgrade: removing the stage %s: %v", stage, rerr)
			}
		}
	}()
	unlock, err := s.lock()
	if err != nil {
		return s.fail("%v", err)
	}
	defer unlock()
	cfg, err := config.LoadAgent(s.agentConfig)
	if err != nil {
		return s.fail("%v", err)
	}
	lastReport := filepath.Join(cfg.StateDir, agent.LastReportFile)
	u := &upgrade.Upgrader{
		Paths:   s.paths,
		Systemd: s.systemd,
		// The new agent must report as the new version after the restart;
		// before it, the running one must have reached the server lately.
		Check:   reportCheck{path: lastReport, want: s.version, log: s.logf},
		Current: reportCheck{path: lastReport, log: s.logf},
		Opts: upgrade.Options{Stage: stage, Agent: true, Node: cfg.NodeName, Version: s.version,
			NodeTimeout: s.nodeTimeout, Settle: s.settle, Poll: s.poll},
		Log: s.log,
		Now: s.now,
	}
	from := ""
	if lr, err := agent.ReadLastReport(lastReport); err == nil {
		from = lr.Version // the running agent's
	}
	s.logf("self-upgrade: installing the agent %s from %s", s.version, stage)
	err = u.Run(context.WithoutCancel(ctx))
	o := u.Outcome()
	if o.Backup == "" && err == nil {
		s.logf("self-upgrade: nothing to do")
		return nil
	}
	res := agent.UpgradeResult{UpgradeRecord: api.UpgradeRecord{From: from, To: s.version,
		Agent: o.Agent, Backup: o.Backup}, At: s.now().UTC()}
	switch {
	case err == nil:
		res.Event = "completed"
	case o.Agent == upgrade.PartRolledBack:
		res.Event = "rolled_back"
	default:
		res.Event = "failed"
	}
	if err != nil {
		res.Error = s.scrub(err.Error())
	}
	p := filepath.Join(cfg.StateDir, agent.UpgradeResultFile)
	if err != nil && o.Backup == "" {
		// Refused before the box changed: counts towards the agent's
		// back-off for this version.
		prev, _ := agent.ReadUpgradeResult(p)
		res = agent.FailedBefore(prev, res.UpgradeRecord, res.At)
	}
	if werr := agent.WriteUpgradeResult(p, res); werr != nil {
		s.logf("self-upgrade: writing %s: %v", p, werr)
	}
	if err != nil {
		return s.fail("%v", err)
	}
	s.logf("self-upgrade: the agent runs %s", s.version)
	return nil
}

// reportCheck checks the agent through last-report, which it writes after
// each successful report and poll: there is no server on the node to ask.
type reportCheck struct {
	path string
	want string // the version that must have written it; "" for any
	log  func(format string, args ...any)
}

// Server returns the running agent's version, from last-report.
func (c reportCheck) Server(context.Context) (string, error) {
	lr, err := agent.ReadLastReport(c.path)
	if err != nil {
		return "", fmt.Errorf("the agent has not reached the server (%v)", err)
	}
	return lr.Version, nil
}

// NodeSeenSince returns nil once last-report is newer than t (and from the
// version wanted).
func (c reportCheck) NodeSeenSince(_ context.Context, _ string, t time.Time) error {
	lr, err := agent.ReadLastReport(c.path)
	if err != nil {
		return err
	}
	if !lr.At.After(t) {
		return fmt.Errorf("last reached the server at %s", lr.At.Format(time.RFC3339))
	}
	if c.want != "" && lr.Version != c.want {
		return fmt.Errorf("the agent reached the server as %s, not %s", lr.Version, c.want)
	}
	return nil
}

// Record writes ev to the journal; the agent reports the outcome at its
// next poll, and the server audits it.
func (c reportCheck) Record(_ context.Context, ev upgrade.Event) error {
	if c.log != nil {
		c.log("self-upgrade: upgrade.%s (agent %s, from %s, backup %s)", ev.Event, ev.Agent, ev.From, ev.Backup)
	}
	return nil
}
