package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/mod/semver"

	sheerglass "github.com/TheSphynxoid/sheerglass"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// Where the update units work (docs/install.md, Upgrading).
const (
	// defaultRequestFile is written by the unprivileged sheerglassd.
	defaultRequestFile = "/var/lib/sheerglassd/upgrade-request.json"
	// checkRequestFile too; root only watches it (units.CheckPath).
	checkRequestFile = "/var/lib/sheerglassd/check-request.json"
	// updateStateDir is root's: status.json, latest.json, security.json,
	// check.json and stage-* dirs.
	updateStateDir = "/var/lib/sheerglass-update"
	statusName     = "status.json"
	latestName     = "latest.json"
	securityName   = "security.json"
	checkLockName  = "check.lock" // held while a release check runs
	checkRunName   = "check.json" // when the last release check began and ended
	skippedName    = "skipped.json"
	// stageMaxAge is when a stage directory left behind (a killed
	// upgrade) is pruned.
	stageMaxAge = 24 * time.Hour
)

var stageNameRe = regexp.MustCompile(`^stage-[A-Za-z0-9]+$`)

// isStageDir reports whether p is exactly a stage directory of the update
// units: the only kind of path the request path ever removes whole.
func isStageDir(p string) bool {
	if p == "" || path.Clean(p) != p || path.Dir(p) != updateStateDir {
		return false
	}
	return stageNameRe.MatchString(path.Base(p))
}

// releaseClient is the release source (release.Source on a box).
type releaseClient interface {
	Versions(ctx context.Context) (versions []string, full bool, err error)
	FetchNotice(ctx context.Context, version string) ([]byte, error)
	Fetch(ctx context.Context, version string, names []string, dir string) (*release.Manifest, error)
}

type updatePaths struct {
	Request       string // the request file
	StateDir      string // status.json, latest.json, security.json, stage-*
	ReleaseConfig string // release.yaml
	ServerConfig  string // sheerglassd.yaml, for the state database
	AgentConfig   string // agent.yaml: absent means a server-only upgrade
}

func (p updatePaths) status() string    { return filepath.Join(p.StateDir, statusName) }
func (p updatePaths) latest() string    { return filepath.Join(p.StateDir, latestName) }
func (p updatePaths) security() string  { return filepath.Join(p.StateDir, securityName) }
func (p updatePaths) checkRun() string  { return filepath.Join(p.StateDir, checkRunName) }
func (p updatePaths) checkLock() string { return filepath.Join(p.StateDir, checkLockName) }

// updater is the root side of a requested upgrade (`sheerglassd upgrade
// --request`) and of the release check (`--check`). Everything that
// touches the network, the lock, the database or exec is a field, so the
// logic runs in tests on any OS.
type updater struct {
	paths   updatePaths
	running string // this binary's version
	arch    string // runtime.GOARCH
	now     func() time.Time
	// preflight runs after the request is taken (root on Linux); nil skips.
	preflight func() error
	// source loads release.yaml (and the token); nil reads paths.ReleaseConfig.
	source func() (releaseClient, string, error)
	// schema is the state database's schema version; nil reads it through
	// paths.ServerConfig.
	schema func(ctx context.Context) (int, error)
	lock   func() (func(), error)
	// lockExisting takes the same lock for the release check, whose unit
	// sees /run read-only (upgrade.TryLockExisting).
	lockExisting func() (func(), error)
	// lockWait waits between two looks at a lock that is held (takeLock).
	lockWait func(context.Context) error
	tryLock  func(path string) (func(), error) // the release check's own lock
	exec     func(path string, argv, env []string) error
	environ  func() []string
	builtin  []byte // the security notice this build was made with
	log      io.Writer

	token  string // the release token once loaded: scrubbed from all output
	locked bool   // this process holds the upgrade lock
}

// The release check holds the upgrade lock for a moment while it marks an old
// upgrade as failed (expireStale). A request looks at a held lock lockTries
// times, lockPause apart, so for about two seconds, before it refuses.
const (
	lockTries = 10
	lockPause = 200 * time.Millisecond
)

func newBoxUpdater(out io.Writer) *updater {
	return &updater{
		paths: updatePaths{Request: defaultRequestFile, StateDir: updateStateDir,
			ReleaseConfig: config.DefaultReleaseFile, ServerConfig: defaultConfig,
			AgentConfig: defaultAgentConfig},
		running: version,
		arch:    runtime.GOARCH,
		now:     time.Now,
		preflight: func() error {
			if runtime.GOOS != "linux" || os.Geteuid() != 0 {
				return errors.New("upgrade --request runs as root on the box (the sheerglass-update service)")
			}
			return nil
		},
		lock: upgrade.Lock,
		lockWait: func(ctx context.Context) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(lockPause):
				return nil
			}
		},
		lockExisting: func() (func(), error) { return upgrade.TryLockExisting(upgrade.LockFile) },
		tryLock:      upgrade.TryLock,
		exec:         upgrade.Exec,
		environ:      os.Environ,
		builtin:      sheerglass.SecurityNotice,
		log:          out,
	}
}

// runRequest is `sheerglassd upgrade --request`, run by
// sheerglass-update.service. Its first act is to take (read and remove)
// the request, before anything that can fail: the path unit starts the
// service for as long as the file exists.
func runRequest(args []string, out io.Writer) error {
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
	u := newBoxUpdater(out)
	if len(args) != 1 {
		pre := u.preflight
		u.preflight = func() error {
			if err := pre(); err != nil {
				return err
			}
			return errors.New("upgrade --request takes no other flags")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return u.request(ctx)
}

// runCheck is `sheerglassd upgrade --check`, run every 6 hours by
// sheerglass-update-check.timer, and by sheerglass-update-check.path when
// sheerglassd asks.
func runCheck(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("upgrade --check takes no other flags")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return newBoxUpdater(out).check(ctx)
}

func (u *updater) logf(format string, args ...any) {
	if u.log != nil {
		fmt.Fprintln(u.log, u.scrub(fmt.Sprintf(format, args...)))
	}
}

// scrub removes the release token from s.
func (u *updater) scrub(s string) string {
	if u.token == "" {
		return s
	}
	return strings.ReplaceAll(s, u.token, "***")
}

// setStatus writes st with state and msg (scrubbed). A status that cannot
// be written is logged and returned.
func (u *updater) setStatus(st *upgrade.Status, state, msg string) error {
	st.State, st.Message, st.At = state, u.scrub(msg), u.now().UTC()
	if err := upgrade.WriteStatus(u.paths.status(), *st); err != nil {
		u.logf("upgrade request: writing %s: %v", u.paths.status(), err)
		return err
	}
	return nil
}

// upgradeRunning reports whether another upgrade is in progress: the lock
// is held elsewhere, or status.json says one is running and is recent.
// Only asked while this process does not hold the lock.
func (u *updater) upgradeRunning() bool {
	unlock, err := u.lock()
	if err != nil {
		return true
	}
	unlock()
	s, err := upgrade.ReadStatus(u.paths.status())
	return err == nil && upgrade.RunningByDate(s, u.now())
}

// expireStale marks the status of an upgrade that was killed, or cut off by a
// reboot, as failed: its date is in the future or too old (upgrade.Outdated),
// and nobody holds the upgrade lock. It holds the lock while it looks again
// and writes, so it never writes over an upgrade that runs; only the first
// one since the box started, which makes the lock file, can begin in that
// moment, and then writes its own status next. An upgrade to this release is
// left as it is: it may have arrived, which the server knows (ReadSettled).
func (u *updater) expireStale() {
	outdated := func() *upgrade.Status {
		s, err := upgrade.ReadStatus(u.paths.status())
		if err != nil || !upgrade.Outdated(s, u.now()) || s.To == u.running {
			return nil
		}
		return s
	}
	if outdated() == nil {
		return
	}
	unlock, err := u.lockExisting()
	if err != nil {
		u.logf("upgrade status: left as it is: %v", err)
		return
	}
	defer unlock()
	if s := outdated(); s != nil {
		u.logf("upgrade status: %s since %s; marking it failed", s.State, s.At.Format(time.RFC3339))
		u.setStatus(s, upgrade.StateFailed, upgrade.InterruptedMessage(s, u.now()))
	}
}

// fail records a refused or failed request in status.json, unless another
// upgrade is running (its status stays; the refusal goes to the journal
// only).
func (u *updater) fail(st *upgrade.Status, msg string) error {
	if !u.locked && u.upgradeRunning() {
		u.logf("upgrade request: another upgrade is running; status.json left to it")
		return nil
	}
	return u.setStatus(st, upgrade.StateFailed, msg)
}

// refuse records a refused or failed request. The service exits 0: the
// request is gone and status.json (or the journal) says why, so the unit
// has not failed.
func (u *updater) refuse(st *upgrade.Status, msg string) error {
	u.logf("upgrade request refused: %s", u.scrub(msg))
	return u.fail(st, msg)
}

// takeLock takes the upgrade lock, and looks again for a moment while another
// process holds it. Any other error is final at once.
func (u *updater) takeLock(ctx context.Context) (func(), error) {
	for i := 1; ; i++ {
		unlock, err := u.lock()
		if i == lockTries || !errors.Is(err, upgrade.ErrLocked) {
			return unlock, err
		}
		if err := u.lockWait(ctx); err != nil {
			return nil, err
		}
	}
}

func (u *updater) request(ctx context.Context) error {
	// The request is opened, read and then unlinked by path: one replaced
	// in between is removed unread. The journal line below names the one
	// acted on, so that case is at least visible.
	req, err := upgrade.TakeRequest(u.paths.Request)
	if errors.Is(err, os.ErrNotExist) {
		// A request writes a status of its own. Marking the one before as
		// failed first would tell whoever follows the request that it failed.
		u.expireStale()
		u.logf("upgrade request: none at %s; nothing to do", u.paths.Request)
		return nil
	}
	if req != nil {
		u.logf("upgrade request: removed %s: version %s, by %q, auto %v", u.paths.Request, req.Version, req.By, req.Auto)
	} else {
		u.logf("upgrade request: removed %s (unreadable or invalid)", u.paths.Request)
	}
	st := &upgrade.Status{From: u.running}
	if errors.Is(err, upgrade.ErrRequestNotRemoved) {
		// The path unit will start the service again; its start limit
		// ends the loop. Exit non-zero so the journal shows why.
		u.fail(st, err.Error())
		return err
	}
	if err != nil {
		return u.refuse(st, "invalid upgrade request: "+err.Error())
	}
	st.To, st.Auto = req.Version, req.Auto
	u.logf("upgrade request: %s, running %s", req.Version, u.running)
	if u.preflight != nil {
		if err := u.preflight(); err != nil {
			u.fail(st, err.Error())
			return err
		}
	}
	if u.running == "dev" || !release.ValidVersion(u.running) {
		return u.refuse(st, "this build has no release version; upgrade it with sheerglass upgrade --ssh")
	}
	if semver.Compare(req.Version, u.running) <= 0 {
		return u.refuse(st, fmt.Sprintf("%s is not newer than the running %s; a downgrade goes through sudo sheerglassd rollback", req.Version, u.running))
	}
	if req.Auto && semver.MajorMinor(req.Version) != semver.MajorMinor(u.running) {
		return u.refuse(st, fmt.Sprintf("an automatic update installs only a patch of the running %s, not %s", semver.MajorMinor(u.running), req.Version))
	}
	if u.arch != "amd64" && u.arch != "arm64" {
		return u.refuse(st, fmt.Sprintf("there are no releases for this box's architecture (%s)", u.arch))
	}

	unlock, err := u.takeLock(ctx)
	if err != nil {
		return u.refuse(st, "another upgrade is running; request it again once it has finished ("+err.Error()+")")
	}
	u.locked = true
	defer func() {
		if u.locked {
			unlock()
			u.locked = false
		}
	}()
	u.pruneStages() // under the lock: no stage is in use

	// A box without the agent gets a server-only upgrade.
	serverOnly := false
	if _, err := os.Lstat(u.paths.AgentConfig); errors.Is(err, os.ErrNotExist) {
		serverOnly = true
	} else if err != nil {
		return u.refuse(st, "check for the agent config: "+err.Error())
	}

	load := u.source
	if load == nil {
		load = u.loadSource
	}
	src, token, err := load()
	u.token = token
	if err != nil {
		return u.refuse(st, err.Error())
	}
	if err := u.setStatus(st, upgrade.StateFetching, ""); err != nil {
		return err
	}
	stage, err := u.makeStage()
	if err != nil {
		u.refuse(st, "create the stage directory: "+err.Error())
		return err
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(stage)
		}
	}()
	bins := []string{upgrade.ServerBin}
	if !serverOnly {
		bins = append(bins, upgrade.AgentBin)
	}
	var names []string
	for _, b := range bins {
		names = append(names, b+"-linux-"+u.arch)
	}
	man, err := src.Fetch(ctx, req.Version, names, stage)
	if err != nil {
		return u.refuse(st, "fetch "+req.Version+": "+err.Error())
	}
	for i, b := range bins {
		if err := os.Rename(filepath.Join(stage, names[i]), filepath.Join(stage, b)); err != nil {
			u.refuse(st, "stage the release: "+err.Error())
			return err
		}
		if err := os.Chmod(filepath.Join(stage, b), 0o755); err != nil {
			u.refuse(st, "stage the release: "+err.Error())
			return err
		}
	}
	if req.Auto {
		have, err := u.schemaVersion(ctx)
		if err != nil {
			return u.refuse(st, "read the database's schema version: "+err.Error())
		}
		if man.Schema != have {
			return u.refuse(st, fmt.Sprintf("an automatic update needs the same database schema: %s has %d, the database %d; ask for it by hand", req.Version, man.Schema, have))
		}
	}
	if err := u.setStatus(st, upgrade.StateVerified, ""); err != nil {
		return err
	}
	// The new release's upgrade takes the lock itself. Release it now:
	// the lock file is close-on-exec anyway, and another upgrade starting
	// in the moment between here and the child's lock makes the child
	// refuse (status failed), which is the right outcome.
	unlock()
	u.locked = false
	bin := filepath.Join(stage, upgrade.ServerBin)
	argv := []string{bin, "upgrade", "--stage", stage, "--status-file", u.paths.status()}
	if serverOnly {
		argv = append(argv, "--server-only")
	}
	u.logf("upgrade request: %s verified; handing over to %s", req.Version, bin)
	if err := u.exec(bin, argv, u.environ()); err != nil {
		u.setStatus(st, upgrade.StateFailed, "start the new release's upgrade: "+err.Error())
		return err
	}
	// Only a test's exec returns: the stage belongs to the child now.
	keep = true
	return nil
}

// makeStage creates a fresh stage directory, root only.
func (u *updater) makeStage() (string, error) {
	dir, err := os.MkdirTemp(u.paths.StateDir, "stage-")
	if err != nil {
		return "", err
	}
	if !stageNameRe.MatchString(filepath.Base(dir)) {
		os.RemoveAll(dir)
		return "", fmt.Errorf("unexpected stage directory name %s", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// pruneStages removes stage directories older than stageMaxAge (left by a
// killed upgrade). Only real directories named stage-<alnum> directly in
// the state directory are touched.
func (u *updater) pruneStages() {
	entries, err := os.ReadDir(u.paths.StateDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !stageNameRe.MatchString(e.Name()) || e.Type()&os.ModeSymlink != 0 || !e.IsDir() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		// One dated in the future is from when the clock was ahead.
		if age, ok := upgrade.Age(fi.ModTime(), u.now()); ok && age < stageMaxAge {
			continue
		}
		p := filepath.Join(u.paths.StateDir, e.Name())
		if err := removeAllInFolder(p); err != nil {
			u.logf("upgrade request: pruning %s: %v", p, err)
		} else {
			u.logf("upgrade request: pruned %s", p)
		}
	}
}

// schemaVersion is the state database's schema version.
func (u *updater) schemaVersion(ctx context.Context) (int, error) {
	if u.schema != nil {
		return u.schema(ctx)
	}
	cfg, err := config.LoadServer(u.paths.ServerConfig)
	if err != nil {
		return 0, err
	}
	db := filepath.Join(cfg.StateDir, stateDB)
	if err := safefile.PlainFile(db); err != nil {
		return 0, err
	}
	return store.SchemaVersion(ctx, db)
}

// loadSource reads release.yaml and, when it names one, the token file.
func (u *updater) loadSource() (releaseClient, string, error) {
	r, err := config.LoadRelease(u.paths.ReleaseConfig)
	if err != nil {
		return nil, "", err
	}
	keys, err := r.Keys()
	if err != nil {
		return nil, "", err
	}
	tok := ""
	if r.TokenFile != "" {
		if tok, err = readReleaseToken(r.TokenFile); err != nil {
			return nil, "", err
		}
	}
	return release.Source{APIURL: r.APIURL, Repo: r.Repo, Token: tok, Roots: keys}, tok, nil
}

// readReleaseToken reads the release token file (config.ReadReleaseToken).
func readReleaseToken(p string) (string, error) { return config.ReadReleaseToken(p) }

// check records the latest published release in latest.json, and the newest
// security notice in security.json. Each file keeps its last good value when
// something goes wrong, and neither holds up the other. What went wrong is
// in security.json as one word, in the journal in full, and an error here.
// Of two checks at once, the second leaves it to the first: it could put an
// older list back. check.json says when it began and ended, for whoever asked
// for it; the request itself is never read.
func (u *updater) check(ctx context.Context) error {
	u.expireStale()
	unlock, err := u.tryLock(u.paths.checkLock())
	switch {
	case errors.Is(err, upgrade.ErrLocked):
		u.logf("release check: another one is running; nothing to do")
		return nil
	case err != nil: // rare, and no reason to go without checks
		u.logf("release check: going on without its lock: %v", err)
	default:
		defer unlock()
	}
	run := upgrade.CheckRun{StartedAt: u.now().UTC()}
	u.recordCheck(run)
	err = u.checkReleases(ctx)
	run.EndedAt, run.Failed = u.now().UTC(), err != nil
	u.recordCheck(run)
	return err
}

// recordCheck writes check.json. Without it the server can't say how a check
// goes; that is no reason to go without one.
func (u *updater) recordCheck(r upgrade.CheckRun) {
	if err := upgrade.WriteCheckRun(u.paths.checkRun(), r); err != nil {
		u.logf("release check: writing %s: %v", checkRunName, err)
	}
}

// checkReleases is check once it has the lock.
func (u *updater) checkReleases(ctx context.Context) error {
	load := u.source
	if load == nil {
		load = u.loadSource
	}
	src, token, err := load()
	u.token = token
	var versions []string
	var full bool
	if err == nil {
		versions, full, err = src.Versions(ctx)
	}
	if err == nil && len(versions) == 0 {
		err = errors.New("no published release found")
	}
	if err != nil {
		u.recordSecurity(nil, nil, upgrade.SecurityUnreachable)
		return fmt.Errorf("release check: %s", u.scrub(err.Error()))
	}
	latestErr := upgrade.WriteLatest(u.paths.latest(), upgrade.Latest{Version: versions[0], CheckedAt: u.now().UTC()})
	if latestErr == nil {
		u.logf("release check: the latest release is %s (running %s)", versions[0], u.running)
	}
	found, problem := u.readNotices(ctx, src, versions, full)
	problem, securityErr := u.recordSecurity(versions, found, problem)
	switch {
	case latestErr != nil:
		return fmt.Errorf("release check: %s", u.scrub(latestErr.Error()))
	case securityErr != nil:
		return fmt.Errorf("release check: %s", u.scrub(securityErr.Error()))
	case problem != "":
		return fmt.Errorf("release check: the security notice could not be brought up to date (%s)", problem)
	}
	return nil
}

// statusReporter is the child's side of status.json: `sheerglassd upgrade
// --status-file` (exec'd by --request) writes upgrading, then the outcome,
// keeping what the parent wrote (from, to, auto).
type statusReporter struct {
	path    string
	base    upgrade.Status
	secrets []string // scrubbed from the message: the API token (box or owner), a release token
}

// addSecret has the reporter scrub s from every message it writes.
func (r *statusReporter) addSecret(s string) {
	if s != "" {
		r.secrets = append(r.secrets, s)
	}
}

func newStatusReporter(p, to string) *statusReporter {
	r := &statusReporter{path: p, base: upgrade.Status{To: to}}
	if s, err := upgrade.ReadStatus(p); err == nil {
		r.base = upgrade.Status{From: s.From, To: s.To, Auto: s.Auto}
		if r.base.To == "" {
			r.base.To = to
		}
	}
	return r
}

func (r *statusReporter) start() { r.progress("") }

// progress reports that the upgrade goes on, with msg for who waits for it.
func (r *statusReporter) progress(msg string) {
	s := r.base
	s.State, s.At = upgrade.StateUpgrading, time.Now().UTC()
	for _, sec := range r.secrets {
		msg = strings.ReplaceAll(msg, sec, "***")
	}
	s.Message = msg
	if err := upgrade.WriteStatus(r.path, s); err != nil {
		fmt.Fprintf(os.Stderr, "sheerglassd upgrade: writing %s: %v\n", r.path, err)
	}
}

func (r *statusReporter) finish(o upgrade.Outcome, err error) {
	s := upgrade.FinalStatus(r.base, o, err, time.Now().UTC())
	for _, sec := range r.secrets {
		s.Message = strings.ReplaceAll(s.Message, sec, "***")
	}
	if werr := upgrade.WriteStatus(r.path, s); werr != nil {
		fmt.Fprintf(os.Stderr, "sheerglassd upgrade: writing %s: %v\n", r.path, werr)
	}
	// Only an upgrade that began changing the box is remembered: it has a
	// backup. A refusal before that (the lock busy, a config that does not
	// load, the running release unhealthy, a node not reporting) says
	// nothing about the release.
	if o.Backup != "" && (s.State == upgrade.StateFailed || s.State == upgrade.StateRolledBack) {
		reason := upgrade.SkipFailed
		if s.State == upgrade.StateRolledBack {
			reason = upgrade.SkipRolledBack
		}
		if release.ValidVersion(s.To) {
			p := filepath.Join(filepath.Dir(r.path), skippedName)
			lost, serr := upgrade.AddSkipped(p, s.To, reason, time.Now())
			if lost != nil {
				fmt.Fprintf(os.Stderr, "sheerglassd upgrade: warning: %s was unreadable and replaced; earlier skipped versions are lost: %v\n", p, lost)
			}
			if serr != nil {
				fmt.Fprintf(os.Stderr, "sheerglassd upgrade: warning: writing %s: %v\n", p, serr)
			}
		}
	}
}
