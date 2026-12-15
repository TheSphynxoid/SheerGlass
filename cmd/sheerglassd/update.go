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
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/mod/semver"

	sheerglass "github.com/TheSphynxoid/sheerglass"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// Where the update units work (docs/install.md, Upgrading).
const (
	// defaultRequestFile is written by the unprivileged sheerglassd.
	defaultRequestFile = "/var/lib/sheerglassd/upgrade-request.json"
	// updateStateDir is root's: status.json, latest.json, security.json and
	// stage-* dirs.
	updateStateDir = "/var/lib/sheerglass-update"
	statusName     = "status.json"
	latestName     = "latest.json"
	securityName   = "security.json"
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
	Versions(ctx context.Context) ([]string, error)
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

func (p updatePaths) status() string   { return filepath.Join(p.StateDir, statusName) }
func (p updatePaths) latest() string   { return filepath.Join(p.StateDir, latestName) }
func (p updatePaths) security() string { return filepath.Join(p.StateDir, securityName) }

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
	schema  func(ctx context.Context) (int, error)
	lock    func() (func(), error)
	exec    func(path string, argv, env []string) error
	environ func() []string
	builtin []byte // the security notice this build was made with
	log     io.Writer

	token  string // the release token once loaded: scrubbed from all output
	locked bool   // this process holds the upgrade lock
}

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
		lock:    upgrade.Lock,
		exec:    upgrade.Exec,
		environ: os.Environ,
		builtin: sheerglass.SecurityNotice,
		log:     out,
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
// sheerglass-update-check.timer.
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

const interruptedMsg = "interrupted (the upgrade did not finish; see journalctl -u sheerglass-update and the newest backup's upgrade.log)"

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
	return err == nil && upgrade.Running(s, u.now())
}

// expireStale marks a running status older than upgrade.StaleAfter as failed: the
// upgrade that wrote it was killed or the box rebooted.
func (u *updater) expireStale() {
	s, err := upgrade.ReadStatus(u.paths.status())
	if err != nil || !upgrade.IsRunningState(s.State) || upgrade.Running(s, u.now()) {
		return
	}
	u.logf("upgrade status: %s since %s; marking it failed", s.State, s.At.Format(time.RFC3339))
	u.setStatus(s, upgrade.StateFailed, interruptedMsg)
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

func (u *updater) request(ctx context.Context) error {
	// The request is opened, read and then unlinked by path: one replaced
	// in between is removed unread. The journal line below names the one
	// acted on, so that case is at least visible.
	req, err := upgrade.TakeRequest(u.paths.Request)
	u.expireStale()
	if errors.Is(err, os.ErrNotExist) {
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
	u.pruneStages()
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

	unlock, err := u.lock()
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
		if err != nil || u.now().Sub(fi.ModTime()) < stageMaxAge {
			continue
		}
		p := filepath.Join(u.paths.StateDir, e.Name())
		if err := os.RemoveAll(p); err != nil {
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
	return store.SchemaVersion(ctx, filepath.Join(cfg.StateDir, stateDB))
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
func (u *updater) check(ctx context.Context) error {
	u.expireStale()
	load := u.source
	if load == nil {
		load = u.loadSource
	}
	src, token, err := load()
	u.token = token
	var versions []string
	if err == nil {
		versions, err = src.Versions(ctx)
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
	found, problem := u.readNotices(ctx, src, versions)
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

// noticeReleases picks the releases whose notice is read, at most three of
// published (newest first): the newest one, the newest of the minor before
// its own, and the newest of the running minor. A patch for an older minor
// can be published last, and then has the newest list.
func noticeReleases(running string, published []string) []string {
	var out []string
	add := func(match func(v string) bool) {
		if i := slices.IndexFunc(published, match); i >= 0 && !slices.Contains(out, published[i]) {
			out = append(out, published[i])
		}
	}
	add(func(string) bool { return true })
	add(func(v string) bool { return semver.MajorMinor(v) != semver.MajorMinor(published[0]) })
	add(func(v string) bool { return semver.MajorMinor(v) == semver.MajorMinor(running) })
	return out
}

// foundNotice is a list whose signatures were checked, and then parsed.
type foundNotice struct {
	version string // the release it came with
	raw     []byte
	notice  *release.Notice
}

// securityProblems orders the problems of one check, the one to report
// first. Only a failure to get an answer can pass by itself.
var securityProblems = []string{upgrade.SecuritySignature, upgrade.SecurityMalformed, upgrade.SecurityFormat,
	upgrade.SecurityOlder, upgrade.SecurityUnreachable}

// worse is the problem of a and b to report; "" is none.
func worse(a, b string) string {
	if a == "" || b != "" && slices.Index(securityProblems, b) < slices.Index(securityProblems, a) {
		return b
	}
	return a
}

// readNotices reads the notices of the releases noticeReleases picks.
// problem is the worst of what went wrong. A release that was published
// without a list is no problem.
func (u *updater) readNotices(ctx context.Context, src releaseClient, versions []string) (found []foundNotice, problem string) {
	failed := func(v, word string, err error) {
		u.logf("release check: the security notice of %s: %s: %v", v, word, err)
		problem = worse(problem, word)
	}
	for _, v := range noticeReleases(u.running, versions) {
		raw, err := src.FetchNotice(ctx, v)
		switch {
		case errors.Is(err, release.ErrNotVerified):
			failed(v, upgrade.SecuritySignature, err)
			continue
		case errors.Is(err, release.ErrNoNotice):
			u.logf("release check: %s was published without a security notice", v)
			continue
		case err != nil:
			failed(v, upgrade.SecurityUnreachable, err)
			continue
		}
		n, err := release.ParseNotice(raw)
		switch {
		case errors.Is(err, release.ErrNoticeFormat):
			failed(v, upgrade.SecurityFormat, err)
		case err != nil:
			failed(v, upgrade.SecurityMalformed, err)
		default:
			found = append(found, foundNotice{v, raw, n})
		}
	}
	return found, problem
}

// recordSecurity writes security.json after a check that read the notices
// found, and returns the problem it recorded. versions is nil when the list
// of releases could not be read.
//
// The newest list found is kept if it is at least as new as the one kept
// before and the one built in. The check is a success (OKAt) only if, beside
// that, nothing went wrong: a release that could not be checked may have had
// a newer list.
func (u *updater) recordSecurity(versions []string, found []foundNotice, problem string) (string, error) {
	f, kept := u.keptSecurity()
	f.CheckedAt = u.now().UTC()
	if f.OKAt.After(f.CheckedAt) {
		f.OKAt = time.Time{} // the clock was wrong then, or is now
	}
	if versions != nil {
		f.Versions = versions
	}
	builtin, err := release.ParseNotice(u.builtin)
	if err != nil { // a build fault, which TestBuiltInNoticeParses prevents
		u.logf("release check: the built-in security notice: %v", err)
	}
	// The floor, and what a list of the same serial must be equal to.
	known := []*release.Notice{}
	for _, n := range []*release.Notice{kept, builtin} {
		if n != nil {
			known = append(known, n)
		}
	}
	var best *foundNotice
	for i := range found {
		if best == nil || found[i].notice.Serial > best.notice.Serial {
			best = &found[i]
		}
		known = append(known, found[i].notice)
	}
	switch {
	case best == nil:
		// Releases had a list, and those published now never did.
		if kept != nil && problem == "" {
			u.logf("release check: no release has a security notice any more; serial %d stays", kept.Serial)
			problem = upgrade.SecurityOlder
		}
	case slices.ContainsFunc(known, func(n *release.Notice) bool { return n.Serial > best.notice.Serial }):
		u.logf("release check: the newest security notice found is serial %d, with %s; a newer one is known and stays", best.notice.Serial, best.version)
		if problem == "" {
			problem = upgrade.SecurityOlder
		}
	case slices.ContainsFunc(known, func(n *release.Notice) bool {
		return n.Serial == best.notice.Serial && !reflect.DeepEqual(n, best.notice)
	}):
		// Each change raises the serial, so one of the two is wrong.
		u.logf("release check: the security notice of %s differs from another with the same serial %d", best.version, best.notice.Serial)
		problem = worse(problem, upgrade.SecurityMalformed)
	default:
		f.Notice = best.raw
		if problem == "" {
			f.OKAt = f.CheckedAt
			u.logf("release check: the security notice is serial %d, with %s", best.notice.Serial, best.version)
		}
	}
	f.Problem = problem
	if err := upgrade.WriteSecurity(u.paths.security(), f); err != nil {
		u.logf("release check: %v", err)
		return problem, err
	}
	return problem, nil
}

// keptSecurity is security.json as the last check left it, and its notice.
// A file or a notice that can't be read counts as none. The time of the last
// success then goes too: it vouched for the list that is lost.
func (u *updater) keptSecurity() (upgrade.SecurityFile, *release.Notice) {
	f, err := upgrade.ReadSecurity(u.paths.security())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			u.logf("release check: starting %s anew: %v", securityName, err)
		}
		return upgrade.SecurityFile{}, nil
	}
	if len(f.Notice) == 0 {
		return *f, nil
	}
	n, err := release.ParseNotice(f.Notice)
	if err != nil {
		u.logf("release check: the notice kept in %s is dropped: %v", securityName, err)
		f.Notice, f.OKAt = nil, time.Time{}
		return *f, nil
	}
	return *f, n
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

func (r *statusReporter) start() {
	s := r.base
	s.State, s.At = upgrade.StateUpgrading, time.Now().UTC()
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
