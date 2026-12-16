// Package upgrade upgrades SheerGlass on one box, run as root by
// `sheerglassd upgrade` from the new release's staged binaries.
//
// Parts are upgraded by tier. sheerglassd and the agent carry no user
// traffic (apps run in Docker on their own), so they are swapped in place:
// the server first, behind sheerglassd.socket, which holds its address so
// requests wait instead of being refused, then the agent.
//
// Every release is installed into its own directory under Paths.Releases,
// never written to again, and /usr/local/bin/sheerglassd and
// /usr/local/bin/sheerglass-agent are symlinks switched atomically to it. A
// failed upgrade never touches the previous release's binaries: rolling back
// switches the links back.
//
// Nothing changes unless the running release passes its own health check
// first. Before anything changes, the units, binaries and master key are
// copied aside, and a consistent snapshot of the database is taken just
// before the server restarts. A server that fails its health check is
// rolled back from that copy, database included, so the old binary never
// runs on a database the new one migrated. A rollback discards what was
// written after the snapshot, including by the new release while it ran.
//
// Each upgrade is recorded in the audit log: upgrade.started through the
// running release before anything changes (so a database restore keeps
// it), then upgrade.completed or upgrade.failed with each part's outcome.
//
// Once the copy aside starts, the upgrade no longer honours cancellation:
// stopping halfway would leave the box between releases.
//
// The update units (units.UpdateNames) belong to the server tier: a server
// upgrade installs them like its own units, enables the path units and the
// timer once the server is healthy if they are new, and a rollback disables
// and removes the ones it brought. Before anything else, every upgrade
// writes the box's release.yaml with this release's defaults if it has
// none; neither of those failing fails the upgrade.
package upgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/units"
)

// Binary names, in the stage directory, in a release directory and in
// Paths.Bin.
const (
	ServerBin = "sheerglassd"
	AgentBin  = "sheerglass-agent"
)

// LogName is the upgrade's log in its backup directory, readable after a
// lost connection.
const LogName = "upgrade.log"

// What happened to one part (the server or the agent), in the manifest and
// the audit log.
const (
	PartUpgraded       = "upgraded"
	PartUnchanged      = "unchanged"
	PartRolledBack     = "rolled_back"
	PartRollbackFailed = "rollback_failed"
	PartNotAttempted   = "not_attempted"
	// PartUpgrading is a part mid-switch: an upgrade that never finished
	// (killed, a reboot) leaves it, and a rollback puts the part back.
	PartUpgrading = "upgrading"
)

// Upgrade events recorded in the audit log as upgrade.<event>.
const (
	EventStarted    = "started"
	EventCompleted  = "completed"
	EventFailed     = "failed"
	EventRolledBack = "rolled_back" // a rollback asked for after the upgrade (Rollback)
)

// Event is one upgrade record for the audit log.
type Event struct {
	Event         string
	Node          string
	From, To      string // versions
	Server, Agent string // Part* outcomes; "" while unknown
	Backup        string // the backup directory
	Error         string
}

// Systemd runs systemctl.
type Systemd interface {
	Systemctl(ctx context.Context, args ...string) error
	IsActive(ctx context.Context, unit string) bool
}

// Checker checks the running release through its API.
type Checker interface {
	// Server returns the running server's version once its API answers
	// and its audit chain verifies.
	Server(ctx context.Context) (version string, err error)
	// NodeSeenSince returns nil once node has reported after t.
	NodeSeenSince(ctx context.Context, node string, t time.Time) error
	// Record writes ev to the server's audit log.
	Record(ctx context.Context, ev Event) error
}

// Paths are where the release lives on the box.
type Paths struct {
	Bin       string // /usr/local/bin
	Releases  string // /usr/local/lib/sheerglass/releases
	UnitDir   string // /etc/systemd/system
	StateDB   string // <state_dir>/state.db
	MasterKey string // <state_dir>/master.key
	Backups   string // /root/sheerglass-backups
	// ReleaseConfig is the box's release.yaml (/etc/sheerglass/release.yaml),
	// written with the defaults when absent; "" skips it.
	ReleaseConfig string
}

// Options say what to upgrade.
type Options struct {
	Stage          string // directory holding the new binaries
	Server         bool   // upgrade sheerglassd
	Agent          bool   // upgrade the agent
	Listen         string // sheerglassd's listen address, for its socket unit
	PublicListen   string // public_listen (the edge gateway), for the public socket unit; "" when unset
	Node           string // this box's node name, to see the agent report again
	Keep           int    // backup directories to keep (at least 1)
	Version        string // the staged release's version; checked after the restart unless "" or "dev"
	AllowDowngrade bool   // install a release older than the running one

	HealthTimeout time.Duration // server health check (default 60s)
	Settle        time.Duration // the server and agent must still run after this (default 3s)
	NodeTimeout   time.Duration // the agent must report within this (default 60s)
	NodeRecent    time.Duration // before upgrading, the agent must have reported within this (default 10m)
	Poll          time.Duration // between checks (default 1s)
}

// Upgrader upgrades one box.
type Upgrader struct {
	Paths   Paths
	Systemd Systemd
	Check   Checker // the new release, at Options.Listen
	// Current checks the running release before anything changes, at the
	// address it listens on now (which differs from Options.Listen after a
	// change of listen); nil means Check.
	Current Checker
	Opts    Options
	Log     io.Writer
	Now     func() time.Time

	from    string  // the running server's version
	outcome Outcome // what the last Run did
}

// Outcome returns what the last Run did: its backup directory and each
// part's outcome, all empty when Run stopped before copying anything aside.
func (u *Upgrader) Outcome() Outcome { return u.outcome }

// manifest records what the backup holds, so a rollback restores exactly
// that: units and binaries absent before the upgrade are removed again,
// and binaries that were links to a release directory are linked back.
type manifest struct {
	Time    time.Time         `json:"time"`
	From    string            `json:"from,omitempty"`    // the running version
	To      string            `json:"to,omitempty"`      // the staged version
	Release string            `json:"release,omitempty"` // the new release's directory
	Units   []string          `json:"units"`             // unit files present before
	Bins    []string          `json:"bins"`              // binaries present before (copied here)
	Links   map[string]string `json:"links,omitempty"`   // binaries that were links: name -> target
	DB      bool              `json:"db"`                // state.db snapshot taken
	DBTime  time.Time         `json:"db_time,omitempty"` // when
	Socket  bool              `json:"socket"`            // sheerglassd.socket was active
	// PublicSocket: sheerglassd-public.socket was active.
	PublicSocket bool   `json:"public_socket,omitempty"`
	Server       string `json:"server,omitempty"` // Part* outcome
	Agent        string `json:"agent,omitempty"`  // Part* outcome
	// AgentOnly: the upgrade left the server alone (an agent's
	// self-upgrade, or --agent-only). Pruning counts these apart.
	AgentOnly bool `json:"agent_only,omitempty"`
	// Warnings are problems that did not fail the upgrade (the update units
	// could not be enabled, say).
	Warnings []string `json:"warnings,omitempty"`
}

func (m *manifest) has(list []string, name string) bool {
	for _, n := range list {
		if n == name {
			return true
		}
	}
	return false
}

var (
	backupDirRe  = regexp.MustCompile(`^\d{8}T\d{6}Z$`)
	releaseDirRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	unsafeNameRe = regexp.MustCompile(`[^A-Za-z0-9._+-]`)
)

// tee writes to every writer, ignoring their errors: a lost terminal must
// not stop the upgrade or its log file.
type tee []io.Writer

func (t tee) Write(p []byte) (int, error) {
	for _, w := range t {
		if w != nil {
			_, _ = w.Write(p)
		}
	}
	return len(p), nil
}

func (u *Upgrader) logf(format string, args ...any) {
	if u.Log != nil {
		fmt.Fprintf(u.Log, format+"\n", args...)
	}
}

func (u *Upgrader) defaults() {
	o := &u.Opts
	if o.Keep < 1 {
		o.Keep = 5
	}
	if o.HealthTimeout == 0 {
		o.HealthTimeout = 60 * time.Second
	}
	if o.Settle == 0 {
		o.Settle = 3 * time.Second
	}
	if o.NodeTimeout == 0 {
		o.NodeTimeout = 60 * time.Second
	}
	if o.NodeRecent == 0 {
		o.NodeRecent = 10 * time.Minute
	}
	if o.Poll == 0 {
		o.Poll = time.Second
	}
	if u.Now == nil {
		u.Now = time.Now
	}
	if u.Current == nil {
		u.Current = u.Check
	}
}

// Run upgrades the box. It returns nil when every part asked for runs the
// new release (or its files already matched).
func (u *Upgrader) Run(ctx context.Context) error {
	u.defaults()
	u.outcome = Outcome{}
	if !u.Opts.Server && !u.Opts.Agent {
		return errors.New("nothing to upgrade: neither the server nor the agent")
	}
	u.releaseConfig()
	p, err := u.preflight(ctx)
	if err != nil {
		return err
	}
	if !p.server && !p.agent {
		u.logf("already up to date: the installed binaries and units match the staged release")
		return nil
	}
	if err := u.checkCurrent(ctx, p); err != nil {
		return err
	}
	// From here on the box changes: finish (or roll back) whatever happens
	// to the caller.
	work := context.WithoutCancel(ctx)
	dir, m, err := u.backup(p)
	if err != nil {
		if dir != "" {
			os.RemoveAll(dir)
		}
		return fmt.Errorf("copy aside: %w (nothing was changed)", err)
	}
	if f, err := os.OpenFile(filepath.Join(dir, LogName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		defer f.Close()
		u.Log = tee{u.Log, f}
	}
	u.logf("copied the current release (%s) aside to %s", orUnknown(u.from), dir)
	// Recorded by the running release before anything changes, so that a
	// rollback's database restore keeps it.
	u.record(work, u.Current, Event{Event: EventStarted, Server: plannedPart(p.server), Agent: plannedPart(p.agent)}, m, dir)
	if err := u.prune(dir, !p.server); err != nil {
		u.logf("warning: pruning old backups and releases: %v", err)
	}
	m.Server, m.Agent = PartUnchanged, PartUnchanged
	rel, err := u.installRelease()
	if err != nil {
		err = fmt.Errorf("install the release: %w (nothing else was changed)", err)
		return u.finish(work, dir, m, err)
	}
	m.Release = rel
	u.logf("release installed in %s", rel)
	if p.server {
		if err := u.upgradeServer(work, p, dir, m); err != nil {
			if p.agent {
				m.Agent = PartNotAttempted
			}
			return u.finish(work, dir, m, err)
		}
	}
	if p.agent {
		if err := u.upgradeAgent(work, p, dir, m); err != nil {
			return u.finish(work, dir, m, err)
		}
	}
	return u.finish(work, dir, m, nil)
}

// plannedPart is a part's outcome-to-be in the started record.
func plannedPart(changes bool) string {
	if changes {
		return "upgrading"
	}
	return PartUnchanged
}

func orUnknown(v string) string {
	if v == "" {
		return "version unknown"
	}
	return v
}

// finish saves the outcome in the manifest, records it in the audit log
// (through the release now running) and returns err.
func (u *Upgrader) finish(ctx context.Context, dir string, m *manifest, err error) error {
	u.outcome = Outcome{Backup: dir, Server: m.Server, Agent: m.Agent}
	if werr := writeManifest(dir, m); werr != nil {
		u.logf("warning: saving the outcome in %s: %v", dir, werr)
	}
	ev := Event{Event: EventCompleted, Server: m.Server, Agent: m.Agent}
	if err != nil {
		u.logf("%v", err)
		ev.Event, ev.Error = EventFailed, err.Error()
	} else {
		u.logf("upgrade done; the previous release stays in %s", dir)
	}
	u.record(ctx, u.Check, ev, m, dir)
	return err
}

// record writes ev to the audit log through c. A failure is a warning: the
// upgrade's own log keeps the record.
func (u *Upgrader) record(ctx context.Context, c Checker, ev Event, m *manifest, dir string) {
	ev.Node, ev.From, ev.To, ev.Backup = u.Opts.Node, m.From, m.To, dir
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := c.Record(rctx, ev); err != nil {
		u.logf("warning: could not record upgrade.%s in the audit log (%v); %s keeps it", ev.Event, err, LogName)
		return
	}
	u.logf("recorded upgrade.%s in the audit log", ev.Event)
}

// releaseConfig writes release.yaml with the defaults when the box has
// none. A failure is a warning: the upgrade itself does not need the file.
func (u *Upgrader) releaseConfig() {
	if u.Paths.ReleaseConfig == "" {
		return
	}
	wrote, err := EnsureReleaseConfig(u.Paths.ReleaseConfig)
	switch {
	case err != nil:
		u.logf("warning: release.yaml: %v; write it with `sheerglassd release-config`", err)
	case wrote:
		u.logf("wrote %s with this release's root keys", u.Paths.ReleaseConfig)
	}
}

// EnsureReleaseConfig writes path (release.yaml) with the defaults
// (config.DefaultReleaseYAML), root-readable 0644, atomically, unless
// something is already there; it reports whether it wrote. The directory
// must exist.
func EnsureReleaseConfig(path string) (bool, error) {
	if _, err := os.Lstat(path); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	b, err := config.DefaultReleaseYAML()
	if err != nil {
		return false, err
	}
	if err := writeAtomic(path, b, 0o644); err != nil {
		return false, err
	}
	return true, nil
}

// plan is what differs between the box and the staged release.
type plan struct {
	server, agent bool
	units         []units.Unit // the units to write (changed ones only)
}

func (p *plan) changes(name string) bool {
	for _, un := range p.units {
		if un.Name == name {
			return true
		}
	}
	return false
}

func (u *Upgrader) preflight(ctx context.Context) (*plan, error) {
	p := &plan{}
	// An agent-only upgrade needs no listen address (a node without the
	// server has none): only the agent's unit is compared.
	all := []units.Unit{units.AgentUnit()}
	if u.Opts.Server {
		var err error
		if all, err = units.All(u.Opts.Listen, u.Opts.PublicListen); err != nil {
			return nil, err
		}
	}
	if u.Opts.Server {
		if err := u.schemaGuard(ctx); err != nil {
			return nil, err
		}
	}
	want := map[string]bool{}
	if u.Opts.Server {
		want[units.Socket], want[units.Server] = true, true
		want[units.PublicSocket] = u.Opts.PublicListen != ""
		for _, n := range units.UpdateNames {
			want[n] = true
		}
		diff, err := u.differs(ServerBin)
		if err != nil {
			return nil, err
		}
		p.server = diff
	}
	if u.Opts.Agent {
		want[units.Agent] = true
		diff, err := u.differs(AgentBin)
		if err != nil {
			return nil, err
		}
		p.agent = diff
	}
	for _, un := range all {
		if !want[un.Name] {
			continue
		}
		cur, err := os.ReadFile(filepath.Join(u.Paths.UnitDir, un.Name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if string(cur) == un.Content {
			continue
		}
		p.units = append(p.units, un)
		if un.Name == units.Agent {
			p.agent = true
		} else {
			p.server = true
		}
	}
	return p, nil
}

// schemaGuard refuses a database newer than this release: the release
// would be a downgrade, and an old binary on a newer database breaks the
// audit chain for good.
func (u *Upgrader) schemaGuard(ctx context.Context) error {
	latest, err := store.LatestMigration()
	if err != nil {
		return err
	}
	have, err := store.SchemaVersion(ctx, u.Paths.StateDB)
	if err != nil {
		return fmt.Errorf("read the database's schema version: %w", err)
	}
	if have > latest {
		return fmt.Errorf("refused: the database is at schema %d but this release knows only up to %d; "+
			"this would be a downgrade, which corrupts the audit chain (restore a backup instead)", have, latest)
	}
	return nil
}

// checkCurrent refuses to start when the running release already fails the
// checks the new one must pass (the failure would be blamed on the new
// release, and its rollback would fail the same way), or when the staged
// release is older than the running one.
func (u *Upgrader) checkCurrent(ctx context.Context, p *plan) error {
	v, err := u.Current.Server(ctx)
	if err != nil {
		return fmt.Errorf("refused: the running release fails its health check (%v); fix that first, nothing was changed", err)
	}
	u.from = v
	if to := u.Opts.Version; semver.IsValid(v) && semver.IsValid(to) && semver.Compare(to, v) < 0 && !u.Opts.AllowDowngrade {
		return fmt.Errorf("refused: %s is older than the running %s; pass --allow-downgrade to install it anyway "+
			"(a database the newer release migrated is still refused)", to, v)
	}
	if p.agent && u.Opts.Node != "" {
		if err := u.Current.NodeSeenSince(ctx, u.Opts.Node, u.Now().Add(-u.Opts.NodeRecent)); err != nil {
			return fmt.Errorf("refused: node %s has not reported in the last %s (%v); fix the agent first, or upgrade with --server-only", u.Opts.Node, u.Opts.NodeRecent, err)
		}
	}
	return nil
}

// differs reports whether the staged binary name differs from the
// installed one (a missing installed binary differs).
func (u *Upgrader) differs(name string) (bool, error) {
	staged, err := os.ReadFile(filepath.Join(u.Opts.Stage, name))
	if err != nil {
		return false, fmt.Errorf("staged %s: %w", name, err)
	}
	if len(staged) < 4 || !bytes.Equal(staged[:4], []byte("\x7fELF")) {
		return false, fmt.Errorf("staged %s is not a Linux executable", name)
	}
	cur, err := os.ReadFile(filepath.Join(u.Paths.Bin, name))
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return !bytes.Equal(staged, cur), nil
}

// backup copies the units, binaries and master key aside, and notes which
// binaries are links to a release directory. The database is snapshotted
// later, just before the server restarts (snapshotDB).
func (u *Upgrader) backup(p *plan) (string, *manifest, error) {
	now := u.Now().UTC()
	if err := os.MkdirAll(u.Paths.Backups, 0o700); err != nil {
		return "", nil, err
	}
	dir := filepath.Join(u.Paths.Backups, now.Format("20060102T150405Z"))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", nil, backupDirError(err)
	}
	m := &manifest{Time: now, From: u.from, To: u.Opts.Version, Links: map[string]string{}, AgentOnly: !p.server}
	for _, name := range units.Names {
		ok, err := copyIfExists(filepath.Join(u.Paths.UnitDir, name), filepath.Join(dir, name))
		if err != nil {
			return dir, nil, err
		}
		if ok {
			m.Units = append(m.Units, name)
		}
	}
	for _, name := range []string{ServerBin, AgentBin} {
		src := filepath.Join(u.Paths.Bin, name)
		if fi, err := os.Lstat(src); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(src)
			if err != nil {
				return dir, nil, err
			}
			m.Links[name] = target
		}
		ok, err := copyIfExists(src, filepath.Join(dir, name))
		if err != nil {
			return dir, nil, err
		}
		if ok {
			m.Bins = append(m.Bins, name)
		}
	}
	if p.server {
		if _, err := copyIfExists(u.Paths.MasterKey, filepath.Join(dir, "master.key")); err != nil {
			return dir, nil, err
		}
	}
	return dir, m, writeManifest(dir, m)
}

// backupDirError is err, why a backup directory was not made, with a hint
// only when one of that second is there already.
func backupDirError(err error) error {
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%w (is another upgrade running?)", err)
	}
	return err
}

func writeManifest(dir string, m *manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "manifest.json"), b, 0o600)
}

func readManifest(dir string) (*manifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	m := &manifest{}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, "manifest.json"), err)
	}
	return m, nil
}

// snapshotDB writes a consistent snapshot of the database into dir.
func (u *Upgrader) snapshotDB(ctx context.Context, dir string, m *manifest) error {
	if err := u.schemaGuard(ctx); err != nil {
		return err
	}
	snap := filepath.Join(dir, "state.db")
	if err := store.Snapshot(ctx, u.Paths.StateDB, snap); err != nil {
		return fmt.Errorf("snapshot the database: %w", err)
	}
	if err := syncFile(snap); err != nil {
		return err
	}
	// A read-only open as root can create a root-owned -shm file.
	if err := chownLike(u.Paths.StateDB, u.Paths.StateDB+"-wal", u.Paths.StateDB+"-shm"); err != nil {
		return err
	}
	m.DB, m.DBTime = true, u.Now().UTC()
	return writeManifest(dir, m)
}

// prune keeps the newest Keep backup directories (always keep, an
// agent-only backup when keepAgentOnly), then removes the release
// directories that neither a binary in Paths.Bin nor a remaining backup
// refers to. Agent-only backups and the others are counted apart, so the
// agent upgrading itself (as often as releases come) never prunes a
// backup the server could roll back to. A backup without a readable
// manifest counts with the others.
func (u *Upgrader) prune(keep string, keepAgentOnly bool) error {
	ents, err := os.ReadDir(u.Paths.Backups)
	if err != nil {
		return err
	}
	var agentDirs, otherDirs []string
	for _, e := range ents {
		p := filepath.Join(u.Paths.Backups, e.Name())
		if !e.IsDir() || !backupDirRe.MatchString(e.Name()) || p == keep {
			continue
		}
		if m, err := readManifest(p); err == nil && m.AgentOnly {
			agentDirs = append(agentDirs, e.Name())
		} else {
			otherDirs = append(otherDirs, e.Name())
		}
	}
	trim := func(dirs []string, n int) ([]string, error) {
		sort.Strings(dirs)
		for len(dirs) > n {
			if err := os.RemoveAll(filepath.Join(u.Paths.Backups, dirs[0])); err != nil {
				return nil, err
			}
			dirs = dirs[1:]
		}
		return dirs, nil
	}
	nAgent, nOther := u.Opts.Keep, u.Opts.Keep
	if keepAgentOnly {
		nAgent--
	} else {
		nOther--
	}
	if agentDirs, err = trim(agentDirs, nAgent); err != nil {
		return err
	}
	if otherDirs, err = trim(otherDirs, nOther); err != nil {
		return err
	}
	return u.pruneReleases(append(append(agentDirs, otherDirs...), filepath.Base(keep)))
}

func (u *Upgrader) pruneReleases(backups []string) error {
	ents, err := os.ReadDir(u.Paths.Releases)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	used := map[string]bool{}
	use := func(target string) {
		if target == "" {
			return
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(u.Paths.Bin, target)
		}
		used[filepath.Clean(filepath.Dir(target))] = true
	}
	for _, name := range []string{ServerBin, AgentBin} {
		if t, err := os.Readlink(filepath.Join(u.Paths.Bin, name)); err == nil {
			use(t)
		}
	}
	for _, b := range backups {
		m, err := readManifest(filepath.Join(u.Paths.Backups, b))
		if errors.Is(err, os.ErrNotExist) {
			continue // not an upgrade's backup (made by hand, or cut short before it named anything)
		}
		if err != nil {
			// Keep everything rather than guess what an unreadable backup needs.
			return fmt.Errorf("backup %s: %w", b, err)
		}
		for _, t := range m.Links {
			use(t)
		}
		if m.Release != "" {
			used[filepath.Clean(m.Release)] = true
		}
	}
	for _, e := range ents {
		p := filepath.Clean(filepath.Join(u.Paths.Releases, e.Name()))
		stale := strings.HasPrefix(e.Name(), ".new-") // an interrupted install
		if !e.IsDir() || (!stale && (!releaseDirRe.MatchString(e.Name()) || used[p])) {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}
	return nil
}

// installRelease puts the staged binaries in a new release directory and
// returns it. An existing release directory is never written to: one with
// the same binaries is reused, one with others gets a name with the
// binaries' digest.
func (u *Upgrader) installRelease() (string, error) {
	if err := os.MkdirAll(u.Paths.Releases, 0o755); err != nil {
		return "", err
	}
	bins, err := u.stagedBins()
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	for _, b := range bins {
		data, err := os.ReadFile(filepath.Join(u.Opts.Stage, b))
		if err != nil {
			return "", err
		}
		sum.Write(data)
	}
	digest := hex.EncodeToString(sum.Sum(nil))[:12]
	name := unsafeNameRe.ReplaceAllString(u.Opts.Version, "_")
	if name == "" || !releaseDirRe.MatchString(name) {
		name = "dev"
	}
	for _, n := range []string{name, name + "." + digest} {
		dir := filepath.Join(u.Paths.Releases, n)
		if _, err := os.Stat(dir); err == nil {
			same, err := u.sameRelease(dir, bins)
			if err != nil {
				return "", err
			}
			if same {
				return dir, nil
			}
			continue
		}
		tmp, err := os.MkdirTemp(u.Paths.Releases, ".new-")
		if err != nil {
			return "", err
		}
		if err := os.Chmod(tmp, 0o755); err != nil {
			os.RemoveAll(tmp)
			return "", err
		}
		for _, b := range bins {
			if err := copyFile(filepath.Join(u.Opts.Stage, b), filepath.Join(tmp, b), 0o755); err != nil {
				os.RemoveAll(tmp)
				return "", err
			}
		}
		if err := os.Rename(tmp, dir); err != nil {
			os.RemoveAll(tmp)
			return "", err
		}
		return dir, syncDir(u.Paths.Releases)
	}
	return "", fmt.Errorf("release directories %s and %s.%s already hold other binaries", name, name, digest)
}

// stagedBins are the binaries a release directory gets: those in the
// stage. A server-only stage holds only sheerglassd and an agent following
// its server only the agent; a part asked for is always there (preflight).
func (u *Upgrader) stagedBins() ([]string, error) {
	var bins []string
	for _, b := range []string{ServerBin, AgentBin} {
		_, err := os.Stat(filepath.Join(u.Opts.Stage, b))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		bins = append(bins, b)
	}
	if len(bins) == 0 {
		return nil, fmt.Errorf("the stage %s holds no binary", u.Opts.Stage)
	}
	return bins, nil
}

// sameRelease reports whether dir holds exactly the staged binaries bins.
func (u *Upgrader) sameRelease(dir string, bins []string) (bool, error) {
	for _, b := range bins {
		staged, err := os.ReadFile(filepath.Join(u.Opts.Stage, b))
		if err != nil {
			return false, err
		}
		have, err := os.ReadFile(filepath.Join(dir, b))
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !bytes.Equal(staged, have) {
			return false, nil
		}
	}
	return true, nil
}

func (u *Upgrader) upgradeServer(ctx context.Context, p *plan, dir string, m *manifest) error {
	u.logf("server: switching to the new release")
	m.Server = PartUpgrading
	err := u.swapServer(ctx, p, dir, m)
	if err == nil {
		err = u.healthy(ctx)
	}
	if err == nil {
		m.Server = PartUpgraded
		u.logf("server: healthy (API answers, audit chain verified)")
		u.startUpdateUnits(ctx, p, m)
		return nil
	}
	u.logf("server: %v; rolling back", err)
	if rerr := u.rollbackServer(ctx, dir, m); rerr != nil {
		m.Server = PartRollbackFailed
		return fmt.Errorf("server upgrade failed: %v; the rollback failed too: %v; "+
			"run `sheerglass rollback --server-only` (on the box: sudo sheerglassd rollback --server-only), or restore by hand from %s (docs/install.md, Upgrading)", err, rerr, dir)
	}
	m.Server = PartRolledBack
	return fmt.Errorf("server upgrade failed: %v; rolled back to the previous release from %s", err, dir)
}

// triggers are the update units that are enabled: the services are only
// started by them.
var triggers = []string{units.UpdatePath, units.CheckTimer, units.CheckPath}

// startUpdateUnits, once the new server is healthy, enables and starts the
// path units and the timer this upgrade installed, and re-arms changed ones
// that run (try-restart: one the owner stopped stays stopped). A failure is
// a warning in the log and the manifest, not a rollback: the server is
// healthy, and the units can be enabled by hand.
func (u *Upgrader) startUpdateUnits(ctx context.Context, p *plan, m *manifest) {
	var added, changed []string
	for _, n := range triggers {
		switch {
		case !m.has(m.Units, n):
			added = append(added, n)
		case p.changes(n):
			changed = append(changed, n)
		}
	}
	// On a box that had update units, the check on request is new. Who turned
	// the regular check off has decided; it is only said how to turn it on.
	had := slices.ContainsFunc(units.UpdateNames, func(n string) bool { return m.has(m.Units, n) })
	if i := slices.Index(added, units.CheckPath); i >= 0 && had && !slices.Contains(added, units.CheckTimer) &&
		u.Systemd.Systemctl(ctx, "is-enabled", "--quiet", units.CheckTimer) != nil {
		added = slices.Delete(added, i, i+1)
		u.logf("%s stays off, as %s is; to turn it on: systemctl enable --now %s", units.CheckPath, units.CheckTimer, units.CheckPath)
	}
	if len(added) > 0 {
		if err := u.Systemd.Systemctl(ctx, append([]string{"enable", "--now"}, added...)...); err != nil {
			u.warn(m, fmt.Sprintf("enabling the update units: %v; enable them by hand: systemctl enable --now %s", err, strings.Join(added, " ")))
		} else {
			u.logf("enabled %s", strings.Join(added, " "))
		}
	}
	if len(changed) > 0 {
		if err := u.Systemd.Systemctl(ctx, append([]string{"try-restart"}, changed...)...); err != nil {
			u.warn(m, fmt.Sprintf("restarting the update units: %v", err))
		}
	}
}

func (u *Upgrader) warn(m *manifest, msg string) {
	m.Warnings = append(m.Warnings, msg)
	u.logf("warning: %s", msg)
}

func (u *Upgrader) swapServer(ctx context.Context, p *plan, dir string, m *manifest) error {
	m.Socket = u.Systemd.IsActive(ctx, units.Socket)
	m.PublicSocket = u.Systemd.IsActive(ctx, units.PublicSocket)
	if err := writeManifest(dir, m); err != nil {
		return err
	}
	for _, un := range p.units {
		if un.Name == units.Agent {
			continue
		}
		if err := writeAtomic(filepath.Join(u.Paths.UnitDir, un.Name), []byte(un.Content), 0o644); err != nil {
			return err
		}
	}
	if err := u.Systemd.Systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	link := func() error {
		return linkBinary(filepath.Join(m.Release, ServerBin), filepath.Join(u.Paths.Bin, ServerBin))
	}
	if m.Socket && !p.changes(units.Socket) && !p.changes(units.PublicSocket) {
		// The socket holds the address: snapshot while the old server runs,
		// switch the binary, restart while requests wait in the socket's
		// backlog. The server is not stopped for the snapshot: with the
		// socket up, any request would start it again mid-snapshot, and
		// after the switch that would be the new binary migrating the
		// database before it was copied. The writes lost on a rollback are
		// those of the moments between snapshot and restart.
		if err := u.snapshotDB(ctx, dir, m); err != nil {
			return err
		}
		if err := link(); err != nil {
			return err
		}
		if err := u.Systemd.Systemctl(ctx, "restart", units.Server); err != nil {
			return err
		}
	} else {
		// A first move onto the socket, or a changed socket (new listen):
		// stop both, so nothing starts the server during the snapshot, then
		// start the new socket and server. Requests are refused briefly.
		if err := u.Systemd.Systemctl(ctx, append([]string{"stop"}, u.serverStopSet(ctx)...)...); err != nil {
			return err
		}
		if err := u.snapshotDB(ctx, dir, m); err != nil {
			return err
		}
		if err := link(); err != nil {
			return err
		}
		if err := u.Systemd.Systemctl(ctx, "start", units.Socket); err != nil {
			return err
		}
		if u.Opts.PublicListen != "" {
			if err := u.Systemd.Systemctl(ctx, "start", units.PublicSocket); err != nil {
				return err
			}
		}
		if err := u.Systemd.Systemctl(ctx, "start", units.Server); err != nil {
			return err
		}
	}
	if u.Opts.PublicListen != "" {
		return u.Systemd.Systemctl(ctx, "enable", units.Socket, units.PublicSocket, units.Server)
	}
	return u.Systemd.Systemctl(ctx, "enable", units.Socket, units.Server)
}

// serverStopSet is what must be stopped together before files under a
// running server change: the sockets first, or a request would start the
// server again, then the server. The public socket is included whenever its
// unit file exists or it is active (stopping an unloaded unit fails; one
// that is active but whose file is gone is loaded): any connection to the
// edge gateway, even with public mode off, would otherwise start the service
// under a snapshot or a restore.
func (u *Upgrader) serverStopSet(ctx context.Context) []string {
	set := []string{units.Socket}
	if fileExists(filepath.Join(u.Paths.UnitDir, units.PublicSocket)) || u.Systemd.IsActive(ctx, units.PublicSocket) {
		set = append(set, units.PublicSocket)
	}
	return append(set, units.Server)
}

// healthy waits for the server's health check and version, then checks it
// still runs after Settle (a crash loop answers once, then dies).
func (u *Upgrader) healthy(ctx context.Context) error {
	err := u.poll(ctx, u.Opts.HealthTimeout, func() error {
		v, err := u.Check.Server(ctx)
		if err != nil {
			return err
		}
		if want := u.Opts.Version; want != "" && want != "dev" && v != want {
			return fmt.Errorf("the server reports version %q, not %q", v, want)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}
	if err := sleep(ctx, u.Opts.Settle); err != nil {
		return err
	}
	if !u.Systemd.IsActive(ctx, units.Server) {
		return errors.New("health check: sheerglassd stopped running after it answered")
	}
	return nil
}

// rollbackServer puts the previous server back. It touches no file unless
// the server and its socket are stopped, restores every file before asking
// systemd to reload, and starts the previous release last.
func (u *Upgrader) rollbackServer(ctx context.Context, dir string, m *manifest) error {
	// Stop the socket first, or a request would start the server again.
	stop := u.serverStopSet(ctx)
	if err := u.Systemd.Systemctl(ctx, append([]string{"stop"}, stop...)...); err != nil {
		return fmt.Errorf("stop the new release: %w (no file was restored)", err)
	}
	for _, n := range stop {
		if u.Systemd.IsActive(ctx, n) {
			return errors.New("the new release is still running after stop (no file was restored)")
		}
	}
	if m.DB {
		if err := restoreDB(filepath.Join(dir, "state.db"), u.Paths.StateDB); err != nil {
			return err
		}
		if _, err := copyIfExists(filepath.Join(dir, "master.key"), u.Paths.MasterKey); err != nil {
			return err
		}
		if err := chownLike(u.Paths.StateDB, u.Paths.MasterKey); err != nil {
			return err
		}
	}
	if err := u.restoreBinary(dir, m, ServerBin); err != nil {
		return err
	}
	if !m.has(m.Units, units.Socket) {
		// The previous release bound its address itself: remove the socket.
		// Disable it while its file still exists, or its symlink dangles.
		_ = u.Systemd.Systemctl(ctx, "disable", units.Socket)
		if err := u.restoreUnit(dir, m, units.Socket); err != nil {
			return err
		}
	}
	if !m.has(m.Units, units.PublicSocket) {
		// No public socket before this upgrade: remove it the same way.
		if fileExists(filepath.Join(u.Paths.UnitDir, units.PublicSocket)) {
			_ = u.Systemd.Systemctl(ctx, "disable", units.PublicSocket)
		}
		if err := u.restoreUnit(dir, m, units.PublicSocket); err != nil {
			return err
		}
	}
	// A socket the previous release had stays as this upgrade wrote it: its
	// address comes from listen, which is the owner's setting, not the
	// release's, and the previous server refuses a socket that differs.
	if err := u.restoreUnit(dir, m, units.Server); err != nil {
		return err
	}
	// The update units are not what the previous server needs to run: a
	// failure to put them back is a warning, and the rollback goes on.
	rearm, err := u.restoreUpdateUnits(ctx, dir, m)
	if err != nil {
		u.warn(m, fmt.Sprintf("restoring the update units: %v; compare %s with %s by hand", err, dir, u.Paths.UnitDir))
	}
	if err := u.Systemd.Systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if len(rearm) > 0 {
		if err := u.Systemd.Systemctl(ctx, append([]string{"try-restart"}, rearm...)...); err != nil {
			u.logf("warning: restarting the restored update units: %v", err)
		}
	}
	if !m.has(m.Bins, ServerBin) {
		return errors.New("there was no previous sheerglassd; it stays stopped")
	}
	if m.Socket && m.has(m.Units, units.Socket) {
		if err := u.Systemd.Systemctl(ctx, "start", units.Socket); err != nil {
			return err
		}
	}
	if m.PublicSocket && m.has(m.Units, units.PublicSocket) {
		if err := u.Systemd.Systemctl(ctx, "start", units.PublicSocket); err != nil {
			return err
		}
	}
	if err := u.Systemd.Systemctl(ctx, "start", units.Server); err != nil {
		return err
	}
	return u.poll(ctx, u.Opts.HealthTimeout, func() error { _, err := u.Check.Server(ctx); return err })
}

// restoreUpdateUnits puts the update units back as they were before the
// upgrade. Those absent then are disabled and stopped (while their files
// still exist, or their symlinks dangle) and removed. It returns the path
// units and timer that were present and whose files it changed, to re-arm
// after the reload. A unit it cannot restore does not stop it: it goes on
// with the others and returns every error.
func (u *Upgrader) restoreUpdateUnits(ctx context.Context, dir string, m *manifest) ([]string, error) {
	var gone []string
	for _, n := range triggers {
		if !m.has(m.Units, n) && fileExists(filepath.Join(u.Paths.UnitDir, n)) {
			gone = append(gone, n)
		}
	}
	if len(gone) > 0 {
		_ = u.Systemd.Systemctl(ctx, append([]string{"disable", "--now"}, gone...)...)
	}
	var rearm []string
	var errs []error
	for _, n := range units.UpdateNames {
		changed := false
		if m.has(m.Units, n) {
			cur, err := os.ReadFile(filepath.Join(u.Paths.UnitDir, n))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
				continue
			}
			prev, err := os.ReadFile(filepath.Join(dir, n))
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if bytes.Equal(cur, prev) {
				continue // as it was: leave the file alone
			}
			changed = true
		}
		if err := u.restoreUnit(dir, m, n); err != nil {
			errs = append(errs, err)
			continue
		}
		if changed && slices.Contains(triggers, n) {
			rearm = append(rearm, n)
		}
	}
	return rearm, errors.Join(errs...)
}

// restoreBinary puts the previous binary name back: the link to its release
// directory when it was one (and that directory is still there), else the
// copy in dir; when there was none, it removes the new one. It never writes
// into a release directory.
func (u *Upgrader) restoreBinary(dir string, m *manifest, name string) error {
	dst := filepath.Join(u.Paths.Bin, name)
	if t := m.Links[name]; t != "" {
		if !filepath.IsAbs(t) {
			t = filepath.Join(u.Paths.Bin, t)
		}
		if _, err := os.Stat(t); err == nil {
			return linkBinary(t, dst)
		}
	}
	if m.has(m.Bins, name) {
		// copyFile renames a temp file over dst: a link is replaced, not
		// written through.
		return copyFile(filepath.Join(dir, name), dst, 0o755)
	}
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// restoreUnit puts the backed-up unit name back, or removes it when it did
// not exist before.
func (u *Upgrader) restoreUnit(dir string, m *manifest, name string) error {
	dst := filepath.Join(u.Paths.UnitDir, name)
	if m.has(m.Units, name) {
		return copyFile(filepath.Join(dir, name), dst, 0o644)
	}
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (u *Upgrader) upgradeAgent(ctx context.Context, p *plan, dir string, m *manifest) error {
	u.logf("agent: switching to the new release")
	m.Agent = PartUpgrading
	if err := writeManifest(dir, m); err != nil {
		m.Agent = PartUnchanged
		return fmt.Errorf("agent upgrade not started: %w", err)
	}
	err := u.swapAgent(ctx, p, m)
	if err == nil {
		m.Agent = PartUpgraded
		u.logf("agent: node %s reported again", u.Opts.Node)
		return nil
	}
	u.logf("agent: %v; rolling back", err)
	if rerr := u.rollbackAgent(ctx, dir, m); rerr != nil {
		m.Agent = PartRollbackFailed
		return fmt.Errorf("agent upgrade failed: %v; the rollback failed too: %v; "+
			"run `sheerglass rollback --agent-only` (on the box: sudo sheerglassd rollback --agent-only), or restore by hand from %s", err, rerr, dir)
	}
	m.Agent = PartRolledBack
	return fmt.Errorf("agent upgrade failed: %v; rolled back to the previous agent from %s (the server upgrade, if any, stands)", err, dir)
}

// rollbackAgent puts the previous agent back, or stops and removes the new
// one when there was none.
func (u *Upgrader) rollbackAgent(ctx context.Context, dir string, m *manifest) error {
	if !m.has(m.Bins, AgentBin) {
		if err := u.Systemd.Systemctl(ctx, "stop", units.Agent); err != nil {
			return err
		}
	}
	if err := u.restoreBinary(dir, m, AgentBin); err != nil {
		return err
	}
	if !m.has(m.Units, units.Agent) {
		_ = u.Systemd.Systemctl(ctx, "disable", units.Agent)
	}
	if err := u.restoreUnit(dir, m, units.Agent); err != nil {
		return err
	}
	if err := u.Systemd.Systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if m.has(m.Bins, AgentBin) {
		return u.Systemd.Systemctl(ctx, "restart", units.Agent)
	}
	return nil
}

func (u *Upgrader) swapAgent(ctx context.Context, p *plan, m *manifest) error {
	for _, un := range p.units {
		if un.Name != units.Agent {
			continue
		}
		if err := writeAtomic(filepath.Join(u.Paths.UnitDir, un.Name), []byte(un.Content), 0o644); err != nil {
			return err
		}
	}
	if err := u.Systemd.Systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if err := linkBinary(filepath.Join(m.Release, AgentBin), filepath.Join(u.Paths.Bin, AgentBin)); err != nil {
		return err
	}
	if err := u.Systemd.Systemctl(ctx, "restart", units.Agent); err != nil {
		return err
	}
	// Taken after the restart: a report from the old agent does not count.
	t0 := u.Now()
	if err := u.Systemd.Systemctl(ctx, "enable", units.Agent); err != nil {
		return err
	}
	if err := u.poll(ctx, u.Opts.NodeTimeout, func() error { return u.Check.NodeSeenSince(ctx, u.Opts.Node, t0) }); err != nil {
		return fmt.Errorf("node %s did not report after the restart: %w", u.Opts.Node, err)
	}
	if err := sleep(ctx, u.Opts.Settle); err != nil {
		return err
	}
	if !u.Systemd.IsActive(ctx, units.Agent) {
		return errors.New("the agent stopped running after it reported")
	}
	return nil
}

// RollbackPlan describes what Rollback would do.
type RollbackPlan struct {
	Dir           string    // the backup directory
	Time          time.Time // the database's snapshot time: later writes are lost (zero: no database restore)
	From, To      string    // the release it goes back to, and the one it leaves
	Server, Agent bool      // the parts it rolls back
}

// PlanRollback finds the backup a rollback would use: dir, or when dir is
// "", the newest backup whose upgrade left a part upgraded, mid-switch, or
// failed to roll it back. server and agent limit it to those parts (both
// false: both). Unless it is limited to the agent, the newest backup with
// a server part to roll back wins over newer agent-only ones (the agent
// upgrades itself; an owner rolling back means the server); only without
// one does it fall back to the newest agent backup. It refuses a backup whose upgrade is not what the box runs
// now (a later upgrade or rollback changed that part): rollbacks go one
// step at a time, newest first.
func (u *Upgrader) PlanRollback(dir string, server, agent bool) (*RollbackPlan, error) {
	u.defaults()
	if !server && !agent {
		server, agent = true, true
	}
	if dir == "" {
		ents, err := os.ReadDir(u.Paths.Backups)
		if err != nil {
			return nil, err
		}
		newest := func(wants func(*manifest) bool) string {
			for i := len(ents) - 1; i >= 0; i-- {
				if !ents[i].IsDir() || !backupDirRe.MatchString(ents[i].Name()) {
					continue
				}
				d := filepath.Join(u.Paths.Backups, ents[i].Name())
				if m, err := readManifest(d); err == nil && wants(m) {
					return d
				}
			}
			return ""
		}
		if server {
			dir = newest(func(m *manifest) bool { return needsRollback(m.Server) })
		}
		if dir == "" && agent {
			dir = newest(func(m *manifest) bool { return needsRollback(m.Agent) })
		}
		if dir == "" {
			return nil, fmt.Errorf("no backup in %s has an upgrade to roll back", u.Paths.Backups)
		}
	}
	m, err := readManifest(dir)
	if err != nil {
		return nil, err
	}
	rp := &RollbackPlan{Dir: dir, From: m.From, To: m.To,
		Server: server && needsRollback(m.Server), Agent: agent && needsRollback(m.Agent)}
	if rp.Server && m.DB {
		rp.Time = m.DBTime
		if rp.Time.IsZero() {
			rp.Time = m.Time
		}
	}
	if !rp.Server && !rp.Agent {
		return nil, fmt.Errorf("the upgrade in %s left nothing to roll back (server %s, agent %s)", dir, orUnknown(m.Server), orUnknown(m.Agent))
	}
	for _, part := range []struct {
		on     bool
		bin    string
		status string
	}{{rp.Server, ServerBin, m.Server}, {rp.Agent, AgentBin, m.Agent}} {
		if !part.on || m.Release == "" {
			continue
		}
		want := filepath.Join(m.Release, part.bin)
		got, _ := os.Readlink(filepath.Join(u.Paths.Bin, part.bin))
		// A switch cut short may have stopped on either side of it, and a
		// rollback that failed may have put the previous link (or, before
		// release directories, the previous file: no link at all) back.
		if (part.status == PartUpgrading || part.status == PartRollbackFailed) && got == m.Links[part.bin] {
			continue
		}
		if got != want {
			return nil, fmt.Errorf("refused: the box does not run the release the upgrade in %s installed (%s is %q, not %q); "+
				"a later upgrade or rollback changed it: roll back the newest upgrade first", dir, part.bin, got, want)
		}
	}
	return rp, nil
}

func needsRollback(part string) bool {
	return part == PartUpgraded || part == PartUpgrading || part == PartRollbackFailed
}

// Rollback puts back the release in rp's backup, for the parts rp names,
// database included when the upgrade snapshotted it, and records it in the
// audit log.
func (u *Upgrader) Rollback(ctx context.Context, rp *RollbackPlan) error {
	u.defaults()
	ctx = context.WithoutCancel(ctx)
	m, err := readManifest(rp.Dir)
	if err != nil {
		return err
	}
	if f, err := os.OpenFile(filepath.Join(rp.Dir, LogName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		defer f.Close()
		u.Log = tee{u.Log, f}
	}
	var errs []error
	if rp.Agent {
		u.logf("agent: rolling back to %s", orUnknown(m.From))
		if err := u.rollbackAgent(ctx, rp.Dir, m); err != nil {
			m.Agent = PartRollbackFailed
			errs = append(errs, fmt.Errorf("agent: %w", err))
		} else {
			m.Agent = PartRolledBack
		}
	}
	if rp.Server {
		if m.DB {
			u.logf("server: rolling back to %s, with the database as of %s", orUnknown(m.From), rp.Time.Format(time.RFC3339))
		} else {
			u.logf("server: rolling back to %s (the upgrade never touched the database)", orUnknown(m.From))
		}
		if err := u.rollbackServer(ctx, rp.Dir, m); err != nil {
			m.Server = PartRollbackFailed
			errs = append(errs, fmt.Errorf("server: %w", err))
		} else {
			m.Server = PartRolledBack
		}
	}
	if werr := writeManifest(rp.Dir, m); werr != nil {
		u.logf("warning: saving the outcome in %s: %v", rp.Dir, werr)
	}
	err = errors.Join(errs...)
	ev := Event{Event: EventRolledBack, Server: m.Server, Agent: m.Agent}
	if !rp.Server {
		ev.Server = ""
	}
	if !rp.Agent {
		ev.Agent = ""
	}
	if err != nil {
		ev.Error = err.Error()
		u.logf("rollback failed: %v", err)
	} else {
		u.logf("rolled back to %s from %s", orUnknown(m.From), rp.Dir)
	}
	u.record(ctx, u.Check, ev, m, rp.Dir)
	return err
}

// poll calls f every Poll until it returns nil or timeout passes; it
// returns f's last error.
func (u *Upgrader) poll(ctx context.Context, timeout time.Duration, f func() error) error {
	deadline := u.Now().Add(timeout)
	for {
		err := f()
		if err == nil {
			return nil
		}
		if !u.Now().Before(deadline) {
			return err
		}
		if serr := sleep(ctx, u.Opts.Poll); serr != nil {
			return err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
