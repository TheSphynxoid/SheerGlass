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
// first. A release that changes the database's schema first does so to a copy
// (rehearse), which also tells how long the control plane will be away. Before
// anything changes, the units and binaries are copied aside, and the database
// with them, encrypted. A server that fails its health check is rolled back
// from that copy, database included, so the old binary never runs on a
// database the new one migrated. A rollback discards what was written after
// the copy, including by the new release while it ran.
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
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/startup"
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
	// At is when it happened, set when no server took it and it is kept
	// for later (manifest.Unrecorded); the late record carries it.
	At time.Time `json:",omitzero"`
}

// LateRecorder is a Checker that writes the server's audit log, and can
// record there what an earlier run could not, with when it happened. Only
// such a checker takes records off the manifests (recordPending): the
// agent's self-upgrade, whose checker writes no audit log, leaves them for
// the next server upgrade or rollback.
type LateRecorder interface {
	RecordLate(ctx context.Context, ev Event) error
}

// ErrRecordRefused is what a LateRecorder's error wraps when the server
// refuses the record itself (not that no server answered): it will never
// take it, so recordPending keeps it in the upgrade's log alone and goes on.
var ErrRecordRefused = errors.New("the server refuses the record")

// interruptedError is the error of an upgrade's record that its run never
// wrote: the run stopped before it knew how it ended (closeInterrupted).
const interruptedError = "interrupted: the upgrade stopped before it recorded how it ended (it was killed, or the box restarted); " +
	"its backup directory's " + LogName + " says how far it got"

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
	// WorkMount is where the working folder is mounted, in memory
	// (/run/sheerglass-upgrade); "" keeps it on the disk.
	WorkMount string
	// ReleaseConfig is the box's release.yaml (/etc/sheerglass/release.yaml),
	// written with the defaults when absent; "" skips it.
	ReleaseConfig string
	// OldBackupsNote is where the count of older backups that wait for the
	// recovery key is kept for the server to show (WriteOldBackupsNote); ""
	// keeps none.
	OldBackupsNote string
	// RecoveryKeyNote is where the id of the master key whose recovery key a
	// person last showed is kept for the server to compare with its own
	// (WriteRecoveryKeyNote); "" keeps none.
	RecoveryKeyNote string
	// WentBackCopy is root's copy of audit.went-back.json, beside the update
	// state, which the server's user can read and not write: it confirms the
	// record of the state folder (audit.ReadWentBackOf). "" keeps none.
	WentBackCopy string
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

	// MaxPause is the longest pause of the control plane that a migration of
	// the database may make (default 2m); one that takes longer is refused.
	MaxPause time.Duration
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

	// DBOptions are the options that the server opens its database with. Every
	// upgrade and rollback of a server needs them.
	DBOptions func(master []byte) store.Options
	// SetTempDir is store.SetTempDir, which a process can call once; nil
	// leaves SQLite's temporary files where they go by themselves.
	SetTempDir func(dir string) error
	// Progress hears what a person waiting for the upgrade wants to know, a
	// sentence at a time; nil drops it.
	Progress func(msg string)

	// What tests replace, and a call at each step, for those that stop there.
	at       func(step string)
	sleep    func(ctx context.Context, d time.Duration) error
	diskFree func(dir string) (int64, bool)
	// notifyStop is notifyStop (tests replace it); keepTempDir, while
	// RollbackDatabases runs, keeps the working folder from being SQLite's.
	notifyStop  func(c chan<- os.Signal) func()
	keepTempDir bool
	memFree     func() (int64, bool)
	sameDisk    func(a, b string) bool
	writeSpeed  func(dir string, size int64) (float64, error)
	foldWAL     func(ctx context.Context, path string) error

	from         string // the running server's version
	master       []byte
	migrates     bool   // the new release brings the database up to date
	work         string // the working folder, while there is one
	workInMemory bool
	rehearsal    Rehearsal
	lastStart    startup.Progress // what the progress file said before the restart
	watch        *store.Watcher   // the live database, from its copy to the switch
	dbVersion    int64            // its data_version when it was copied
	checkedAt    time.Time        // when it was last seen to be so
	outcome      Outcome          // what the last Run did
	plainWaiting int              // older backups left in plain text by the last Run (encryptOldBackups)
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
	// The next four are manifestV2's: the form, the master key's id, what the
	// encrypted files are bound to (with their name), and the schema of the
	// database in it.
	Format int    `json:"format,omitempty"`
	KeyID  string `json:"key_id,omitempty"`
	Label  string `json:"label,omitempty"`
	Schema int    `json:"schema,omitempty"`
	// Heads: the backup has the audit log's heads files as they were before
	// its database was copied (auditfiles.go); one that is absent was absent.
	Heads bool `json:"heads,omitempty"`
	// OldFiles: the backup is of before v0.20.0 and was encrypted later
	// (encryptOldBackup), and its old files are still to be removed.
	OldFiles bool `json:"old_files,omitempty"`
	// Warnings are problems that did not fail the upgrade (the update units
	// could not be enabled, say).
	Warnings []string `json:"warnings,omitempty"`
	// Unrecorded are the audit records of this upgrade that no server took
	// (none answered: a full disk, say), oldest first. The next upgrade or
	// rollback records them before its own (recordPending).
	Unrecorded []Event `json:"unrecorded,omitempty"`
	// Open: the run that wrote this backup recorded its start in the audit
	// log and has not yet recorded how it ended. One still open when the
	// next upgrade starts was interrupted (closeInterrupted).
	Open bool `json:"open,omitempty"`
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
	// backupDirRe is a backup folder's name: its second, and a number from 2
	// on for a second that has one already. Sorted by name, they are in order.
	backupDirRe  = regexp.MustCompile(`^\d{8}T\d{6}Z(-\d{4})?$`)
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

func (u *Upgrader) step(name string) {
	if u.at != nil {
		u.at(name)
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
	if o.MaxPause <= 0 {
		o.MaxPause = DefaultMaxPause
	}
	if u.Now == nil {
		u.Now = time.Now
	}
	if u.sleep == nil {
		u.sleep = sleep
	}
	if u.diskFree == nil {
		u.diskFree = store.DiskFree
	}
	if u.memFree == nil {
		u.memFree = memAvailable
	}
	if u.sameDisk == nil {
		u.sameDisk = sameDisk
	}
	if u.foldWAL == nil {
		u.foldWAL = store.FoldWAL
	}
	if u.writeSpeed == nil {
		u.writeSpeed = writeSpeed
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
	// The log file is in the backup, which is there only later.
	var early bytes.Buffer
	log := u.Log
	u.Log = tee{log, &early}
	defer func() { u.Log = log }()
	if err := u.clean(); err != nil {
		u.logf("warning: removing what a stopped upgrade left: %v", err)
	}
	u.releaseConfig()
	p, err := u.preflight(ctx)
	if err != nil {
		return err
	}
	if !p.server && !p.agent {
		u.logf("already up to date: the installed binaries and units match the staged release")
		if u.Opts.Server {
			// What an interrupted run could not record is recorded now.
			u.closeInterrupted(ctx, u.Check)
			u.recordPending(ctx, u.Check)
			u.protectOldBackups(ctx, &manifest{})
			u.sayPlainCopies()
		}
		return nil
	}
	if err := u.checkCurrent(ctx, p); err != nil {
		return err
	}
	// The running release answers: what earlier upgrades could not record
	// goes into its log first.
	current := u.Current
	if current == nil {
		current = u.Check
	}
	u.closeInterrupted(ctx, current)
	u.recordPending(ctx, current)
	if p.server {
		defer u.leaveWork(nil)
		if err := u.prepareDB(ctx); err != nil {
			return err
		}
	}
	rel, err := u.installRelease()
	if err != nil {
		return fmt.Errorf("install the release: %w (nothing was changed)", err)
	}
	u.step("release installed")
	dir, m, err := u.backup(ctx, p, rel)
	if err != nil {
		return fmt.Errorf("copy aside: %w (nothing was changed)", err)
	}
	u.step("backed up")
	// From here on the box changes: finish (or roll back) whatever happens
	// to the caller.
	work := context.WithoutCancel(ctx)
	if f, err := os.OpenFile(filepath.Join(dir, LogName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		defer f.Close()
		_, _ = f.Write(early.Bytes())
		u.Log = tee{log, f}
	}
	u.logf("release installed in %s", rel)
	u.logf("copied the current release (%s) aside to %s", orUnknown(u.from), dir)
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
	// m stays Open until its outcome is recorded below, or kept in
	// Unrecorded (record): a run killed before either is told as interrupted
	// by the next one, and one killed after its record but before the
	// manifest says so is told twice, never lost.
	// Only now: until the switch, the server writes, and a rollback must find
	// what it needs.
	if perr := u.prune(dir, m.AgentOnly); perr != nil {
		u.logf("warning: pruning old backups and releases: %v", perr)
	}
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
	if m.Open {
		m.Open = false
		if werr := writeManifest(dir, m); werr != nil {
			u.logf("warning: saving the outcome in %s: %v", dir, werr)
		}
	}
	if n := len(m.Warnings); m.Server == PartUpgraded {
		u.protectOldBackups(ctx, m)
		if len(m.Warnings) > n {
			if werr := writeManifest(dir, m); werr != nil {
				u.logf("warning: saving the outcome in %s: %v", dir, werr)
			}
		}
		u.sayPlainCopies()
	}
	return err
}

// record writes ev to the audit log through c. A failure is a warning: the
// upgrade's own log keeps the record, and so does m (Unrecorded) when it has
// a backup directory, for the next upgrade or rollback to record
// (recordPending).
func (u *Upgrader) record(ctx context.Context, c Checker, ev Event, m *manifest, dir string) {
	ev.Node, ev.From, ev.To, ev.Backup = u.Opts.Node, m.From, m.To, dir
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := c.Record(rctx, ev); err != nil {
		if dir == "" {
			u.logf("warning: could not record upgrade.%s in the audit log (%v); only this output keeps it", ev.Event, err)
			return
		}
		ev.At = u.Now().UTC()
		m.Unrecorded = append(m.Unrecorded, ev)
		m.Open = false // its end is kept now
		if _, serr := os.Stat(dir); errors.Is(serr, os.ErrNotExist) {
			// The copy aside is still being made: the manifest it writes
			// at its end keeps the record.
			u.logf("warning: could not record upgrade.%s in the audit log (%v); this upgrade's manifest keeps it for the next upgrade or rollback "+
				"once the copy aside is complete; if the copy fails, only this output keeps it", ev.Event, err)
			return
		}
		if werr := writeManifest(dir, m); werr != nil {
			u.logf("warning: could not record upgrade.%s in the audit log (%v), nor keep it for later (%v); %s keeps it", ev.Event, err, werr, LogName)
			return
		}
		u.logf("warning: could not record upgrade.%s in the audit log (%v); the next upgrade or rollback records it", ev.Event, err)
		return
	}
	u.logf("recorded upgrade.%s in the audit log", ev.Event)
}

// recordPending records, through c, the audit records that earlier upgrades
// and rollbacks could not (their manifests' Unrecorded), oldest backup first,
// each with when it happened and marked late (LateRecorder), and takes each
// off its manifest once recorded. It stops at the first that c does not
// take: the rest wait for the next time. A c that writes no audit log (no
// LateRecorder: the agent's self-upgrade) records and takes off nothing. A
// failure is a warning. A crash between a record and its manifest's write
// sends that record again next time: twice, never lost.
func (u *Upgrader) recordPending(ctx context.Context, c Checker) {
	lr, ok := c.(LateRecorder)
	if !ok {
		return
	}
	ents, err := os.ReadDir(u.Paths.Backups)
	if err != nil {
		return
	}
	for _, e := range ents { // by name: by time
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(u.Paths.Backups, e.Name())
		m, err := readManifest(dir)
		if err != nil || len(m.Unrecorded) == 0 {
			continue
		}
		for len(m.Unrecorded) > 0 {
			ev := m.Unrecorded[0]
			rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			err := lr.RecordLate(rctx, ev)
			cancel()
			if errors.Is(err, ErrRecordRefused) {
				// It never will be taken: it would hold back every record
				// after it. This output and the log keep it.
				u.logf("warning: the server refuses the record of upgrade.%s of the upgrade in %s (%v), so it is not recorded in the audit log: "+
					"from %s to %s, server %s, agent %s, error %q", ev.Event, dir, err, orUnknown(ev.From), orUnknown(ev.To),
					orUnknown(ev.Server), orUnknown(ev.Agent), ev.Error)
			} else if err != nil {
				u.logf("warning: the upgrade in %s still could not record upgrade.%s in the audit log (%v); the next upgrade or rollback tries again", dir, ev.Event, err)
				return
			}
			m.Unrecorded = m.Unrecorded[1:]
			if err := writeManifest(dir, m); err != nil {
				u.logf("warning: recorded upgrade.%s of the upgrade in %s, but could not say so in its manifest: %v", ev.Event, dir, err)
				return
			}
			u.logf("recorded upgrade.%s of the upgrade in %s in the audit log, which no server could take then", ev.Event, dir)
		}
	}
}

// openRunFile, in Paths.Backups, is there while a run that recorded its start
// makes its backup: a run killed then (during the copy of the database, say)
// leaves no backup, and the file says what to record of it.
const openRunFile = ".open-run.json"

// noteOpenRun writes openRunFile with ev, the record of the run's end should
// it be killed before its backup is whole.
func (u *Upgrader) noteOpenRun(ev Event) {
	b, err := json.Marshal(ev)
	if err == nil {
		err = writeAtomic(filepath.Join(u.Paths.Backups, openRunFile), b, 0o600)
	}
	if err != nil {
		u.logf("warning: could not note that this upgrade has begun (%v); if it is killed before its backup is whole, only %s says so", err, LogName)
	}
}

// closeOpenRun removes openRunFile: the run's end is now kept elsewhere.
func (u *Upgrader) closeOpenRun() {
	if err := os.Remove(filepath.Join(u.Paths.Backups, openRunFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		u.logf("warning: removing %s: %v", openRunFile, err)
	}
}

// closeInterrupted records, through c, the end of each run that recorded its
// start and never how it ended (the run was killed, or the box restarted):
// upgrade.failed as interrupted. One killed while it made its backup left
// openRunFile, recorded here and now (kept for the next time when c does
// not take it); one killed later left its backup's manifest Open, which gets
// the record in Unrecorded for recordPending. A c that writes no audit log
// (no LateRecorder: an agent's run) changes nothing; the box's upgrade lock
// keeps another run from being under way meanwhile. A manifest that can't be
// read or written is left as it is.
func (u *Upgrader) closeInterrupted(ctx context.Context, c Checker) {
	lr, ok := c.(LateRecorder)
	if !ok {
		return
	}
	if b, err := os.ReadFile(filepath.Join(u.Paths.Backups, openRunFile)); err == nil {
		var ev Event
		if json.Unmarshal(b, &ev) != nil {
			u.logf("warning: %s can't be read; an upgrade was interrupted while it made its backup, and that is not recorded in the audit log", openRunFile)
			u.closeOpenRun()
		} else {
			rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			err := lr.RecordLate(rctx, ev)
			cancel()
			switch {
			case err == nil:
				u.logf("an upgrade was interrupted while it made its backup; that is recorded in the audit log now")
				u.closeOpenRun()
			case errors.Is(err, ErrRecordRefused):
				u.logf("warning: the server refuses the record of an upgrade interrupted while it made its backup (%v): from %s to %s",
					err, orUnknown(ev.From), orUnknown(ev.To))
				u.closeOpenRun()
			default:
				u.logf("warning: an upgrade was interrupted while it made its backup, and that could not be recorded in the audit log (%v); the next upgrade or rollback tries again", err)
			}
		}
	}
	ents, err := os.ReadDir(u.Paths.Backups)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() || !backupDirRe.MatchString(e.Name()) {
			continue
		}
		dir := filepath.Join(u.Paths.Backups, e.Name())
		m, err := readManifest(dir)
		if err != nil || !m.Open {
			continue
		}
		m.Open = false
		m.Unrecorded = append(m.Unrecorded, Event{Event: EventFailed, Node: u.Opts.Node, From: m.From, To: m.To,
			Server: m.Server, Agent: m.Agent, Backup: dir, Error: interruptedError})
		if err := writeManifest(dir, m); err != nil {
			u.logf("warning: the upgrade in %s was interrupted, and that could not be noted for the audit log: %v", dir, err)
			continue
		}
		u.logf("the upgrade in %s was interrupted before it recorded how it ended; that is recorded in the audit log now", dir)
	}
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
	if err := regularFile(u.Paths.StateDB); err != nil {
		return fmt.Errorf("read the database's schema version: %w", err)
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
		return fmt.Errorf("refused: the running release fails its health check (%v); fix that first, nothing was changed%s", err, u.unfinished())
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

// unfinished is a hint for the refusal of a box that an earlier upgrade left
// halfway.
func (u *Upgrader) unfinished() string {
	rp, err := u.PlanRollback("", true, false)
	if err != nil {
		return ""
	}
	if m, err := readManifest(rp.Dir); err != nil || m.Server == PartUpgraded {
		return ""
	}
	return fmt.Sprintf(". The upgrade to %s before this one (%s) did not finish; `sudo sheerglassd rollback` goes back to the release before it", orUnknown(rp.To), rp.Dir)
}

// backup copies the units and binaries aside, and the database, encrypted, for
// an upgrade of the server; it notes which binaries are links to a release
// directory. The folder gets its name once it is whole, so one that has it can
// be rolled back to. Nothing is left after an error.
//
// The server runs meanwhile. swapServer copies the database again right before
// the switch if the server wrote since (freshenDB).
func (u *Upgrader) backup(ctx context.Context, p *plan, rel string) (_ string, _ *manifest, err error) {
	now := u.Now().UTC()
	if err := os.MkdirAll(u.Paths.Backups, 0o700); err != nil {
		return "", nil, err
	}
	final, dir, err := u.newBackupDir(now)
	if err != nil {
		return "", nil, backupDirError(err)
	}
	m := &manifest{Time: now, From: u.from, To: u.Opts.Version, Release: rel, Links: map[string]string{}, AgentOnly: !p.server,
		Server: PartUnchanged, Agent: PartUnchanged}
	// Recorded by the running release before the database is copied, so that a
	// rollback keeps it.
	rctx := context.WithoutCancel(ctx)
	// Its end is recorded by finish; until then the run is open, and a run
	// killed before that is told as interrupted by the next one: by the
	// open-run file while the backup is made, then by its manifest. The file
	// comes first: a run killed while its start is being recorded is told
	// too (an interruption without a start, at worst).
	if _, m.Open = u.Current.(LateRecorder); m.Open {
		u.noteOpenRun(Event{Event: EventFailed, Node: u.Opts.Node, From: m.From, To: m.To, Server: PartUnchanged, Agent: PartUnchanged,
			Error: interruptedError + " (while it made its backup, before it changed anything)", At: now})
		defer u.closeOpenRun()
	}
	u.record(rctx, u.Current, Event{Event: EventStarted, Server: plannedPart(p.server), Agent: plannedPart(p.agent)}, m, final)
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(dir))
			u.record(rctx, u.Current, Event{Event: EventFailed, Server: PartUnchanged, Agent: PartUnchanged, Error: err.Error()}, m, "")
		}
	}()
	for _, name := range units.Names {
		ok, err := copyIfExists(filepath.Join(u.Paths.UnitDir, name), filepath.Join(dir, name))
		if err != nil {
			return "", nil, err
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
				return "", nil, err
			}
			m.Links[name] = target
		}
		ok, err := copyIfExists(src, filepath.Join(dir, name))
		if err != nil {
			return "", nil, err
		}
		if ok {
			m.Bins = append(m.Bins, name)
		}
	}
	u.step("binaries copied")
	if p.server {
		if err := u.backupDB(ctx, dir, m); err != nil {
			return "", nil, err
		}
	}
	if err := writeManifest(dir, m); err != nil {
		return "", nil, err
	}
	u.step("manifest written")
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if err := os.Rename(dir, final); err != nil {
		return "", nil, err
	}
	return final, m, syncDir(u.Paths.Backups)
}

// newBackupDir makes the folder a backup is written in (dir, renamed to final
// when it is whole): named by now's second, and a number from 2 on when that
// second has a backup, whole or begun, already. The folder is made with
// exclusive create, so no two runs ever share one.
func (u *Upgrader) newBackupDir(now time.Time) (final, dir string, err error) {
	second := now.Format("20060102T150405Z")
	for n := 1; n <= 9999; n++ {
		name := second
		if n > 1 {
			name = fmt.Sprintf("%s-%04d", second, n)
		}
		final = filepath.Join(u.Paths.Backups, name)
		dir = filepath.Join(u.Paths.Backups, ".new-"+name)
		if _, err := os.Lstat(final); err == nil {
			continue
		}
		if err = os.Mkdir(dir, 0o700); errors.Is(err, os.ErrExist) {
			continue
		}
		return final, dir, err
	}
	return "", "", &os.PathError{Op: "mkdir", Path: filepath.Join(u.Paths.Backups, second), Err: os.ErrExist}
}

// backupDirError is err, why a backup directory was not made, with a hint
// only when one of that second is there already.
func backupDirError(err error) error {
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%w (is another upgrade running?)", err)
	}
	return err
}

// prune keeps the newest Keep backup directories (always keep, an
// agent-only backup when keepAgentOnly), then removes the release
// directories that neither a binary in Paths.Bin nor a remaining backup
// refers to. Agent-only backups and the others are counted apart, so the
// agent upgrading itself (as often as releases come) never prunes a
// backup the server could roll back to. A backup without a readable
// manifest counts with the others. A backup whose manifest holds records no
// server took yet (Unrecorded) is kept, and counts with none: removing it
// would lose them.
func (u *Upgrader) prune(keep string, keepAgentOnly bool) error {
	ents, err := os.ReadDir(u.Paths.Backups)
	if err != nil {
		return err
	}
	var agentDirs, otherDirs, held []string
	for _, e := range ents {
		p := filepath.Join(u.Paths.Backups, e.Name())
		if !e.IsDir() || !backupDirRe.MatchString(e.Name()) || p == keep {
			continue
		}
		m, err := readManifest(p)
		switch {
		case err == nil && len(m.Unrecorded) > 0:
			held = append(held, e.Name())
			u.logf("keeping %s whatever its age: it holds %d audit record(s) no server took yet, which the next upgrade or rollback records", p, len(m.Unrecorded))
		case err == nil && m.AgentOnly:
			agentDirs = append(agentDirs, e.Name())
		default:
			otherDirs = append(otherDirs, e.Name())
		}
	}
	trim := func(dirs []string, n int) ([]string, error) {
		sort.Strings(dirs)
		for len(dirs) > n {
			// Erased, not only unlinked: an older one holds the database
			// as plain text.
			if err := safefile.EraseAll(filepath.Join(u.Paths.Backups, dirs[0])); err != nil {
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
	return u.pruneReleases(append(append(append(agentDirs, otherDirs...), held...), filepath.Base(keep)))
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
	u.leaveWork(m)
	if err == nil {
		err = u.healthy(ctx)
	}
	if err == nil {
		m.Server = PartUpgraded
		u.checkScrubbed(ctx, m)
		u.logf("server: healthy (API answers, audit chain verified)")
		u.startUpdateUnits(ctx, p, m)
		return nil
	}
	u.say("server: %v; rolling back", err)
	rerr := u.rollbackServer(ctx, dir, m)
	var down *notStartedError
	if errors.As(rerr, &down) {
		// Every file of the previous release is back: that is a rollback,
		// whose server has not started yet (systemd goes on trying).
		m.Server = PartRolledBack
		return fmt.Errorf("server upgrade failed: %v; rolled back to the previous release from %s, but it hasn't started or answered its health check yet: %v; "+
			"systemd tries again: on the box, systemctl status %s and journalctl -u %s say why (a full disk, say: free space)",
			err, dir, down.err, units.Server, units.Server)
	}
	if rerr != nil {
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
	u.lastStart = u.readProgress()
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
	u.step("units written")
	link := func() error {
		defer u.step("linked")
		return linkBinary(filepath.Join(m.Release, ServerBin), filepath.Join(u.Paths.Bin, ServerBin))
	}
	// fresh takes the copy of the database again when the server wrote since.
	// The new release hasn't run, so after an error the database needs no
	// restoring.
	fresh := func() (bool, error) {
		again, err := u.freshenDB(ctx, dir, m)
		if err != nil {
			m.DB = false
			return false, fmt.Errorf("take the copy of the database again: %w", err)
		}
		return again, nil
	}
	if m.Socket && !p.changes(units.Socket) && !p.changes(units.PublicSocket) {
		// The socket holds the address: switch the binary, and restart while
		// requests wait in the socket's backlog. The server runs until then,
		// so its database is copied again for as long as it wrote meanwhile,
		// three times at most.
		for range 3 {
			if again, err := fresh(); err != nil {
				return err
			} else if !again {
				break
			}
		}
		u.closeWatch()
		if err := link(); err != nil {
			return err
		}
		if err := u.Systemd.Systemctl(ctx, "restart", units.Server); err != nil {
			return err
		}
		if m.DB {
			u.logf("server: a rollback loses at most what the old server wrote in the %s between the last look at its database and its restart",
				u.Now().Sub(u.checkedAt).Round(time.Millisecond))
		}
	} else {
		// A first move onto the socket, or a changed socket (new listen):
		// stop both, then start the new socket and server. Requests are
		// refused briefly.
		if err := u.Systemd.Systemctl(ctx, append([]string{"stop"}, u.serverStopSet(ctx)...)...); err != nil {
			return err
		}
		if _, err := fresh(); err != nil {
			return err
		}
		u.closeWatch()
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

// rollbackServer puts the previous server back. It touches no file unless
// the server and its socket are stopped, restores every file before asking
// systemd to reload, and starts the previous release last.
//
// The database is made ready beside the present one before anything stops, so
// that a backup that can't be opened stops nothing.
func (u *Upgrader) rollbackServer(ctx context.Context, dir string, m *manifest) error {
	next := ""
	if m.DB {
		var err error
		if next, err = u.openBackupDB(dir, m); err != nil {
			return fmt.Errorf("%w (nothing was stopped, and no file was restored)", err)
		}
		defer func() { os.Remove(next) }()
		u.step("backup opened")
	}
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
	// Before the files: a release that doesn't know a key bound to the TPM
	// gets master.key, and the database is made to open with that very key.
	if err := u.unbindForOlder(m); err != nil {
		return fmt.Errorf("%w (the server is stopped, and no file was restored)", err)
	}
	if m.DB {
		u.step("new server stopped")
		// A start of the new release removes such copies.
		if !fileExists(next) {
			var err error
			if next, err = u.openBackupDB(dir, m); err != nil {
				return fmt.Errorf("%w (the server is stopped, and no file was restored)", err)
			}
		}
		w, err := u.noteRollback(ctx, dir, next, m)
		if err != nil {
			return err
		}
		if err := u.replaceDB(ctx, next); err != nil {
			return err
		}
		if err := u.auditFilesBack(dir, m, w); err != nil {
			return fmt.Errorf("put the audit log's files back with the database: %w (run the rollback again)", err)
		}
		if m.Format != formatV2 {
			// The box's own key stays: openBackupDB made the database open with it.
			if !fileExists(u.Paths.MasterKey) {
				if _, err := copyIfExists(filepath.Join(dir, keyCopy), u.Paths.MasterKey); err != nil {
					return err
				}
				if err := chownLike(u.Paths.StateDB, u.Paths.MasterKey); err != nil {
					return err
				}
			}
		} else if !store.Encrypted(m.Schema) {
			u.logf("the database is as the previous release keeps it: it holds env values, old error texts and the like as plain text again")
		}
	}
	if err := u.restoreBinary(dir, m, ServerBin); err != nil {
		return err
	}
	u.step("binary back")
	if m.DB {
		if err := u.dropWALAside(); err != nil {
			return err
		}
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
	u.lastStart = u.readProgress() // what the release that failed left there
	if err := u.Systemd.Systemctl(ctx, "start", units.Server); err != nil {
		return &notStartedError{err}
	}
	c := u.Check
	if r, ok := c.(RollbackChecker); ok {
		c = r.AfterRollback()
	}
	if err := u.waitForServer(ctx, func() error { _, err := c.Server(ctx); return err }); err != nil {
		return &notStartedError{err}
	}
	return nil
}

// notStartedError is a rollback of the server that put every file of the
// previous release back, whose server then did not start or answer: no
// failed rollback (the release is back, and systemd goes on starting it),
// but no running server either.
type notStartedError struct{ err error }

func (e *notStartedError) Error() string {
	return "the previous server hasn't started or answered its health check: " + e.err.Error()
}
func (e *notStartedError) Unwrap() error { return e.err }

// startPending marks the part of a Rollback's error that says the server's
// release is back but hasn't started yet.
type startPending struct{ error }

func (e startPending) Unwrap() error { return e.error }

// ServerNotStarted reports whether err, a Rollback's, says that the
// server's release is back but the server hasn't started yet.
func ServerNotStarted(err error) bool {
	var p startPending
	return errors.As(err, &p)
}

// RollbackChecker is a Checker that checks the server a rollback started apart:
// the database of before the upgrade is back, so entries written since are gone
// by design, which is no failed rollback.
type RollbackChecker interface {
	AfterRollback() Checker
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
	if err := u.sleep(ctx, u.Opts.Settle); err != nil {
		return err
	}
	if !u.Systemd.IsActive(ctx, units.Agent) {
		return errors.New("the agent stopped running after it reported")
	}
	return nil
}

// RollbackPlan describes what Rollback would do.
// ErrNothingToRollBack is a box with no upgrade to roll back: none ran, or
// every one was rolled back.
var ErrNothingToRollBack = errors.New("nothing to roll back")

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
	if server {
		if err := u.refuseRollbackDuringRotation(); err != nil {
			return nil, err
		}
	}
	if dir == "" {
		ents, err := os.ReadDir(u.Paths.Backups)
		if errors.Is(err, fs.ErrNotExist) {
			// No upgrade ever ran here: it made the folder.
			return nil, fmt.Errorf("%w: no upgrade ran on this box, so %s holds no backup", ErrNothingToRollBack, u.Paths.Backups)
		}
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
			return nil, fmt.Errorf("%w: no backup in %s has an upgrade to roll back", ErrNothingToRollBack, u.Paths.Backups)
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
	u.outcome = Outcome{}
	if rp.Server {
		if err := u.refuseRollbackDuringRotation(); err != nil {
			return err
		}
	}
	ctx = context.WithoutCancel(ctx)
	if err := u.clean(); err != nil {
		u.logf("warning: removing what a stopped upgrade left: %v", err)
	}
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
		var down *notStartedError
		if err := u.rollbackServer(ctx, rp.Dir, m); errors.As(err, &down) {
			m.Server = PartRolledBack
			errs = append(errs, startPending{fmt.Errorf("server: the previous release is back, but it hasn't started or answered its health check yet: %v; "+
				"systemd tries again: on the box, systemctl status %s and journalctl -u %s say why", down.err, units.Server, units.Server)})
		} else if err != nil {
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
	// What earlier upgrades could not record goes first, this one's
	// included: the log keeps their order. m then holds what is still
	// pending, so that record keeps no record twice.
	u.recordPending(ctx, u.Check)
	if fresh, err := readManifest(rp.Dir); err == nil {
		m.Unrecorded = fresh.Unrecorded
	}
	u.record(ctx, u.Check, ev, m, rp.Dir)
	// What the rollback did to each part, also when it returns an error: a
	// server whose files are back but that hasn't started is rolled_back,
	// and its caller still records the rollback (skip list, status).
	u.outcome = Outcome{Backup: rp.Dir, Server: m.Server, Agent: m.Agent}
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
		if serr := u.sleep(ctx, u.Opts.Poll); serr != nil {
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
