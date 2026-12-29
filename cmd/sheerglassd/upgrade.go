package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/units"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

const (
	defaultAgentConfig = "/etc/sheerglass/agent.yaml"
	defaultBin         = "/usr/local/bin"
	defaultBackups     = "/root/sheerglass-backups"
	defaultReleases    = "/usr/local/lib/sheerglass/releases"
	// upgradeWorkDir is where an upgrade works on a copy of the database, in
	// memory.
	upgradeWorkDir = "/run/sheerglass-upgrade"
)

// runUpgrade upgrades this box to the release staged next to this binary
// (sheerglass upgrade stages it and runs this as root).
func runUpgrade(args []string, out io.Writer) error {
	// --request and --check are the update units' entry points; --request
	// must take its request before any flag or config can fail.
	for _, a := range args {
		switch a {
		case "--request", "-request":
			return runRequest(args, out)
		}
	}
	for _, a := range args {
		switch a {
		case "--check", "-check":
			return runCheck(args, out)
		}
	}
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.Bool("request", false, "(sheerglass-update.service) fetch, verify and install the release asked for in "+defaultRequestFile)
	fs.Bool("check", false, "(sheerglass-update-check.service) record the latest published release and the signed list of security fixes in "+updateStateDir+" ("+latestName+", "+securityName+")")
	statusFile := fs.String("status-file", "", "write the upgrade's progress and outcome to this file (set by --request)")
	cfgPath := fs.String("config", defaultConfig, "server config file")
	agentCfg := fs.String("agent-config", defaultAgentConfig, "agent config file (its node name is checked after the agent restarts)")
	tokPath := fs.String("owner-token-file", upgradeTokenFile(defaultBoxToken, defaultOwnerToken),
		"API token for the health checks and the audit records (default: "+defaultBoxToken+" when it exists, else "+defaultOwnerToken+")")
	stage := fs.String("stage", "", "directory holding the new sheerglassd and sheerglass-agent (default: this binary's directory)")
	serverOnly := fs.Bool("server-only", false, "upgrade only sheerglassd")
	agentOnly := fs.Bool("agent-only", false, "upgrade only the agent")
	backups := fs.String("backups", defaultBackups, "where the current release is copied aside")
	keep := fs.Int("keep", 5, "backup directories to keep")
	healthTimeout := fs.Duration("health-timeout", 60*time.Second, "how long the new server has to pass its health check")
	allowDowngrade := fs.Bool("allow-downgrade", false, "install a release older than the running one")
	maxPause := fs.Duration("max-pause", upgrade.DefaultMaxPause, "refuse an upgrade that makes the control plane pause longer than this for its database (apps keep running)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *serverOnly && *agentOnly {
		return errors.New("--server-only and --agent-only exclude each other")
	}
	if *maxPause <= 0 {
		return errors.New("--max-pause must be more than 0, like 5m")
	}
	// With --status-file (an upgrade --request handed over), the outcome
	// goes to status.json whatever happens, and the stage directory the
	// request path made is removed at the end.
	var rep *statusReporter
	if *statusFile != "" {
		rep = newStatusReporter(*statusFile, version)
	}
	var u *upgrade.Upgrader
	// Released at the very end: who finds the lock free may take the status
	// for the last word (upgrade.Outdated).
	unlock := func() {}
	defer func() { unlock() }()
	err := func() error {
		if runtime.GOOS != "linux" || os.Geteuid() != 0 {
			return errors.New("upgrade runs as root on the box (sudo sheerglassd upgrade)")
		}
		// A lost terminal must not kill the upgrade halfway: its output goes to
		// the log in the backup directory too.
		signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
		release, err := upgrade.Lock()
		if err != nil {
			return err
		}
		unlock = release
		if *stage == "" {
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			*stage = filepath.Dir(exe)
		}
		cfg, err := config.LoadServer(*cfgPath)
		if err != nil {
			return err
		}
		tok, err := os.ReadFile(*tokPath)
		if err != nil {
			return fmt.Errorf("API token: %w", err)
		}
		if rep != nil {
			rep.addSecret(strings.TrimSpace(string(tok)))
			if r, err := config.LoadRelease(config.DefaultReleaseFile); err == nil && r.TokenFile != "" {
				if t, err := readReleaseToken(r.TokenFile); err == nil {
					rep.addSecret(t)
				}
			}
		}
		u = newUpgrader(cfg, strings.TrimSpace(string(tok)), *backups, out)
		u.Opts = upgrade.Options{Stage: *stage, Server: !*agentOnly, Agent: !*serverOnly, Listen: cfg.Listen, PublicListen: usablePublicListen(cfg, out), Keep: *keep,
			Version: version, HealthTimeout: *healthTimeout, AllowDowngrade: *allowDowngrade, MaxPause: *maxPause}
		// The node name is the agent check's subject and the audit records'
		// target; only an agent upgrade needs it.
		if a, err := config.LoadAgent(*agentCfg); err == nil {
			u.Opts.Node = a.NodeName
		} else if u.Opts.Agent {
			return fmt.Errorf("agent config: %w (use --server-only on a box without the agent)", err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		fmt.Fprintf(out, "sheerglassd upgrade: to %s from %s\n", version, *stage)
		if rep != nil {
			rep.start()
			u.Progress = rep.progress
		}
		return u.Run(ctx)
	}()
	if rep != nil {
		var o upgrade.Outcome
		if u != nil {
			o = u.Outcome()
		}
		rep.finish(o, err)
	}
	if isStageDir(*stage) {
		if rerr := os.RemoveAll(*stage); rerr != nil {
			fmt.Fprintf(out, "sheerglassd upgrade: removing the stage %s: %v\n", *stage, rerr)
		}
	}
	return err
}

// newUpgrader is the Upgrader for this box's config, checking and
// recording through the API with token (the box token, or an older box's
// owner token).
func newUpgrader(cfg *config.Server, token, backups string, out io.Writer) *upgrade.Upgrader {
	before := &auditBefore{out: out}
	u := &upgrade.Upgrader{
		Paths: upgrade.Paths{
			Bin: defaultBin, Releases: defaultReleases, UnitDir: units.Dir,
			StateDB:   filepath.Join(cfg.StateDir, stateDB),
			MasterKey: filepath.Join(cfg.StateDir, masterKeyFile),
			Backups:   backups,
			// Every upgrade writes release.yaml when the box has none.
			ReleaseConfig:   config.DefaultReleaseFile,
			WorkMount:       upgradeWorkDir,
			OldBackupsNote:  filepath.Join(updateStateDir, upgrade.OldBackupsNoteName),
			RecoveryKeyNote: filepath.Join(updateStateDir, upgrade.RecoveryKeyNoteName),
			WentBackCopy:    filepath.Join(updateStateDir, audit.WentBackFile),
		},
		Systemd:   upgrade.Systemctl{},
		Check:     apiCheck{c: localAPIClient(cfg.StateDir, cfg.Listen, token), before: before},
		Opts:      upgrade.Options{Listen: cfg.Listen, PublicListen: usablePublicListen(cfg, out)},
		Log:       out,
		DBOptions: dbOptions, SetTempDir: store.SetTempDir,
	}
	// The running server listens where its socket says, which differs from
	// listen until a changed listen has been upgraded onto the socket.
	if b, err := os.ReadFile(filepath.Join(units.Dir, units.Socket)); err == nil {
		if cur := units.ListenStream(string(b)); cur != "" && cur != cfg.Listen {
			u.Current = apiCheck{c: localAPIClient(cfg.StateDir, cur, token), before: before}
		}
	}
	return u
}

// runRollback puts back the release an earlier upgrade replaced, from its
// backup directory, database included: for when an upgrade's own rollback
// failed, or a release that passed its checks turns out bad.
func runRollback(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	tokPath := fs.String("owner-token-file", upgradeTokenFile(defaultBoxToken, defaultOwnerToken),
		"API token for the health check and the audit record (default: "+defaultBoxToken+" when it exists, else "+defaultOwnerToken+")")
	backups := fs.String("backups", defaultBackups, "where upgrades copy the current release aside")
	backup := fs.String("backup", "", "the backup directory to roll back to (default: the newest upgrade with something to roll back)")
	yes := fs.Bool("yes", false, "roll back (without it, only say what would be done)")
	serverOnly := fs.Bool("server-only", false, "roll back only sheerglassd (and its database)")
	agentOnly := fs.Bool("agent-only", false, "roll back only the agent")
	acceptOpen := fs.Bool("accept-open", false, "roll back even when that serves to everybody what a list closes now (or when that can't be told); the services are named first")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("rollback runs as root on the box (sudo sheerglassd rollback)")
	}
	signal.Ignore(syscall.SIGHUP, syscall.SIGPIPE)
	unlock, err := upgrade.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		return err
	}
	tok, err := os.ReadFile(*tokPath)
	if err != nil {
		return fmt.Errorf("API token: %w", err)
	}
	u := newUpgrader(cfg, strings.TrimSpace(string(tok)), *backups, out)
	if *serverOnly && *agentOnly {
		return errors.New("--server-only and --agent-only exclude each other")
	}
	rp, err := u.PlanRollback(*backup, *serverOnly, *agentOnly)
	if err != nil {
		return err
	}
	var parts []string
	if rp.Server {
		if rp.Time.IsZero() {
			parts = append(parts, "the server")
		} else {
			parts = append(parts, "the server (and its database)")
		}
	}
	if rp.Agent {
		parts = append(parts, "the agent")
	}
	fmt.Fprintf(out, "rollback: %s, from %s back to %s, using %s.\n", strings.Join(parts, " and "),
		orUnknown(rp.To), orUnknown(rp.From), rp.Dir)
	if !rp.Time.IsZero() {
		fmt.Fprintf(out, "The database goes back to its state at %s: anything done since is lost.\n", rp.Time.Local().Format(time.RFC1123))
	}
	opensErr := rollbackOpensCheck(out, rp, *acceptOpen, rollbackOpens(u, rp))
	if !*yes {
		if opensErr != nil {
			// An error, so that sheerglass rollback asks no question it
			// would refuse after. A stop by hand said so already.
			if !errors.Is(opensErr, upgrade.ErrRollbackStopped) {
				fmt.Fprintln(out, "Nothing was changed.")
			}
			return opensErr
		}
		fmt.Fprintln(out, "Nothing was changed; run again with --yes to roll back.")
		return nil
	}
	if opensErr != nil {
		return opensErr
	}
	err = u.Rollback(context.Background(), rp)
	if o := u.Outcome(); rollbackRecorded(rp, o, err) {
		recordRollback(out, updateStateDir, rp.To, rp.From, rollbackMessage(rp, o, err, upgrade.ServerNotStarted(err)))
	}
	return err
}

// rollbackMessage is the update status's message after a rollback of rp
// that returned err with outcome o, one rollbackRecorded records, where
// notStarted says the server's release is back but it hasn't started yet:
// what it left undone, both parts when both, so that a partial rollback
// does not read as a clean one.
func rollbackMessage(rp *upgrade.RollbackPlan, o upgrade.Outcome, err error, notStarted bool) string {
	const done = "rolled back by sheerglassd rollback"
	agentFailed := rp.Agent && o.Agent != upgrade.PartRolledBack
	switch {
	case err == nil:
		return done
	case agentFailed && notStarted:
		return "the server was rolled back by sheerglassd rollback but hasn't started yet, and the agent's rollback failed: see that command's output"
	case agentFailed:
		return "the server was rolled back by sheerglassd rollback, but the agent's rollback failed: see that command's output"
	}
	return done + "; the server hasn't started yet"
}

// rollbackRecorded reports whether a rollback of rp that returned err with
// outcome o is written to the skip list and the update status: when it
// succeeded, and when it put the server's release back but that server
// hasn't started yet (systemd goes on starting it; the automatic update
// must not install the release rolled back from meanwhile).
func rollbackRecorded(rp *upgrade.RollbackPlan, o upgrade.Outcome, err error) bool {
	return err == nil || rp.Server && o.Server == upgrade.PartRolledBack
}

func orUnknown(v string) string {
	if v == "" {
		return "an unknown version"
	}
	return v
}

// runInstallUnits writes the systemd units (the server's socket from
// listen, the server's and the agent's services, the update units) and
// reloads systemd. It enables nothing: docs/install.md says when.
func runInstallUnits(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("install-units", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	dir := fs.String("dir", units.Dir, "where to write the units")
	edge := fs.String("edge-subnet", config.DefaultEdgeSubnet, "the ingress.edge_subnet setting, to check public_listen against")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.PublicListen != "" {
		if err := api.CheckPublicListen(cfg.PublicListen, *edge); err != nil {
			return fmt.Errorf("%w (checked against ingress.edge_subnet %s; pass --edge-subnet if you changed it)", err, *edge)
		}
		if w := edgeListenWarning(cfg.PublicListen, *edge); w != "" {
			fmt.Fprintf(out, "warning: %s; the control plane routes the public entry only to sg-edge's gateway\n", w)
		}
	}
	all, err := units.All(cfg.Listen, cfg.PublicListen)
	if err != nil {
		return err
	}
	// No public_listen: remove a public socket an earlier setting left, or
	// it would keep holding the gateway address.
	pub := filepath.Join(*dir, units.PublicSocket)
	if _, err := os.Stat(pub); cfg.PublicListen == "" && err == nil {
		if *dir == units.Dir {
			// Disable and stop it while its file exists, or its symlink dangles.
			if err := (upgrade.Systemctl{}).Systemctl(context.Background(), "disable", "--now", units.PublicSocket); err != nil {
				// Keep the file: deleting it under a socket that is still
				// listening would leave it running with no unit.
				return fmt.Errorf("disable %s: %w (left in place; fix and run install-units again)", units.PublicSocket, err)
			}
		}
		if err := os.Remove(pub); err != nil {
			return err
		}
		fmt.Fprintf(out, "removed %s (public_listen is not set)\n", pub)
	}
	for _, u := range all {
		p := filepath.Join(*dir, u.Name)
		if err := upgrade.WriteAtomic(p, []byte(u.Content), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote %s\n", p)
	}
	if *dir != units.Dir {
		return nil
	}
	if err := (upgrade.Systemctl{}).Systemctl(context.Background(), "daemon-reload"); err != nil {
		return err
	}
	fmt.Fprintln(out, "systemd reloaded; start them as docs/install.md says (steps 7 and 8)")
	return nil
}

// runReleaseConfig writes release.yaml with the defaults (the repository,
// the API and the root keys built into this binary) unless the file is
// already there: changing root keys is the owner's deliberate step.
func runReleaseConfig(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("release-config", flag.ContinueOnError)
	path := fs.String("path", config.DefaultReleaseFile, "where to write release.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("release-config: unexpected argument %q", fs.Arg(0))
	}
	wrote, err := upgrade.EnsureReleaseConfig(*path)
	if err != nil {
		return fmt.Errorf("release-config: %w", err)
	}
	if wrote {
		fmt.Fprintf(out, "wrote %s\n", *path)
	} else {
		fmt.Fprintf(out, "%s exists; left as it is\n", *path)
	}
	return nil
}

// apiCheck checks the release through its own API, with the box token
// (or an older box's owner token).
//
// The audit log is compared with what the first call found, before anything
// changed: a log that did not check out then stops no upgrade and no rollback.
type apiCheck struct {
	c      *api.Client
	before *auditBefore // shared by the checks of one run
	// rollback: this is the rollback's own check, after the database of before
	// the upgrade was put back.
	rollback bool
}

// AfterRollback is the check of the server that a rollback started
// (upgrade.RollbackChecker).
func (a apiCheck) AfterRollback() upgrade.Checker {
	a.rollback = true
	return a
}

// auditBefore is what the first check of the audit log found.
type auditBefore struct {
	looked, intact bool
	told           bool // that it doesn't check out now was said
	out            io.Writer
}

// judge fails only the upgrade's check, when the log was intact at the first
// call and is broken now. Nothing about the signing key, its heads file or its
// periods makes a log broken by itself (that is the per-log state's "unknown"),
// and a check that can't be made decides nothing either: both are for the
// server's own alert, and said here.
//
// The rollback's own check never fails on what it finds: the database of
// before the upgrade is back, so entries that a newer heads file names are gone
// by design, and the key may be a period ahead of it. A rollback that is
// called failed would only be run again, onto the same database. What is found
// is said, and the server's alert raises it.
func (b *auditBefore) judge(v *api.AuditVerifyResponse, err error, rollback bool) error {
	if !b.looked {
		b.looked, b.intact = true, err == nil && v.Verified
		if !b.intact {
			fmt.Fprintln(b.out, "note: the audit log does not check out; that doesn't stop this. `sheerglass audit verify` shows more")
		}
		return nil
	}
	if !b.intact {
		return nil
	}
	switch {
	case err != nil:
		return err
	case !rollback && (v.State == "broken" || v.State == "" && !v.Verified): // "": a release before the signatures
		return fmt.Errorf("the audit log was intact before and no longer is (first bad entry #%d: %s)", v.FirstBad, cmp.Or(v.Reason, "it does not fit its hash"))
	case !v.Verified && !b.told:
		b.told = true
		fmt.Fprintf(b.out, "note: the audit log was intact before and doesn't check out now (%s, from entry #%d); that doesn't stop this. "+
			"The server's alert and `sheerglass platform audit verify` say more\n", cmp.Or(v.Reason, cmp.Or(v.State, "broken")), v.FirstBad)
	}
	return nil
}

func (a apiCheck) Server(ctx context.Context) (string, error) {
	ictx, cancel := context.WithTimeout(ctx, 10*time.Second)
	info, err := a.c.Info(ictx)
	cancel()
	if err != nil {
		return "", err
	}
	// Verifying walks the whole chain: give it its own, longer budget.
	vctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	v, err := a.c.VerifyAudit(vctx)
	if err := a.before.judge(v, err, a.rollback); err != nil {
		return "", err
	}
	return info.Version, nil
}

func (a apiCheck) Record(ctx context.Context, ev upgrade.Event) error {
	return a.c.RecordUpgrade(ctx, upgradeRecord(ev))
}

func upgradeRecord(ev upgrade.Event) api.UpgradeRecord {
	return api.UpgradeRecord{Event: ev.Event, Node: ev.Node, From: ev.From, To: ev.To,
		Server: ev.Server, Agent: ev.Agent, Backup: ev.Backup, Error: ev.Error}
}

// RecordLate records ev, which no server took when it happened, marked
// late with when it happened. A server before v0.20.0 refuses those keys
// (400): it is then sent the note at the start of the error text.
func (a apiCheck) RecordLate(ctx context.Context, ev upgrade.Event) error {
	rec := upgradeRecord(ev)
	rec.RecordedLate, rec.HappenedAt = true, ev.At.UTC()
	err := a.c.RecordUpgrade(ctx, rec)
	var ae *api.Error
	if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest {
		return err
	}
	rec = upgradeRecord(ev)
	note := audit.UpgradeLateNote
	if !ev.At.IsZero() {
		note += "; it happened at " + ev.At.UTC().Format(time.RFC3339)
	}
	if rec.Error != "" {
		note += ": " + rec.Error
	}
	rec.Error = note
	err = a.c.RecordUpgrade(ctx, rec)
	if errors.As(err, &ae) && ae.Status == http.StatusBadRequest {
		// Refused in both forms: no server will ever take it.
		return fmt.Errorf("%w: %w", upgrade.ErrRecordRefused, err)
	}
	return err
}

func (a apiCheck) NodeSeenSince(ctx context.Context, node string, t time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := a.c.Status(ctx)
	if err != nil {
		return err
	}
	for _, n := range st.Nodes {
		if n.Name == node {
			if n.LastSeen.After(t) {
				return nil
			}
			return fmt.Errorf("last seen %s", n.LastSeen.Format(time.RFC3339))
		}
	}
	return fmt.Errorf("no node named %s", node)
}

// runVersion prints the build's version.
func runVersion(out io.Writer) error {
	_, err := fmt.Fprintln(out, version)
	return err
}

// recordRollback writes status.json and the skip list after a successful
// rollback, so the automatic updater does not install the release again.
// It does nothing without the update state directory (never created here);
// a failure to write, or an unknown version, is a warning.
func recordRollback(out io.Writer, dir, from, to, message string) {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return
	}
	if !release.ValidVersion(from) {
		fmt.Fprintln(out, "warning: the version rolled back from is unknown, so the update status and the skip list "+
			"were not written; automatic updates may install it again (turn updates.auto_patch off to prevent that)")
		return
	}
	now := time.Now().UTC()
	lost, err := upgrade.AddSkipped(filepath.Join(dir, skippedName), from, upgrade.SkipManualRollback, now)
	if lost != nil {
		fmt.Fprintf(out, "warning: the skip list was unreadable and replaced; earlier skipped versions are lost: %v\n", lost)
	}
	if err != nil {
		fmt.Fprintf(out, "warning: could not record the rollback in the skip list: %v\n", err)
	}
	err = upgrade.WriteStatus(filepath.Join(dir, statusName), upgrade.Status{State: upgrade.StateRolledBack,
		From: from, To: to, Message: message, At: now})
	if err != nil {
		fmt.Fprintf(out, "warning: could not record the rollback in the update status: %v\n", err)
	}
}

// usablePublicListen is cfg's public_listen for an upgrade or rollback, or
// "" with a warning when it could not be a public socket: a bad public_listen
// must not stop the owner upgrading or rolling back (serve ignores it the
// same way, and install-units refuses it).
func usablePublicListen(cfg *config.Server, out io.Writer) string {
	if cfg.PublicListen == "" {
		return ""
	}
	if _, err := units.PublicSocketUnit(cfg.PublicListen); err != nil {
		fmt.Fprintf(out, "warning: ignoring public_listen: %v\n", err)
		return ""
	}
	// Checked against the default edge subnet only: the setting is not read
	// here, so a changed one goes unchecked (install-units takes it).
	if w := edgeListenWarning(cfg.PublicListen, config.DefaultEdgeSubnet); w != "" {
		fmt.Fprintf(out, "warning: %s; the control plane routes the public entry only to sg-edge's gateway\n", w)
	}
	return cfg.PublicListen
}

// localAddrs is this host's interface addresses (tests replace it).
var localAddrs = api.InterfaceAddrs

// edgeListenWarning is a warning when sg-edge exists on this host (its
// gateway is the host's address in edgeSubnet) and public_listen is not
// that address, "" otherwise: before sg-edge exists the socket still binds
// the address at boot (FreeBind), so that is no problem yet. The control
// plane routes the public entry only to the gateway the agent reports.
func edgeListenWarning(listen, edgeSubnet string) string {
	as, err := localAddrs()
	if err != nil {
		return ""
	}
	return api.PublicListenNotGatewayHere(listen, edgeSubnet, as)
}
