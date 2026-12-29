// Command sheerglassd is the SheerGlass control plane: it holds desired state
// and serves the API on a private address you choose (such as your Tailscale IP).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/docs"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/masterkey"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/nodump"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/startup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/ui"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

const usage = `usage: sheerglassd <subcommand> [flags]

subcommands:
  init                         create the state database, master key, the owner's invite, the box
                               token and a join token
  claim-owner --name ACCOUNT   on a box with an owner token: create the operator account that owns
                               the default organisation and link the owner token to it
  box-token                    mint the upgrade path's API token into /etc/sheerglass/box.token, as root
  revoke-legacy-tokens         delete the owner tokens, once box.token works
  join-token [--replace NODE]  mint a single-use join token for sheerglass-agent join;
                               --replace lets it re-register the existing node NODE
  serve                        serve the API and the web UI on the configured private address (such as your Tailscale IP)
  tls fingerprint|rotate [--stage|--activate]
                               print the private listener's server key pin; or make a new
                               certificate and key (--stage: print its pin, serve it only after
                               --activate) and print the old and new pins
  install-units                write the systemd units (the server's socket from listen, the update
                               units) and reload systemd
  release-config [--path FILE] write release.yaml (repo, API, this build's root keys) if it is absent
  upgrade [--server-only|--agent-only]
                               upgrade this box to the release staged next to this binary, as root;
                               run by ` + "`sheerglass upgrade`" + ` from the laptop
  upgrade --request            fetch, verify and install the release asked for in
                               /var/lib/sheerglassd/upgrade-request.json, as root; run by
                               sheerglass-update.service
  upgrade --check              record the latest published release and the signed list of
                               security fixes in /var/lib/sheerglass-update; run by
                               sheerglass-update-check.service
  rollback [--backup DIR] [--accept-open] [--yes]
                               put back the release an upgrade replaced, database included, as root
  restore --repo REPO [--snapshot ID] [--repo-password-file FILE]
                               on a new box where init never ran: restore the state database from
                               its off-box backup, with the recovery key read on stdin
  check-recovery-key           check the recovery key, read on stdin, against the master key; then
                               encrypt the older upgrade backups and remove their copies of the key
  decrypt-backup FOLDER --out FILE [--recovery-key-stdin]
                               write the encrypted database of an upgrade's backup to a file
  bind-key [--undo]            as root, by choice: bind the master key to this machine's TPM (systemd 250
                               or newer with the tpm2-tss libraries, the recovery key typed in); --undo
                               writes master.key back from the recovery key
  rotate-keys [--master [--keep-old-recovery]]
                               encrypt every value again with new data keys, as the server's user or
                               root, while the server runs; --master (as root): a new master key and
                               recovery key, which you type back before anything uses it, and new
                               data keys and hash key; the next state backup takes the old recovery
                               key off the state repository unless --keep-old-recovery
  scrub                        remove the plain text of before v0.20.0 from the state database, when
                               the server gave it up; as the server's user (root with a key bound to
                               the TPM), with the server stopped
  clear-setting [KEY]          put back to its default a setting of the default organisation that can't
                               be opened and keeps the server from starting; as the server's user, with
                               the server stopped (as root with a key bound to the TPM); without KEY, name those
  audit-accept [--reason TEXT] show what is wrong with the audit logs and their signing key; with a
                               reason, accept it and sign with a new key from then on
  audit-check --state-dir DIR [--log-id ID] [--head FILE]
                               check the audit logs of a stopped server's state folder, or of a copy of
                               it on another machine, with its master key; reads only, migrates nothing
  version                      print the build's version
`

const (
	defaultConfig     = "/etc/sheerglass/sheerglassd.yaml"
	defaultOwnerToken = "/etc/sheerglass/owner.token"
	stateDB           = "state.db"
	masterKeyFile     = "master.key"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	// Before anything reads a key: no core dump, nothing in /proc for another
	// process of this user. A failure is said, and stops nothing.
	if allowed, err := nodump.Set(); err != nil {
		fmt.Fprintf(os.Stderr, "sheerglassd: warning: core dumps could not be turned off: %v\n", err)
	} else if allowed {
		fmt.Fprintf(os.Stderr, "sheerglassd: warning: core dumps are allowed (%s=1): a dump would hold the master key\n", nodump.AllowEnv)
	}
	if os.Geteuid() == 0 {
		// A killed upgrade's plain copy of the database goes now, not only at
		// the next upgrade.
		removed, err := upgrade.RemoveLeftoverWork(upgrade.LockFile, defaultBackups, upgradeWorkDir)
		for _, p := range removed {
			fmt.Fprintf(os.Stderr, "sheerglassd: removed %s, which an upgrade or rollback that was stopped had left\n", p)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "sheerglassd: warning: removing what a stopped upgrade left: %v\n", err)
		}
	}
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "sheerglassd: %v\n", err)
		os.Exit(1)
	}
}

// run runs the subcommand args names. A refused newer database
// (store.NewerDatabaseError) also names this program's version, which the
// store does not know.
func run(args []string, out io.Writer) error {
	err := runCommand(args, out)
	var newer *store.NewerDatabaseError
	if errors.As(err, &newer) {
		return fmt.Errorf("%w (this program is sheerglassd %s)", err, version)
	}
	return err
}

func runCommand(args []string, out io.Writer) error {
	if len(args) < 1 {
		return errors.New("no subcommand\n" + usage)
	}
	switch args[0] {
	case "init":
		return runInit(args[1:], out)
	case "join-token":
		return runJoinToken(args[1:], out)
	case "claim-owner":
		return runClaimOwner(args[1:], out)
	case "box-token":
		return runBoxToken(args[1:], out)
	case "revoke-legacy-tokens":
		return runRevokeLegacyTokens(args[1:], out)
	case "serve":
		return runServe(args[1:])
	case "tls":
		return runTLS(args[1:], out)
	case "install-units":
		return runInstallUnits(args[1:], out)
	case "release-config":
		return runReleaseConfig(args[1:], out)
	case "upgrade":
		return runUpgrade(args[1:], out)
	case "rollback":
		return runRollback(args[1:], out)
	case "restore":
		return runRestore(args[1:], out)
	case "check-recovery-key":
		return runCheckRecoveryKey(args[1:], out)
	case "decrypt-backup":
		return runDecryptBackup(args[1:], out)
	case "bind-key":
		return runBindKey(args[1:], out)
	case "rotate-keys":
		return runRotateKeys(args[1:], out)
	case "audit-accept":
		return runAuditAccept(args[1:], out)
	case "audit-check":
		return runAuditCheck(args[1:], out)
	case "scrub":
		return runScrub(args[1:], out)
	case "clear-setting":
		return runClearSetting(args[1:], out)
	case "version", "--version":
		return runVersion(out)
	default:
		return fmt.Errorf("unknown subcommand %q\n%s", args[0], usage)
	}
}

// initMasterKey is secrets.InitMasterKey; tests replace it.
var initMasterKey = secrets.InitMasterKey

func runInit(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	invitePath := fs.String("invite-file", defaultInvite, "where to write the owner's invite")
	boxPath := fs.String("box-token-file", defaultBoxToken, "where to write the box token (the upgrade path's)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("init: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.StateDir == "" {
		return errors.New("server config: state_dir is required")
	}
	dbPath := filepath.Join(cfg.StateDir, stateDB)
	keyPath := filepath.Join(cfg.StateDir, masterKeyFile)
	dbFiles := []string{dbPath, dbPath + "-wal", dbPath + "-shm"}
	auditKeys := []string{filepath.Join(cfg.StateDir, audit.KeyFile), filepath.Join(cfg.StateDir, audit.NextKeyFile), filepath.Join(cfg.StateDir, audit.HeadsFile), filepath.Join(cfg.StateDir, audit.NextHeadsFile)}
	found, err := existing(slices.Concat(dbFiles, []string{keyPath, *invitePath, *boxPath}, auditKeys)...)
	if err != nil {
		return err
	}
	if len(found) > 0 {
		return fmt.Errorf("%s already exists, so this box is initialised; nothing was changed. If SheerGlass ever ran here, keep every file: "+
			"the master key and the recovery key are all that open its secrets and backups. Only after an init that was cut off "+
			"(a crash, a power cut) on a new box, remove %s and run init again", found[0], strings.Join(found, ", "))
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	// The key first: there is never a database whose key isn't on disk.
	recovery, err := initMasterKey(keyPath)
	if err != nil {
		return err
	}
	// A failed init takes back what it made, which holds nothing yet, and
	// nothing else. The key goes last, and only once the database is gone.
	var made []string
	done := false
	defer func() {
		if done {
			return
		}
		for _, p := range made {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return
			}
		}
		os.Remove(keyPath)
	}()
	master, err := loadMaster(cfg.StateDir)
	if err != nil {
		return err
	}
	// The database is this init's from here on: a restore that made one since
	// the check above keeps it.
	made, err = claimDatabase(dbFiles)
	if err != nil {
		return err
	}
	st, err := store.Open(dbPath, dbOptions(master))
	if err != nil {
		return err
	}
	defer st.Close()
	log, ctx := newLog(st, cfg.StateDir, master), context.Background()
	// A new database holds no plain text of before v0.20.0: its scrub is done
	// here, on a file of a few pages, and the first start (an update's, by
	// updateStart, as no start wrote progress yet) has none to do.
	if err := st.Scrub(ctx, true, nil); err != nil {
		return err
	}
	// There was none when init began, so any from here on is its own.
	made = append(made, auditKeys...)
	if err := log.Start(ctx); err != nil {
		return err
	}
	invite, err := api.CreateInitInvite(ctx, st, log, cfg.OrgDefault)
	if err != nil {
		return err
	}
	if err := writeSecretFile(*invitePath, invite+"\n"); err != nil {
		return err
	}
	made = append(made, *invitePath)
	if err := api.CreateBoxToken(ctx, st, log, cfg.OrgDefault, func(tok string) error {
		if err := writeSecretFile(*boxPath, tok+"\n"); err != nil {
			return err
		}
		made = append(made, *boxPath)
		return nil
	}); err != nil {
		return err
	}
	if err := turnPatchesOn(ctx, st, log, cfg); err != nil {
		return err
	}
	join, err := api.CreateJoinToken(ctx, st, log, cfg.OrgDefault, "sheerglass", tokenPin(cfg))
	if err != nil {
		return err
	}
	// The recovery key is shown only here: a box whose owner can't have seen
	// it isn't initialised.
	_, err = fmt.Fprintf(out, `SheerGlass initialised in %s.

Recovery key (shown once; store it OUTSIDE this box, e.g. in a password manager.
It is the only way to decrypt the state database and backups if this machine is lost):

    %s

The secrets, env values, specs, settings and audit details in the state
database (%s) are encrypted with the master key beside it,
so whoever has both can read them. Keep both
mode 0600, readable only by the sheerglass user (chown -R sheerglass:sheerglass
and chmod -R go= the state directory now), and back the database up only to
restic repositories, which encrypt.

Your invite (also written to %s, mode 0600; single use, valid for %d hours).
It makes your account an operator and the owner of organisation %s. Once the
server runs, accept it from your laptop with `+"`sheerglass accept-invite <code>`"+`:

    %s

The box token, which sheerglassd upgrade and rollback use, was written to %s
(mode 0600). It is never shown.

Join token (%s; give it to the agent with `+"`sheerglass-agent join`"+`):

    %s

This server installs patch releases, which only fix things, by itself. To turn
that off, once you are signed in: `+"`sheerglass settings set updates.auto_patch=false`"+`
`, cfg.StateDir, recovery, dbPath, *invitePath, int(api.InviteTTL.Hours()), cfg.OrgDefault, invite, *boxPath,
		api.JoinTokenValidity, join)
	done = err == nil
	return err
}

// existing is those of paths where something is. A link to nothing is
// something too.
func existing(paths ...string) ([]string, error) {
	var found []string
	for _, p := range paths {
		if _, err := os.Lstat(p); err == nil {
			found = append(found, p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return found, nil
}

// dbOptions opens this box's database with master. Every command uses it, so
// that whichever migrates also rewrites the texts from before v0.18.0.
func dbOptions(master []byte) store.Options {
	return store.Options{Master: master, OldText: api.OldText}
}

// claimDatabase makes the first of files, the database, which must not exist,
// and returns the files that are now the caller's to remove, also with an
// error. The rest, its WAL files, belong to whoever made the database, unless
// they were there before it.
func claimDatabase(files []string) ([]string, error) {
	f, err := os.OpenFile(files[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return files[:1], err
	}
	return ownedFiles(files)
}

// ownedFiles is claimDatabase for a database the caller has just made.
func ownedFiles(files []string) ([]string, error) {
	found, err := existing(files[1:]...)
	if err == nil && len(found) > 0 {
		err = fmt.Errorf("%s already exists, left by another database", found[0])
	}
	if err != nil {
		return files[:1:1], err
	}
	return slices.Clone(files), nil
}

// turnPatchesOn stores updates.auto_patch as on, audited as every save of a
// setting. Only init does this. The setting's default stays off, so a server
// set up before this, or restored from a backup, keeps what it has.
func turnPatchesOn(ctx context.Context, st *store.Store, log *audit.Log, cfg *config.Server) error {
	_, _, err := settings.NewStore(secrets.New(log), log).Commit(ctx, "sheerglass",
		systemSettings(st, cfg.OrgDefault), map[string]json.RawMessage{"updates.auto_patch": json.RawMessage("true")})
	return err
}

// runJoinToken mints a join token over the state in the config's state_dir
// and prints it once. Run it as the user sheerglassd runs as, so files the
// database creates keep that owner. It never migrates the database.
func runJoinToken(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("join-token", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	replace := fs.String("replace", "", "let the token re-register this existing node name (its old node token stops working)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("join-token: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	cfg, st, log, err := openState(*cfgPath)
	if err != nil {
		return fmt.Errorf("join-token: %w", err)
	}
	defer st.Close()
	ctx := context.Background()
	var tok string
	if *replace == "" {
		tok, err = api.CreateJoinToken(ctx, st, log, cfg.OrgDefault, "sheerglass", tokenPin(cfg))
	} else {
		tok, err = api.CreateReplaceJoinToken(ctx, st, log, cfg.OrgDefault, *replace, "sheerglass", tokenPin(cfg))
	}
	if err != nil {
		return err
	}
	what := "registers a new node name"
	if *replace != "" {
		what = fmt.Sprintf("re-registers node %s; its old node token stops working", *replace)
	}
	if staged, ok := api.StagedPin(cfg.StateDir); ok {
		fmt.Fprintf(out, "A certificate rotation is staged (pin %s): this token carries only the current pin. "+
			"An agent that joins with it needs the staged pin added (`sheerglass-agent pins add`) before the rotation is activated.\n", staged)
	}
	if p, _ := api.ParseJoinToken(tok); p != "" {
		fmt.Fprintf(out, "The token carries this server's key pin (%s...): give the agent an https:// server URL.\n", p[:15])
	}
	fmt.Fprintf(out, "Join token (shown once; %s; %s).\nOn the machine, run: sheerglass-agent join --token <token>\n\n    %s\n",
		api.JoinTokenValidity, what, tok)
	return nil
}

// writeSecretFile creates path with mode 0600, refusing to overwrite.
func writeSecretFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, *cfgPath, os.Stderr)
}

// serve runs the server of the config at cfgPath until ctx ends. It listens
// first, with a startGate in front, and then brings the database up to date,
// which can take minutes; how far that is it tells in the progress file. A
// private address that is taken (by another server, say) stops it before it
// touches the database.
func serve(ctx context.Context, cfgPath string, logw io.Writer) (err error) {
	f, err := readState(cfgPath)
	if err != nil {
		return err
	}
	if err := upgrade.StoppedRollback(filepath.Join(f.cfg.StateDir, stateDB)); err != nil {
		return err
	}
	// A key file that bind-key or rotate-keys set aside to erase, and was
	// stopped before: its removal was decided, so it is erased now.
	erased, err := finishRemovals(f.cfg.StateDir)
	for _, p := range erased {
		fmt.Fprintf(logw, "sheerglassd: erased %s, which a stopped bind-key or rotate-keys had set aside to remove\n", p)
	}
	if err != nil {
		fmt.Fprintf(logw, "sheerglassd: WARNING: %v\n", err)
	}

	// Before this start's progress is written: the last one's says which
	// version started last.
	f.updateStart = updateStart(f.cfg.StateDir, version, upgradeLockHeld)
	rep := startup.NewReporter(f.cfg.StateDir, version, clock.Real, log.Printf)
	defer func() { // unless it got ready
		if ctx.Err() != nil {
			rep.Stop() // told to stop, which is no failure
			err = nil
			return
		}
		rep.End(startup.Failed)
	}()
	var running atomic.Pointer[server]
	private, public := newStartGate(clock.Real, rep.Now), newStartGate(clock.Real, nil)
	private.plainOff = func() bool { s := running.Load(); return s != nil && !s.plainHTTP() }
	lctx, stopListening := context.WithCancel(ctx)
	defer stopListening()
	bound, ended := make(chan struct{}), make(chan error, 1)
	wrap := append([]func(net.Listener) net.Listener{func(l net.Listener) net.Listener { close(bound); return l }},
		privateTLS(f.cfg, func() bool { return !private.plainOff() }, logw)...)
	go func() { ended <- serveListeners(lctx, f.cfg, private, public, wrap...) }()
	select {
	case <-bound:
	case err := <-ended:
		return err
	}
	// Whoever waits is told of a failure before the process ends.
	listening := true
	defer func() {
		if ctx.Err() != nil {
			private.stopped()
			public.stopped()
		}
		private.fail()
		public.fail()
		stopListening()
		if listening {
			<-ended
		}
	}()

	switch release, err := lockStateWaiting(ctx, f.cfg.StateDir, lockClock); {
	case errors.Is(err, errStateInUse):
		return fmt.Errorf("%w: %s", err, f.cfg.StateDir)
	case err != nil:
		fmt.Fprintf(logw, "sheerglassd: WARNING: %s can't be locked, so nothing keeps a second server from using it: %v\n", f.cfg.StateDir, err)
	default:
		f.locked = true
		defer release()
	}
	s, err := f.open(ctx, rep.Phase, logw)
	if err != nil {
		return err
	}
	s.shutdown = ctx
	defer s.st.Close()
	// bind-key waits for this: where the key of this start came from.
	if err := masterkey.WriteSource(f.cfg.StateDir, f.from, time.Now()); err != nil {
		fmt.Fprintf(logw, "sheerglassd: warning: %v\n", err)
	}
	warnUnfinishedRotation(f.cfg.StateDir, logw)
	warnNotRecoveryKeys(recoveryKeyNote, f.master, f.next, logw)
	rctx, stopRotations := context.WithCancel(ctx)
	rotations := make(chan struct{})
	go func() {
		defer close(rotations)
		hashKeys := make(chan struct{})
		go func() { defer close(hashKeys); s.st.FollowHashKeys(rctx, clock.Real, logw) }()
		finishRotations(rctx, s.st, s.log, clock.Real, logw)
		<-hashKeys
	}()
	defer func() { stopRotations(); <-rotations }() // before the store is closed
	srv, loop, err := s.start(ctx, logw)
	if err != nil {
		return err
	}
	h, err := s.handler(srv)
	if err != nil {
		return err
	}
	var ph http.Handler
	if s.cfg.PublicListen != "" {
		if ph, err = s.publicHandler(srv); err != nil {
			return err
		}
	}
	// The end of serve waits for a state backup that runs: stopping ends it at
	// once, and it then removes its copy of the database. The deferred call
	// runs before the store is closed.
	bctx, stopBackups := context.WithCancel(ctx)
	backups := make(chan struct{})
	go func() { defer close(backups); loop.Run(bctx) }()
	defer func() {
		stopBackups()
		waitForBackup(backups, clock.Real, logw)
	}()
	go runAutoUpdates(ctx, srv.Service(), s.cfg.OrgDefault, 5*time.Minute, time.Hour)
	go runJobScheduler(ctx, srv.Service(), 30*time.Second)
	go runOAuthSweep(ctx, srv.Service(), time.Hour)
	go runRenames(ctx, srv.Service(), s.opts.RenameWake, renameEvery, renameSettle, clock.Real)
	go runSettle(ctx, srv.Service(), settleEvery, clock.Real)
	go s.opts.Audit.KeepMoving(ctx, clock.Real, func(ctx context.Context, from int64, daily bool) {
		if err := srv.Service().CheckAudit(ctx, time.Now(), from, daily); err != nil && ctx.Err() == nil {
			fmt.Fprintf(logw, "sheerglassd: %v\n", err)
		}
	})
	go s.opts.Audit.KeepHeads(ctx, clock.Real)
	defer func() { // before the database is closed
		last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := s.opts.Audit.Keep(last); err != nil {
			fmt.Fprintf(logw, "sheerglassd: %v\n", err)
		}
	}()
	go runNotify(ctx, srv.Service(), notifyEvery, watchEvery, clock.Real)
	running.Store(s)
	private.open(h)
	fmt.Fprintf(logw, "sheerglassd: serving the API and the UI on %s\n", s.cfg.Listen)
	if ph != nil {
		public.open(ph)
		fmt.Fprintf(logw, "sheerglassd: serving the public entry on http://%s (the ingress proxies' pinned addresses only; it answers 404 until public.mode is on)\n", s.cfg.PublicListen)
	} else {
		public.drop()
	}
	rep.End(startup.Ready)
	listening = false
	return <-ended
}

// backupStopMax is how long the end of serve waits for a state backup: well
// under the 90 seconds after which systemd kills the process.
const backupStopMax = 30 * time.Second

// waitForBackup waits until done is closed, for backupStopMax at most. What is
// left then, the next start removes.
func waitForBackup(done <-chan struct{}, clk clock.Clock, logw io.Writer) {
	t := clk.NewTimer(backupStopMax)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C():
		fmt.Fprintf(logw, "sheerglassd: the state backup didn't end within %s; the next start removes what it leaves\n", backupStopMax)
	}
}

// serveListeners serves private on cfg's listen, its listener wrapped in wrap,
// and public on its public_listen, if it has one, until ctx ends. The private
// listener failing ends serve with its error; the public one failing (a
// missing or mismatched socket, a busy address) is logged loudly and the
// private one keeps serving: the owner must still reach the box, and a crash
// loop would hide the reason.
//
// Whether public_listen may be used is known only once the settings are read.
// On a socket that systemd passed, which holds the address anyway, the gate
// answers until then; else nothing is bound before.
func serveListeners(ctx context.Context, cfg *config.Server, private, public *startGate, wrap ...func(net.Listener) net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	if addr := cfg.PublicListen; addr != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			if !api.SocketPassed(api.PublicSocketName) {
				select {
				case <-public.over:
				case <-ctx.Done():
					return
				}
				if public.h == nil {
					return
				}
			}
			go func() {
				select {
				case <-public.over:
					if public.unused {
						cancel()
					}
				case <-ctx.Done():
				}
			}()
			if err := api.ServeNamed(ctx, api.PublicSocketName, addr, public); err != nil {
				log.Printf("sheerglassd: ERROR: the public listener is not running (the private listener is unaffected): %v", err)
			}
		}()
	}
	err := api.Serve(ctx, cfg.Listen, private, wrap...)
	cancel()
	wg.Wait()
	return err
}

// publicState is where the public listener reads the public entry's state:
// the mode (off, tunnel, direct), the hostname, whether node routes are on,
// and the TCP peers that may speak for a client. A nil field follows the
// default org's settings at each request (public.mode, public.hostname,
// public.nodes; off, empty and false until the owner opts in) and the
// ingress proxies' pinned addresses.
type publicState struct {
	Mode, Host func() string
	Nodes      func() bool
	Peers      func() []netip.Addr
}

// defaultProxyPeers are the pinned addresses of the ingress proxies on the
// edge subnet of the default org's current settings (none when the subnet
// cannot be read: nothing then passes the peer check).
func defaultProxyPeers(s *server) func() []netip.Addr {
	return func() []netip.Addr {
		snap, err := s.holder.For(context.Background(), s.cfg.OrgDefault)
		if err != nil {
			return nil
		}
		caddy, caddyPublic, err := ingress.ProxyAddresses(snap.Ingress.EdgeSubnet)
		if err != nil {
			return nil
		}
		return []netip.Addr{caddy, caddyPublic}
	}
}

// publicSetting reads one of the default org's public.* settings at each
// call; "" (off, no hostname) when they cannot be read.
func (s *server) publicSetting(get func(settings.Public) string) func() string {
	return func() string {
		snap, err := s.holder.For(context.Background(), s.cfg.OrgDefault)
		if err != nil {
			return ""
		}
		return get(snap.Public)
	}
}

// publicHandler is everything the public listener answers: the same pieces
// as handler, built on the public surface (only the public-class routes
// exist, the rest are 404 by construction), behind the public entry's gate
// (the peer must be an ingress proxy, the client address comes from it, HSTS).
func (s *server) publicHandler(srv *api.Server) (http.Handler, error) {
	assets, err := ui.LoadAssets()
	if err != nil {
		return nil, err
	}
	mode, host, nodes := s.public.Mode, s.public.Host, s.public.Nodes
	if mode == nil {
		mode = s.publicSetting(func(p settings.Public) string { return p.Mode })
	}
	if host == nil {
		host = s.publicSetting(func(p settings.Public) string { return p.Hostname })
	}
	if nodes == nil {
		nodes = func() bool {
			snap, err := s.holder.For(context.Background(), s.cfg.OrgDefault)
			return err == nil && snap.Public.Nodes
		}
	}
	peers := s.public.Peers
	if peers == nil {
		peers = defaultProxyPeers(s)
	}
	surface := api.PublicSurface(nodes)
	u := ui.New(ui.Options{
		Surface:    surface,
		Service:    srv.Service(),
		Sessions:   session.New(s.st, s.opts.Audit),
		Assets:     assets,
		Version:    version,
		Shutdown:   s.shutdown,
		PublicHost: host,
	})
	mux := http.NewServeMux()
	public := api.NewServer(srv.Service(), surface)
	mux.Handle("/v1/", public.Handler())
	// Agent access: the OAuth endpoints and their discovery documents, on
	// the public entry only. The issuer follows public.hostname live.
	oauth := api.RequireClientAddr(api.OAuthHandler(srv.Service(), func() string {
		if h := host(); h != "" {
			return "https://" + h
		}
		return ""
	}))
	mux.Handle("/oauth/", oauth)
	mux.Handle("/.well-known/", oauth)
	// The authorization endpoint is a consent page: the UI's (as /device
	// is), behind the same session, CSRF and Origin checks.
	mux.Handle("/oauth/authorize", u.Handler())
	mux.Handle("/assets/", u.AssetHandler())
	signedIn := func(r *http.Request) bool { return public.SignedIn(r) || u.SignedIn(r) }
	for _, m := range docs.Mounts {
		mux.Handle(m, docs.Handler(version, signedIn))
	}
	mux.Handle("/", u.Handler())
	return api.PublicEntry{Peers: peers, Host: host, Mode: mode, Activity: s.opts.PublicActivity, SignedIn: signedIn}.Wrap(mux), nil
}

// handler is everything serve answers on its one listener: the API under
// /v1/, the UI's assets under /assets/, the shipped docs (llms.txt and the
// files it links, at their repository paths, no sign-in) and the UI at /.
func (s *server) handler(srv *api.Server) (http.Handler, error) {
	assets, err := ui.LoadAssets()
	if err != nil {
		return nil, err
	}
	u := ui.New(ui.Options{
		Surface:  api.PrivateSurface(),
		Service:  srv.Service(),
		Sessions: session.New(s.st, s.opts.Audit),
		Assets:   assets,
		Version:  version,
		Listen:   s.cfg.Listen,
		Shutdown: s.shutdown,
	})
	mux := http.NewServeMux()
	mux.Handle("/v1/", api.RequirePrivateHost(s.cfg.Listen, srv.Handler()))
	// Agent access is the public entry's: here, a 404 that says so.
	mux.Handle("/oauth/", api.OAuthPrivateHandler())
	mux.Handle("/.well-known/", api.OAuthPrivateHandler())
	mux.Handle("/assets/", u.AssetHandler())
	for _, m := range docs.Mounts {
		mux.Handle(m, docs.Handler(version, nil))
	}
	mux.Handle("/", u.Handler())
	return mux, nil
}

// start builds the API over s and the control plane's self-backup loop,
// which a save of the Backups settings restarts, then recomposes each node
// whose assignment no longer matches the settings (a save whose apply a
// crash cut short), logging what changed to logw. A failed recompose is
// logged and shown in Status; serve still starts, so the owner can fix the
// setting. The caller runs the loop.
// Self-backup runs are recorded under the default org: the control plane's
// state belongs to no app.
func (s *server) start(ctx context.Context, logw io.Writer) (*api.Server, *selfBackupLoop, error) {
	org := s.cfg.OrgDefault
	snap, err := s.holder.For(ctx, org)
	if err != nil {
		return nil, nil, err
	}
	var srv *api.Server
	self := &backup.Self{
		Store:      s.st,
		Restic:     &backup.Restic{Runner: backup.ExecRunner{Path: s.cfg.ResticPath}, DataRoot: s.cfg.StateDir, Unit: backup.ServerUnit},
		TempDir:    s.cfg.StateDir,
		Retired:    s.cfg.StateDir,
		Master:     s.master,
		MasterNext: s.masterNext,
		Org:        org,
		Target: func(ctx context.Context) (*model.BackupTarget, error) {
			return srv.SelfBackupTarget(ctx, org)
		},
		Record: func(ctx context.Context, r backup.Result) error { return srv.RecordSelfBackup(ctx, org, r) },
		Logf:   log.Printf,
	}
	loop, err := newSelfBackupLoop(snap.Backup.Schedule, func(ctx context.Context) string {
		snap, err := s.holder.For(ctx, org)
		if err != nil {
			log.Printf("sheerglassd: state backup: read the settings: %v", err)
			return ""
		}
		t, _ := backup.SelfTargetConf(snap.Backup)
		return t.Name
	}, func(ctx context.Context, target string) {
		self.TargetName = target
		if _, ran := self.Once(ctx); !ran {
			log.Printf("sheerglassd: %s (set backup.self_target to an off-box target)", backup.NoSelfBackup)
		}
	})
	if err != nil {
		return nil, nil, err
	}
	if _, ok := backup.SelfTargetConf(snap.Backup); !ok {
		fmt.Fprintf(logw, "sheerglassd: %s (set backup.self_target to an off-box target)\n", backup.NoSelfBackup)
	}
	opts := s.opts
	opts.Reschedule = func(o, schedule string) error {
		if o != org {
			return nil // the control plane's state belongs to the default org
		}
		return loop.Restart(schedule)
	}
	svc := api.NewService(opts)
	srv = api.NewServer(svc, api.PrivateSurface())
	// Every node of the box is recomposed, with every organisation's apps
	// on it under that organisation's settings and the box's platform under
	// the default organisation's; a failure is the default organisation's
	// Status warning (it saves the server-scoped groups).
	effects, err := svc.RecomposeStale(ctx, org)
	if err != nil {
		fmt.Fprintf(logw, "sheerglassd: recompose at start failed (Status warns of it): %v\n", err)
	}
	for _, e := range effects {
		fmt.Fprintf(logw, "sheerglassd: recomposed at start: %s\n", e.Text())
	}
	// An app left renaming or moving (the server died after the change's
	// commit, before its compose) is settled before the server listens, so
	// its node work is refused no longer than it must be.
	if err := svc.SettleApps(ctx, time.Now()); err != nil {
		fmt.Fprintf(logw, "sheerglassd: settling apps at start failed (retried every minute): %v\n", err)
	}
	// Every keyed node's stored assignment is sealed to its key now, and
	// every organisation's apps deployed before sealing are backfilled.
	if err := svc.ResealAll(ctx); err != nil {
		fmt.Fprintf(logw, "sheerglassd: sealing stored assignments at start failed: %v\n", err)
	}
	return srv, loop, nil
}

// server is what serve runs: the bootstrap config, the open state database,
// the settings holder and the API's options.
type server struct {
	cfg    *config.Server
	st     *store.Store
	holder *settings.Holder
	opts   api.Options
	// shutdown is cancelled when serve is told to stop; it ends the UI's
	// event streams (nil in tests).
	shutdown context.Context
	// public is the public listener's state (the zero value: off).
	public publicState
	// master is the vault's master key: the state backup's recovery key
	// password is derived from it. masterNext is the next one while a
	// rotation of it is unfinished.
	master, masterNext []byte
	// log is the audit log, signed with the box's key.
	log *audit.Log
}

// loadMaster reads the master key of the state in stateDir. It never makes
// one: a new key opens nothing in an existing database.
func loadMaster(stateDir string) ([]byte, error) {
	keys, err := loadMasters(stateDir)
	return keys.current, err
}

// masterKeys is the box's master key, the next one while a rotation of it is
// unfinished (nil otherwise), and where the key came from (masterkey.From*).
type masterKeys struct {
	current, next []byte
	from          string
}

// options is the store's options with both keys.
func (k masterKeys) options() store.Options {
	o := dbOptions(k.current)
	o.MasterNext = k.next
	return o
}

// loadMasters is loadMaster with the next key of an unfinished rotation: from
// master.key, or from the credential of a key bound to the TPM
// (masterkey.Load).
func loadMasters(stateDir string) (masterKeys, error) {
	path := filepath.Join(stateDir, masterKeyFile)
	k, err := keyEnv().Load(stateDir)
	if err == nil {
		return masterKeys{k.Current, k.Next, k.From}, nil
	}
	if errors.Is(err, masterkey.ErrBound) {
		return masterKeys{}, err // it names the cause and the way back
	}
	if b, rerr := secrets.ReadMasterKey(path); rerr == nil {
		clear(b)
		return masterKeys{}, err // master.key.next's, which names what to do
	}
	if _, dbErr := os.Lstat(filepath.Join(stateDir, stateDB)); errors.Is(err, os.ErrNotExist) && errors.Is(dbErr, os.ErrNotExist) {
		return masterKeys{}, fmt.Errorf("there is no state in %s (run `sheerglassd init` first): %w", stateDir, err)
	}
	return masterKeys{}, fmt.Errorf("the master key %s can't be used, and without it the state database can't be opened; nothing was changed: %w. "+
		"Make the file readable, or put this box's own key back, from a copy or from the recovery key: "+
		"see \"The master key is missing\" in docs/install.md", path, err)
}

// wrongKey says what to do about a master key that isn't the database's;
// any other error it returns as it is.
func wrongKey(err error, stateDir string) error {
	if !errors.Is(err, store.ErrWrongMasterKey) {
		return err
	}
	return fmt.Errorf("%w: %s doesn't open %s, and nothing was changed. Put this box's own key back, from a copy or from the recovery key, "+
		"or the database that belongs to this key: see \"The master key is missing\" in docs/install.md",
		err, filepath.Join(stateDir, masterKeyFile), filepath.Join(stateDir, stateDB))
}

// stateFiles is what a start reads before it opens the database.
type stateFiles struct {
	cfg    *config.Server
	legacy *config.Legacy
	master []byte
	next   []byte // a rotation's next master key, while it is unfinished
	from   string // where the master key came from (masterkey.From*)
	locked bool   // no other process uses the state folder
	// updateStart says this start is an update's (updateStart): a scrub
	// that this start's own encryption didn't leave is left to the next
	// ordinary start.
	updateStart bool
}

// readState loads the bootstrap config at cfgPath and the master key, and
// checks that the database is there. It changes nothing.
func readState(cfgPath string) (*stateFiles, error) {
	cfg, err := config.LoadServer(cfgPath)
	if err != nil {
		return nil, err
	}
	if err := api.CheckListen(cfg.Listen); err != nil {
		return nil, err
	}
	legacy, err := config.LoadLegacy(cfgPath)
	if err != nil {
		return nil, err
	}
	keys, err := loadMasters(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	dbPath := filepath.Join(cfg.StateDir, stateDB)
	if fi, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) || err == nil && fi.Size() == 0 {
		return nil, fmt.Errorf("the master key is there, but the state database %s is missing or empty; nothing was started or changed. "+
			"If SheerGlass ran here, put the database back: from the newest upgrade backup (`sheerglassd decrypt-backup` writes it to a file; one of before v0.20.0 has it as state.db, beside its key), or from the off-box backup with "+
			"`sheerglassd restore`, once you moved this folder's files aside. On a new box, run `sheerglassd init` in an empty folder: "+
			"see \"The state database is missing\" in docs/install.md", dbPath)
	} else if err != nil {
		return nil, err
	}
	return &stateFiles{cfg: cfg, legacy: legacy, master: keys.current, next: keys.next, from: keys.from}, nil
}

// openStore is store.OpenContext; tests replace it.
var openStore = store.OpenContext

// openServer is readState and open, for a caller that waits for both.
func openServer(ctx context.Context, cfgPath string, logw io.Writer) (*server, error) {
	f, err := readState(cfgPath)
	if err != nil {
		return nil, err
	}
	f.locked = true
	return f.open(ctx, func(string, int64, int64) {}, logw)
}

// open opens the state, which brings the database up to date and scrubs the
// old plain text from it, telling report how far that is. It then imports the
// file's legacy settings once (an invalid one stops it) and builds the API
// options over a settings holder, which the API reads at each use. It logs to
// logw. The caller closes s.st.
func (f *stateFiles) open(ctx context.Context, report func(phase string, done, total int64), logw io.Writer) (*server, error) {
	cfg := f.cfg
	o := masterKeys{current: f.master, next: f.next}.options()
	o.Progress = report
	st, err := openStore(ctx, filepath.Join(cfg.StateDir, stateDB), o)
	if full := new(store.NoSpaceError); errors.As(err, &full) && !full.Stopped {
		// Old copies can hold the space that is missing. Only now: a database
		// that can't be opened may need one of them.
		if cerr := f.removeCopies(logw); cerr != nil {
			fmt.Fprintf(logw, "sheerglassd: ERROR: copies of the state database may be left beside it: %v\n", cerr)
		}
		st, err = openStore(ctx, filepath.Join(cfg.StateDir, stateDB), o)
	}
	if err != nil {
		return nil, wrongKey(err, cfg.StateDir)
	}
	scrubAtStart(ctx, f, st, report, logw)
	log := newLog(st, cfg.StateDir, f.master, f.next)
	if err := noteSealingKey(cfg.StateDir, f.master, f.next); err != nil {
		fmt.Fprintf(logw, "sheerglassd: warning: %s can't be written: %v; a rotation of the master key keeps the old key until it is\n", sealingKeyFile, err)
	}
	recordClearedSettings(ctx, st, log, cfg.StateDir, logw)
	if err := ctx.Err(); err != nil {
		st.Close()
		return nil, err
	}
	// Without its key the server works, and says so here and in every check.
	if err := log.Ready(ctx); err != nil {
		fmt.Fprintf(logw, "sheerglassd: ERROR: the audit log can't be signed, so the check of the log will report it: %v; "+
			"see \"The audit log's signatures\" in docs/install.md\n", err)
	}
	s, err := newServer(ctx, cfg, st, log, f.master, f.next, f.from, f.legacy, logw)
	if err != nil {
		st.Close()
		return nil, err
	}
	s.masterNext = f.next
	if cfg.PublicListen != "" {
		snap, err := s.holder.For(ctx, cfg.OrgDefault)
		if err == nil {
			err = api.CheckPublicListen(cfg.PublicListen, snap.Ingress.EdgeSubnet)
		}
		if err != nil {
			// Never take the private listener down for it: the owner must still
			// reach the box to fix the setting.
			fmt.Fprintf(logw, "sheerglassd: ERROR: public_listen %q is not usable, so there is NO public listener (the private listener is unaffected): %v\n", cfg.PublicListen, err)
			c := *cfg // the listeners read f's
			c.PublicListen = ""
			s.cfg = &c
		}
	}
	s.opts.PublicListen = s.cfg.PublicListen
	s.opts.Listen = s.cfg.Listen
	return s, nil
}

// keyIDs are the ids of the master keys given (nil ones left out), which
// Status compares with root's note of the recovery key's key.
func keyIDs(keys ...[]byte) []string {
	var out []string
	for _, k := range keys {
		if k == nil {
			continue
		}
		if id, err := upgrade.KeyID(k); err == nil {
			out = append(out, id)
		}
	}
	return out
}

// plainHTTP reports whether the private listener answers plain HTTP too.
func (s *server) plainHTTP() bool {
	snap, err := s.holder.For(context.Background(), s.cfg.OrgDefault)
	return err != nil || snap.ListenPlainHTTP
}

func newServer(ctx context.Context, cfg *config.Server, st *store.Store, log *audit.Log, master, next []byte, keyFrom string, legacy *config.Legacy, logw io.Writer) (*server, error) {
	vault := secrets.New(log)
	system := systemVault(st, vault)
	ss := settings.NewStore(vault, log)
	res, err := settings.Import(ctx, ss, systemSettings(st, cfg.OrgDefault), legacy, os.ReadFile)
	if err != nil {
		return nil, err
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(logw, "sheerglassd: %s\n", w)
	}
	// Every key the file sets is ignored from now on, except those this start
	// imported (they match the database until someone changes them).
	var ignored []string
	for _, k := range settings.IgnoredKeys(legacy) {
		if !slices.Contains(res.Keys, k) {
			ignored = append(ignored, config.LegacyPath(k))
		}
	}
	if len(ignored) > 0 {
		fmt.Fprintf(logw, "sheerglassd: values in sheerglassd.yaml are ignored; remove them: %s\n", strings.Join(ignored, ", "))
	}
	// Repository passwords still in the backup targets of a database from
	// before v0.20.0 go into the vault, once (each organisation in one
	// transaction; an interrupted start does it again).
	// It stops nothing: the passwords stay where they are until it works.
	if err := moveRepoPasswords(ctx, st, ss, logw); err != nil {
		fmt.Fprintf(logw, "sheerglassd: ERROR: %v (tried again at the next start; the targets work as they are)\n", err)
	}
	holder := settings.NewHolder(cfg.OrgDefault, func(ctx context.Context, org string) (*settings.Snapshot, error) {
		return ss.Snapshot(ctx, systemSettings(st, org))
	})
	// Load the default org's settings now, so stored settings that no
	// longer validate stop serve instead of the first request.
	if _, err := holder.For(ctx, cfg.OrgDefault); err != nil {
		return nil, err
	}
	logIgnoredCloudflare(ctx, st, holder, cfg.OrgDefault, logw)
	noteLooseSettings(ctx, st, ss, log, logw)
	opts := api.Options{
		Store: st, Audit: log, Vault: vault, Data: newDataDriver(system, holder),
		Settings: holder, SettingsStore: ss, IgnoredKeys: ignored, Version: version,
		UpdatePaths: serverUpdatePaths(cfg.StateDir),
		// The server's ssh and rclone tell where its own backup target goes.
		ToolOutput: api.RunTool,
		// The encryption page: where this start's key came from, and
		// whether the machine could bind it to a TPM.
		AtRest: api.AtRestHost{StateDir: cfg.StateDir, KeyFrom: keyFrom, TPM: masterkey.TPMSystemd, KeyIDs: keyIDs(master, next)},
		// The public listener tells Status whether the proxies reach it.
		PublicActivity: &api.PublicActivity{},
		// Join tokens carry the private listener's pin as it is on disk now,
		// so a `tls rotate` is followed by the next token.
		ServerPin: func() string { return localPin(cfg.StateDir) },
		// The prefix rename's loop (rename.go) runs a pass when woken.
		RenameWake: make(chan struct{}, 1),
		NewCloudflare: func(cf settings.Cloudflare, org string) ingress.Cloudflare {
			// The token is read from the org's vault on every call.
			e, _ := settings.Lookup("cloudflare.api_token")
			return ingress.NewCloudflare(cf.AccountID, func(ctx context.Context) (string, error) {
				return system.Resolve(ctx, org, settings.PlatformApp, e.VaultName)
			}, log, org)
		},
	}
	if cfg.StateDir != "" {
		// The gateways the nodes reported outlive a restart.
		opts.EdgeGatewaysFile = filepath.Join(cfg.StateDir, api.EdgeGatewaysFile)
	}
	return &server{cfg: cfg, st: st, holder: holder, opts: opts, master: append([]byte(nil), master...), log: log}, nil
}

// logIgnoredCloudflare logs one line for each organisation but def whose
// stored settings have cloudflare.enabled on (a box upgraded with one):
// only the default organisation's Cloudflare publishes until organisations
// have tunnels of their own (api's Service.cloudflare), and nothing is
// withdrawn from the others' accounts. The line names the organisation's
// slug only, never its token or account. An organisation whose settings
// cannot be read is skipped: its first use reports it.
func logIgnoredCloudflare(ctx context.Context, st *store.Store, holder *settings.Holder, def string, logw io.Writer) {
	orgs, err := st.Orgs(ctx)
	if err != nil {
		fmt.Fprintf(logw, "sheerglassd: list the organisations to check their Cloudflare settings: %v\n", err)
		return
	}
	for _, o := range orgs {
		if o.ID == def {
			continue
		}
		snap, err := holder.For(ctx, o.ID)
		if err != nil || !snap.Cloudflare.Enabled {
			continue
		}
		fmt.Fprintf(logw, "sheerglassd: organisation %s has cloudflare.enabled on; it is ignored until per-organisation tunnels exist\n", o.Slug)
	}
}

// LooseSettingAction is the audit entry that names a setting stored in a
// form a save now refuses (settings.Snapshot.Loose), once for each stored
// value.
const LooseSettingAction = "settings.save_again"

// noteLooseSettings names, at each start, every setting of every
// organisation that is stored in a form a save now refuses (a key in
// another case, or given twice, or a schedule that never fires, saved
// before v0.20.0): it is used as that release read it, and should be saved
// again. Each is logged, and audited in
// its organisation's log the first time a start finds that stored value.
// Nothing here stops the start.
func noteLooseSettings(ctx context.Context, st *store.Store, ss *settings.Store, log *audit.Log, logw io.Writer) {
	orgs, err := st.Orgs(ctx)
	if err != nil {
		fmt.Fprintf(logw, "sheerglassd: list the organisations to check how their settings are stored: %v\n", err)
		return
	}
	for _, o := range orgs {
		sc := systemSettings(st, o.ID)
		snap, rows, err := ss.Load(ctx, sc)
		if err != nil {
			continue // its own error comes at its first use
		}
		for _, k := range snap.Loose {
			fmt.Fprintf(logw, "sheerglassd: organisation %s: setting %s is stored in a form a save now refuses (%s); it is used as it was read before: save it again\n", o.Slug, k, settings.LooseWhy(k))
			seen, err := log.List(ctx, sc, audit.Filter{Action: LooseSettingAction, Target: k, Since: rows[k].UpdatedAt})
			if err != nil || len(seen) > 0 {
				continue
			}
			if _, err := log.Append(ctx, audit.Entry{OrgID: o.ID, Actor: "sheerglassd", Action: LooseSettingAction, Target: k,
				Data: map[string]any{"key": k, "why": "stored in a form a save now refuses (" + settings.LooseWhy(k) + "); used as it was read before: save it again"}}); err != nil {
				fmt.Fprintf(logw, "sheerglassd: audit setting %s of organisation %s: %v\n", k, o.Slug, err)
			}
		}
	}
}

// systemVault is the vault for SheerGlass's own parts that name an
// organisation with each secret: the managed-Postgres driver (an app's
// generated resource passwords, for a deploy that checked its caller) and
// the Cloudflare token reader (the _platform pseudo-app, which only an
// all-apps handle reaches).
func systemVault(st *store.Store, v *secrets.Vault) secrets.Orgs {
	return v.Orgs(func(org string) *store.Scoped {
		return st.For(store.NewScope(org, store.AppSet{All: true}))
	})
}

// systemSettings is SheerGlass's own handle on org's settings: init's one
// save, the legacy import at start and the server's settings holder, which loads each org's
// snapshot for the running server, outside any caller's access. Settings
// are organisation rows whose secrets live under the pseudo-app
// settings.PlatformApp, which only an all-apps handle reaches.
// moveRepoPasswords is settings.MoveRepoPasswords for every organisation.
func moveRepoPasswords(ctx context.Context, st *store.Store, ss *settings.Store, logw io.Writer) error {
	orgs, err := st.Orgs(ctx)
	if err != nil {
		return err
	}
	// One organisation's failure keeps the others' moves going.
	var errs []error
	for _, o := range orgs {
		moved, err := ss.MoveRepoPasswords(ctx, systemSettings(st, o.ID))
		if err != nil {
			errs = append(errs, fmt.Errorf("moving the repository passwords of organisation %q into the vault: %w", o.ID, err))
			continue
		}
		if moved {
			fmt.Fprintf(logw, "sheerglassd: the backup targets' repository passwords of organisation %q are kept in the vault now\n", o.ID)
		}
	}
	return errors.Join(errs...)
}

func systemSettings(st *store.Store, org string) *store.Scoped {
	return st.For(store.NewScope(org, store.AppSet{All: true}))
}

// newDataDriver runs managed PostgreSQL with the limits of the org's
// "small" size, read from its settings at each deploy (an error when sizes
// has no small entry), keeping passwords in vault.
func newDataDriver(vault secrets.Orgs, holder *settings.Holder) *postgres.Driver {
	return postgres.New(vault, postgres.Options{Size: func(ctx context.Context, org string) (config.Size, error) {
		snap, err := holder.For(ctx, org)
		if err != nil {
			return config.Size{}, err
		}
		small, ok := snap.Sizes["small"]
		if !ok {
			return config.Size{}, errors.New("setting sizes has no small entry: managed Postgres uses it")
		}
		return small, nil
	}})
}

// selfBackupLoop runs the control plane's state backup on a cron schedule
// (local time) that Restart replaces while it runs. The self target is read
// at each run, so a saved backup.self_target needs no restart either.
type selfBackupLoop struct {
	target func(ctx context.Context) string         // the self target's name, "" if none
	run    func(ctx context.Context, target string) // one backup now
	clk    clock.Clock                              // nil: clock.Real; a fake in tests

	mu       sync.Mutex
	schedule string
	sched    cron.Schedule
	changed  chan struct{} // a Restart the loop has not read yet
}

// newSelfBackupLoop returns a loop on schedule that, when due, reads the
// self target with target and backs up with run.
func newSelfBackupLoop(schedule string, target func(context.Context) string, run func(context.Context, string)) (*selfBackupLoop, error) {
	l := &selfBackupLoop{target: target, run: run, changed: make(chan struct{}, 1)}
	if err := l.Restart(schedule); err != nil {
		return nil, err
	}
	return l, nil
}

// Restart makes schedule the loop's schedule from now on. An invalid cron
// expression is refused and the running schedule kept. A backup in
// progress is not interrupted.
func (l *selfBackupLoop) Restart(schedule string) error {
	sched, err := cron.ParseStandard(schedule)
	if err != nil {
		return fmt.Errorf("backup schedule %q: %w", schedule, err)
	}
	l.mu.Lock()
	l.schedule, l.sched = schedule, sched
	l.mu.Unlock()
	select {
	case l.changed <- struct{}{}:
	default: // a change is already pending; the loop reads the latest
	}
	return nil
}

// Schedule is the loop's current schedule.
func (l *selfBackupLoop) Schedule() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.schedule
}

// Run backs up on the schedule until ctx ends.
func (l *selfBackupLoop) Run(ctx context.Context) {
	clk := l.clk
	if clk == nil {
		clk = clock.Real
	}
	for {
		l.mu.Lock()
		next := l.sched.Next(clk.Now())
		l.mu.Unlock()
		if next.IsZero() {
			// A schedule that never fires (the 30th of February) waits for
			// another, never backing up at every turn.
			select {
			case <-ctx.Done():
				return
			case <-l.changed:
				continue
			}
		}
		t := clk.NewTimer(next.Sub(clk.Now()))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-l.changed:
			t.Stop()
			continue
		case <-t.C():
		}
		l.run(ctx, l.target(ctx))
	}
}

// lockClock is the clock of lockStateWaiting's retries (a fake in tests).
var lockClock clock.Clock = clock.Real

// lockStateWaiting is lockState, tried again for about a second while another
// process holds the lock: rotate-keys --master takes it for an instant to tell
// whether a server runs, and a start in that instant must not fail.
func lockStateWaiting(ctx context.Context, stateDir string, clk clock.Clock) (release func(), err error) {
	for range 10 {
		if release, err = lockState(stateDir); !errors.Is(err, errStateInUse) {
			return release, err
		}
		if serr := clk.Sleep(ctx, 100*time.Millisecond); serr != nil {
			return nil, err
		}
	}
	return nil, err
}
