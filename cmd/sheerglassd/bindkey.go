package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/masterkey"
	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/startup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/units"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// What bind-key uses of the box; tests replace them.
var (
	keyEnv     = masterkey.System
	bindClock  = clock.Clock(clock.Real)
	bindWait   = 3 * time.Minute
	bindAt     func(step string)
	bindHealth = healthyWithTPM
)

func bindStep(name string) {
	if bindAt != nil {
		bindAt(name)
	}
}

// minSystemd is the first systemd that reads LoadCredentialEncrypted=; an
// older one starts the server without its key.
const minSystemd = 250

const lostTPM = "If this machine or its TPM is lost, the recovery key is the only way back."

// runBindKey is `sheerglassd bind-key [--undo]`.
func runBindKey(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("bind-key", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	undo := fs.Bool("undo", false, "write master.key back from the recovery key, and stop using the TPM")
	backups := fs.String("backups", defaultBackups, "where upgrades copy the current release aside")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("bind-key: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		return fmt.Errorf("bind-key: %w", err)
	}
	env := keyEnv()
	if !env.Root {
		return errors.New("bind-key: run it as root (sudo): it writes the credential and systemd's drop-in. Nothing was changed")
	}
	ctx := context.Background()
	if _, err := finishRemovals(cfg.StateDir); errors.Is(err, safefile.ErrNotOverwritten) {
		fmt.Fprintf(out, "warning: %v\n", err)
	} else if err != nil {
		return fmt.Errorf("bind-key: %w", err)
	}
	if *undo {
		return unbindKey(ctx, cfg, env, out)
	}
	return bindKey(ctx, cfg, env, *backups, out)
}

// bindKey binds the master key to the TPM:
//
//  1. systemd 250 or newer, root, and the recovery key typed in;
//  2. the key encrypted to a temporary credential, opened again and compared
//     (a systemd that encrypts what it can't open is refused here);
//  3. the credential, the drop-in and master.key.bound installed;
//  4. the server restarted, which must report the key from the TPM and be
//     ready; only then is master.key overwritten and removed. Any failure
//     before that takes the drop-in and the credential away again and
//     restarts the server with the file.
func bindKey(ctx context.Context, cfg *config.Server, env masterkey.Env, backups string, out io.Writer) error {
	dir := cfg.StateDir
	keyPath := filepath.Join(dir, masterKeyFile)
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("bind-key: "+format+". Nothing was changed", a...)
	}
	ver, err := env.Creds.Version(ctx)
	if err != nil {
		return refuse("the version of systemd can't be told: %v", err)
	}
	if ver < minSystemd {
		return refuse("systemd %d ignores LoadCredentialEncrypted=, and would start the server without its key: it needs systemd %d or newer", ver, minSystemd)
	}
	if p, ok := upgrade.RotationUnfinished(dir); ok {
		return refuse("a rotation of the master key isn't finished (%s is there): run `sudo sheerglassd rotate-keys --master` first", p)
	}
	// A plain copy elsewhere on the disk would still give the key to whoever
	// takes it.
	if copies, _ := filepath.Glob(filepath.Join(backups, "*", masterKeyFile)); len(copies) > 0 {
		hold := fmt.Sprintf("%d upgrade backups still hold", len(copies))
		if len(copies) == 1 {
			hold = "1 upgrade backup still holds"
		}
		return refuse("%s a plain copy of the master key (%s): a stolen disk would still give the key away. "+
			"Run `sudo sheerglassd check-recovery-key`, which encrypts them and removes the copies, or move them off this disk; then bind",
			hold, strings.Join(copies, ", "))
	}
	master, err := readKeyFile(keyPath)
	if errors.Is(err, os.ErrNotExist) && fileExists(filepath.Join(dir, masterkey.BoundFile)) {
		return refuse("the master key is bound to the TPM already; `bind-key --undo` takes it back")
	}
	if err != nil {
		return refuse("%v", err)
	}
	defer clear(master)
	fmt.Fprintf(out, `This binds the master key to this machine's TPM: master.key is removed, and
only this machine opens the key. %s A machine whose TPM is reset
or replaced, or this disk in another machine, opens the database only with the
recovery key: `+"`sudo sheerglassd bind-key --undo`"+` asks for it and writes master.key back.
Type the recovery key to go on.
`, lostTPM)
	line, err := readRecoveryKey()
	var typed []byte
	if err == nil {
		typed, err = secrets.MasterKeyFromRecovery(line)
	}
	if err == nil && subtle.ConstantTimeCompare(typed, master) != 1 {
		err = errors.New("it is not the recovery key of " + keyPath)
	}
	clear(typed)
	if err != nil {
		return refuse("%v", err)
	}

	// 2. Encrypt, open again, compare.
	tmp := masterkey.CredPath + ".new"
	os.Remove(tmp)
	if err := os.MkdirAll(filepath.Dir(masterkey.CredPath), 0o755); err != nil {
		return refuse("%v", err)
	}
	if err := env.Creds.Encrypt(ctx, masterkey.CredName, master, tmp); err != nil {
		os.Remove(tmp)
		switch has := env.Creds.HasTPM(ctx); {
		case has.LacksLibraries():
			return refuse("systemd can't reach this machine's TPM without the tpm2-tss libraries, which aren't installed (systemd-creds has-tpm2 says -libraries): %v. "+
				"%s, then run bind-key again", err, masterkey.TPMLibraries)
		case !has.OK:
			lacks := ""
			if len(has.Lacks) > 0 {
				lacks = ", it lacks " + strings.Join(has.Lacks, ", ")
			}
			return refuse("this machine has no TPM that systemd can use (systemd-creds has-tpm2 says no%s): %v", lacks, err)
		}
		return refuse("systemd-creds couldn't encrypt the key with the TPM: %v", err)
	}
	bindStep("encrypted")
	got, err := env.Creds.Decrypt(ctx, masterkey.CredName, tmp)
	same := err == nil && subtle.ConstantTimeCompare(got, master) == 1
	clear(got)
	if !same {
		os.Remove(tmp)
		why := "it opens to other bytes"
		if err != nil {
			why = err.Error()
		}
		return refuse("systemd %d encrypted the key with the TPM but can't open what it encrypted (%s): systemd 252 to 254 do so without PCRs. "+
			"Use systemd 255 or newer (Debian 13, Ubuntu 24.04)", ver, why)
	}

	// 3. Install.
	undo := func(cause error) error {
		errs := []error{cause}
		for _, p := range []string{masterkey.DropIn(), filepath.Join(dir, masterkey.BoundFile), masterkey.CredPath, tmp} {
			if err := safefile.Remove(p); err != nil {
				errs = append(errs, err)
			}
		}
		if err := rotateSystemd.Systemctl(ctx, "daemon-reload"); err != nil {
			errs = append(errs, err)
		}
		if err := rotateSystemd.Systemctl(ctx, "restart", units.Server); err != nil {
			errs = append(errs, err)
		}
		return fmt.Errorf("bind-key: %w; the credential and the drop-in were taken away again, and the server runs with %s as before", errors.Join(errs...), keyPath)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return undo(err)
	}
	if err := os.Rename(tmp, masterkey.CredPath); err != nil {
		return undo(err)
	}
	if err := os.MkdirAll(masterkey.DropInDir, 0o755); err != nil {
		return undo(err)
	}
	if err := upgrade.WriteAtomic(masterkey.DropIn(), []byte(masterkey.DropInContent(masterkey.CredPath)), 0o644); err != nil {
		return undo(err)
	}
	marker := filepath.Join(dir, masterkey.BoundFile)
	if err := upgrade.WriteAtomic(marker, []byte("The master key is bound to this machine's TPM (sheerglassd bind-key).\n"), 0o600); err != nil {
		return undo(err)
	}
	_ = upgrade.ChownLike(dir, marker)
	bindStep("installed")

	// 4. Restart; the server must start with the credential.
	since := bindClock.Now()
	if err := rotateSystemd.Systemctl(ctx, "daemon-reload"); err != nil {
		return undo(err)
	}
	if err := rotateSystemd.Systemctl(ctx, "restart", units.Server); err != nil {
		return undo(err)
	}
	bindStep("restarted")
	if err := bindHealth(ctx, dir, since); err != nil {
		return undo(fmt.Errorf("the server didn't start with the key from the TPM: %w (a server that is only slow to become ready, after a long migration, say, "+
			"gets this too: nothing is lost; run bind-key again once it starts quickly)", err))
	}
	// Where the master key lives is a fact for the log; written while
	// master.key is still there to open the database with.
	if err := auditKeyPlace(cfg, "keys.master_bound", "tpm"); err != nil {
		fmt.Fprintf(out, "warning: the binding could not be recorded in the audit log: %v\n", err)
	}
	if err := removeKeyFile(keyPath); err != nil {
		return fmt.Errorf("bind-key: the key is bound and the server runs with it, but %s could not be removed: %w; remove it by hand", keyPath, err)
	}
	bindStep("file removed")
	fmt.Fprintf(out, "The master key is bound to this machine's TPM, and %s is gone. %s Keep it safe, off this box.\n", keyPath, lostTPM)
	return nil
}

// healthyWithTPM waits until the server started after since says that its key
// came from the TPM, and is ready.
func healthyWithTPM(ctx context.Context, stateDir string, since time.Time) error {
	deadline := bindClock.Now().Add(bindWait)
	var last error
	for {
		src, err := masterkey.ReadSource(stateDir)
		switch {
		case err != nil:
			last = err
		case src.At.Before(since):
			last = errors.New("it hasn't started again yet")
		case src.From != masterkey.FromTPM:
			return fmt.Errorf("it started with the key from %s", src.From)
		default:
			p, err := startup.Read(stateDir)
			if err == nil && p.Phase == startup.Ready && !p.UpdatedAt.Before(since) {
				return nil
			}
			if err == nil && p.Phase == startup.Failed && !p.UpdatedAt.Before(since) {
				return errors.New("its start failed")
			}
			last = errors.New("it isn't ready yet")
		}
		if !bindClock.Now().Before(deadline) {
			return fmt.Errorf("after %s: %v", bindWait, last)
		}
		if err := bindClock.Sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}

// removeKeyFile removes a key file: it is first renamed aside, to a name no
// reader looks at, then overwritten with zeros, flushed and removed. So a stop
// at any point never leaves zeros, or a key half gone, under the key's name.
// (On an SSD or a copy-on-write file system the old blocks may stay all the
// same: install.md says so.)
func removeKeyFile(path string) error {
	aside := asideName(path)
	if err := renameInFolder(path, aside); err != nil {
		return err
	}
	if err := syncFolder(filepath.Dir(path)); err != nil {
		return err
	}
	keyFileStep("key file aside")
	return eraseAside(aside)
}

// asideName is where removeKeyFile puts path before it erases it.
func asideName(path string) string {
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".removing")
}

// eraseAside overwrites a file set aside with zeros and removes it, through
// the folder: a link put at its name is removed, never written through, and a
// file larger than a key is removed unwritten (safefile.EraseAtMost): root
// never writes more than a key's size into the server's folder.
func eraseAside(aside string) error {
	d, err := safefile.OpenDir(filepath.Dir(aside))
	if err != nil {
		return err
	}
	defer d.Close()
	keyFileStep("key file zeroed")
	return d.EraseAtMost(filepath.Base(aside), secrets.KeySize)
}

// finishRemovals erases the key files that a stopped removeKeyFile set aside
// in dir: their removal was decided before it was stopped. It returns the
// files it erased. One removed without being overwritten (it had another
// name, a hard link, which root never writes through, or held more than a
// key) is erased too, and
// said in an error that is safefile.ErrNotOverwritten: a warning, no reason
// to stop.
func finishRemovals(dir string) (erased []string, err error) {
	var unwritten []error
	for _, n := range []string{masterKeyFile, secrets.NextMasterKeyFile} {
		aside := asideName(filepath.Join(dir, n))
		if _, err := os.Lstat(aside); errors.Is(err, os.ErrNotExist) {
			continue
		}
		switch err := eraseAside(aside); {
		case errors.Is(err, safefile.ErrNotOverwritten) && !fileExists(aside):
			unwritten = append(unwritten, err)
		case err != nil:
			return erased, fmt.Errorf("erase %s, which a stopped run set aside: %w", aside, err)
		}
		erased = append(erased, aside)
	}
	return erased, errors.Join(unwritten...)
}

// keyFileStep is bindAt and rotateAt, for the steps of removeKeyFile.
func keyFileStep(name string) {
	bindStep(name)
	rotateStep(name)
}

// unbindKey is bind-key --undo: master.key is written back from the recovery
// key, which must open the database, and the TPM is used no more. It works on
// a machine whose TPM was reset or replaced, and on a disk moved to another.
func unbindKey(ctx context.Context, cfg *config.Server, env masterkey.Env, out io.Writer) error {
	dir := cfg.StateDir
	keyPath := filepath.Join(dir, masterKeyFile)
	fmt.Fprintln(out, "Type the recovery key: master.key is written back from it.")
	line, err := readRecoveryKey()
	var key []byte
	if err == nil {
		key, err = secrets.MasterKeyFromRecovery(line)
	}
	if err != nil {
		return fmt.Errorf("bind-key --undo: %w. Nothing was changed", err)
	}
	defer clear(key)
	o := dbOptions(key)
	if next, err := readKeyFile(filepath.Join(dir, secrets.NextMasterKeyFile)); err == nil {
		o.MasterNext = next
	}
	if err := safefile.PlainFile(filepath.Join(dir, stateDB)); err != nil {
		return fmt.Errorf("bind-key --undo: the state database: %w. Nothing was changed", err)
	}
	if err := store.CheckKey(ctx, filepath.Join(dir, stateDB), o); err != nil {
		return fmt.Errorf("bind-key --undo: %w: it is not the recovery key of this state database. Nothing was changed", err)
	}
	if have, err := readKeyFile(keyPath); err == nil {
		same := subtle.ConstantTimeCompare(have, key) == 1
		clear(have)
		if !same {
			return fmt.Errorf("bind-key --undo: %s is there and is another key; nothing was changed", keyPath)
		}
	} else {
		if b, rerr := readStateFile(keyPath, secrets.KeySize); rerr == nil && len(b) == secrets.KeySize && secrets.IsZeroKey(b) {
			// What a stopped overwrite left: never a key.
			if err := safefile.Remove(keyPath); err != nil {
				return fmt.Errorf("bind-key --undo: %w. Nothing was changed", err)
			}
		}
		// A new file in the folder, given the folder's owner through its
		// descriptor and only then named master.key: no name in the folder
		// is ever chowned, nor written through.
		if err := writeKeyLikeFolder(dir, masterKeyFile, key); err != nil {
			return fmt.Errorf("bind-key --undo: %w. Nothing was changed", err)
		}
		if err := syncFolder(dir); err != nil {
			return fmt.Errorf("bind-key --undo: %w", err)
		}
	}
	bindStep("file written")
	var errs []error
	for _, p := range []string{masterkey.DropIn(), filepath.Join(dir, masterkey.BoundFile), masterkey.CredPath} {
		if err := safefile.Remove(p); err != nil {
			errs = append(errs, err)
		}
	}
	if err := rotateSystemd.Systemctl(ctx, "daemon-reload"); err != nil {
		errs = append(errs, err)
	}
	if err := rotateSystemd.Systemctl(ctx, "restart", units.Server); err != nil {
		errs = append(errs, err)
	}
	if err := auditKeyPlace(cfg, "keys.master_unbound", "file"); err != nil {
		fmt.Fprintf(out, "warning: taking the key back from the TPM could not be recorded in the audit log: %v\n", err)
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("bind-key --undo: %s is back, but: %w; run it again", keyPath, err)
	}
	fmt.Fprintf(out, "%s is back, and the TPM is used no more; the server was restarted with the file.\n", keyPath)
	return nil
}

// auditKeyPlace writes action to the platform's audit log, signed as the
// server's own entries are: the master key now lives in to ("tpm" or "file").
// It names no key.
func auditKeyPlace(cfg *config.Server, action, to string) error {
	_, st, log, err := openStateDir(cfg)
	if err != nil {
		return err
	}
	defer func() {
		st.Close()
		ownDatabaseFiles(cfg.StateDir)
	}()
	_, err = log.Append(context.Background(), audit.Entry{OrgID: platformAuditOrg, Actor: "sheerglassd bind-key", Action: action, Target: masterKeyFile,
		Data: map[string]any{"to": to}})
	return err
}

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// replaceCredential puts key into the TPM's credential in place of the one
// there: encrypted beside it, opened again and compared, then renamed over it.
func replaceCredential(ctx context.Context, env masterkey.Env, key []byte) error {
	tmp := masterkey.CredPath + ".new"
	os.Remove(tmp)
	if err := env.Creds.Encrypt(ctx, masterkey.CredName, key, tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	got, err := env.Creds.Decrypt(ctx, masterkey.CredName, tmp)
	same := err == nil && subtle.ConstantTimeCompare(got, key) == 1
	clear(got)
	if !same {
		os.Remove(tmp)
		return errors.New("systemd can't open what it encrypted")
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, masterkey.CredPath); err != nil {
		return err
	}
	return syncFolder(filepath.Dir(masterkey.CredPath))
}
