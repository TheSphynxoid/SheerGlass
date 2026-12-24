package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/term"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// maxSecretLine bounds what restore reads for the recovery key or a
// repository password.
const maxSecretLine = 4096

// restoreSelf is backup.RestoreSelf; tests replace it.
var restoreSelf = backup.RestoreSelf

// runRestore rebuilds a lost box's control plane state from its off-box
// backup: on a box where init never ran, it reads the recovery key on
// stdin, restores the newest state snapshot (or --snapshot) of the default
// organisation from --repo into the state directory, writes the master key
// back from the recovery key, and checks the key opens the restored vault
// (before anything is migrated).
// Nothing is left behind when a step fails.
func runRestore(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	repo := fs.String("repo", "", "the state backup's restic repository (backup.self_target's repo, as you noted it beside the recovery key)")
	snapshot := fs.String("snapshot", "", "the snapshot id to restore (default: the newest state snapshot)")
	pwFile := fs.String("repo-password-file", "", "open the repository with the self target's own password, read from this file, instead of the recovery key's (for a repository whose state backups never ran on a release with the recovery key); the recovery key is still read on stdin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("restore: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	if *repo == "" {
		return errors.New("restore: --repo is required: the state backup's restic repository")
	}
	if *snapshot != "" && !backup.ValidSnapshotID(*snapshot) {
		return fmt.Errorf("restore: --snapshot %q is not a snapshot id", *snapshot)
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
	noState := func() error {
		found, err := existing(append(slices.Clone(dbFiles), keyPath)...)
		if err == nil && len(found) > 0 {
			err = fmt.Errorf("%s already exists: restore runs only on a box with no state (where init never ran); "+
				"move the state directory aside first if you mean to replace it", found[0])
			// A restore that was stopped leaves both.
			if tmp, terr := existing(backup.RestoreTemp(dbPath)); terr == nil && len(tmp) > 0 {
				err = fmt.Errorf("%w (%s is there too: a restore is running, or was stopped and left both)", err, tmp[0])
			}
		}
		if err != nil {
			return fmt.Errorf("restore: %w", err)
		}
		return nil
	}
	if err := noState(); err != nil {
		return err
	}
	var password string
	if *pwFile != "" {
		b, err := os.ReadFile(*pwFile)
		if err != nil {
			return fmt.Errorf("restore: read --repo-password-file: %w", err)
		}
		if password = strings.TrimRight(string(b), "\r\n"); password == "" {
			return errors.New("restore: --repo-password-file is empty")
		}
	}
	line, err := readRecoveryKey()
	if err != nil {
		return fmt.Errorf("restore: read the recovery key on stdin: %w", err)
	}
	master, err := secrets.MasterKeyFromRecovery(line)
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	// Again: the key may have taken a while to type, and another init or
	// restore may be done by now.
	if err := noState(); err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	ctx := context.Background()
	// What this run made, and so may remove when it fails. RestoreSelf and
	// WriteMasterKey refuse a file that is there, and remove their own when
	// they fail.
	var made []string
	done := false
	defer func() {
		if !done {
			for _, p := range made {
				os.Remove(p)
			}
		}
	}()
	r := &backup.Restic{Runner: backup.ExecRunner{Path: cfg.ResticPath}, DataRoot: cfg.StateDir, Unit: backup.Shell}
	snap, err := restoreSelf(ctx, r, *repo, master, password, cfg.OrgDefault, *snapshot, dbPath)
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	if made, err = ownedFiles(dbFiles); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	// Before a migration, which would fail on the wrong key later and less
	// clearly.
	if err := store.CheckKey(ctx, dbPath, dbOptions(master)); errors.Is(err, store.ErrWrongMasterKey) {
		return errors.New("restore: the recovery key does not decrypt the restored database: is it this box's recovery key? " +
			"If it is, the box's master key was replaced before this snapshot was taken, and the snapshot opens only with that other key: " +
			"try an older one (--snapshot); see \"The master key is not the recovery key's\" in docs/install.md")
	} else if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	if err := secrets.WriteMasterKey(keyPath, master); err != nil { // it flushes the folder, the database's name too
		return fmt.Errorf("restore: %w", err)
	}
	made = append(made, keyPath)
	checked, err := checkRestoredVault(ctx, dbPath, master, cfg.OrgDefault)
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	done = true
	noteRestore(ctx, out, cfg.StateDir, restoreWentBackCopy, dbPath, snap.Short)
	fmt.Fprintf(out, `Restored the SheerGlass state from snapshot %s (taken %s) into %s.
The master key was written back from the recovery key to %s, and %s.

Next, on this box:
  1. Give the state to the server's user: chown -R sheerglass:sheerglass %s && chmod -R go= %s
  2. Mint the box token: sudo sheerglassd box-token
  3. Start the server: sudo systemctl start sheerglassd. Its TLS key is new, so the pin is too
     (sudo -u sheerglass sheerglassd tls fingerprint): sign in again with the new pin.
  4. Re-register each lost node: sudo -u sheerglass sheerglassd join-token --replace <node>, then
     sheerglass-agent join on the new machine. Redeploy the apps.
  5. Restore each resource's data from its off-box target:
     sheerglass backup restore <app>/<resource> --from <target> --replace
  6. Have the audit log signed again: the signing key is in no backup, and entries written since the
     backup are gone, so "sheerglass audit --verify" reports it until a person accepts it:
     sudo -u sheerglass sheerglassd audit-accept --reason "restored the backup of ..."
See "Recovering a lost box" in docs/install.md.
`, snap.Short, snap.Time.UTC().Format("2006-01-02 15:04 UTC"), dbPath, keyPath, checked, cfg.StateDir, cfg.StateDir)
	return nil
}

// noteRestore puts the audit log's files of before aside and says what the
// restore replaced (audit.NoteRestore): the heads, and the entries they named
// that the restored database lacks. The restore is done by then: a failure
// here is said, and changes nothing about it.
// restoreWentBackCopy is where restore keeps root's copy of its record; tests
// move it.
var restoreWentBackCopy = filepath.Join(updateStateDir, audit.WentBackFile)

func noteRestore(ctx context.Context, out io.Writer, stateDir, rootCopy, dbPath, snapshot string) {
	ends, err := store.AuditLogEnds(ctx, dbPath, false)
	if err != nil {
		fmt.Fprintf(out, "warning: where the restored audit logs end can't be read: %v\n", err)
	}
	w, err := audit.NoteRestore(stateDir, rootCopy, snapshot, ends, time.Now())
	if err != nil {
		fmt.Fprintf(out, "warning: the audit log's files of before could not all be put aside, or %s not written: %v\n", audit.WentBackFile, err)
	}
	switch {
	case len(w.HeadsBefore) == 0:
		fmt.Fprintln(out, "The audit log: no heads of it were here, as on a lost box, so nothing names the entries written after the snapshot.")
	default:
		fmt.Fprintln(out, "The audit log: the restore replaces these heads of it:")
		for _, h := range w.HeadsBefore[:min(len(w.HeadsBefore), 20)] {
			fmt.Fprintf(out, "  %s\n", h)
		}
		for _, r := range w.Lost[:min(len(w.Lost), 20)] {
			fmt.Fprintf(out, "  entries %d to %d of the log of %s are not in the snapshot\n", r.From, r.To, store.Printed(r.Org))
		}
	}
	for _, p := range w.PutAside {
		fmt.Fprintf(out, "  put aside: %s\n", p)
	}
	fmt.Fprintf(out, "%s in %s says so. Nothing is signed until the break is accepted (step 6).\n\n", audit.WentBackFile, stateDir)
}

// checkRestoredVault opens the restored database (running any migration
// this release adds) and checks the master key decrypts the vault: the
// self target's password, or failing a self target the local target's.
// It says what it checked.
func checkRestoredVault(ctx context.Context, dbPath string, master []byte, org string) (string, error) {
	st, err := store.Open(dbPath, dbOptions(master))
	if err != nil {
		return "", fmt.Errorf("open the restored database: %w", err)
	}
	defer st.Close()
	checked, err := checkVault(ctx, st, dbPath, master, org)
	if err != nil || !st.EncryptedNow() {
		return checked, err
	}
	// A snapshot from before v0.20.0, encrypted by this open: its old plain
	// text is scrubbed now, as the server's first start may leave it (an
	// update's start scrubs only what it encrypted itself).
	if err := st.Scrub(ctx, true, nil); err != nil {
		return checked + "; the plain text of before v0.20.0 it held is left to the server's next start (or `sudo -u sheerglass sheerglassd scrub`): " + err.Error(), nil
	}
	return checked + "; the plain text of before v0.20.0 it held was removed", nil
}

// checkVault is checkRestoredVault's check, on the opened st.
func checkVault(ctx context.Context, st *store.Store, dbPath string, master []byte, org string) (string, error) {
	log := newLog(st, filepath.Dir(dbPath), master)
	vault := secrets.New(log)
	snap, err := settings.NewStore(vault, log).Snapshot(ctx, systemSettings(st, org))
	if err != nil {
		return "", fmt.Errorf("read the restored settings: %w", err)
	}
	names := []string{}
	if t, ok := backup.SelfTargetConf(snap.Backup); ok {
		names = append(names, t.PasswordSecret)
	}
	names = append(names, backup.LocalPasswordSecret)
	for _, n := range names {
		_, err := vault.Resolve(ctx, systemSettings(st, org), backup.PlatformApp, n)
		switch {
		case err == nil:
			return "it decrypts the restored vault (checked on " + backup.PlatformApp + "/" + n + ")", nil
		case errors.Is(err, store.ErrNotFound):
			continue
		case errors.Is(err, secrets.ErrDecrypt):
			return "", errors.New("the recovery key does not decrypt the restored vault: is it this box's recovery key?")
		default:
			return "", err
		}
	}
	return "the restored vault holds no backup password to check it against", nil
}

// readRecoveryKey reads the recovery key: from the terminal without echo,
// or one line of stdin.
func readRecoveryKey() (string, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(promptOut, "Recovery key: ")
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(promptOut)
		if err != nil {
			return "", err
		}
		if s := strings.TrimSpace(string(b)); s != "" {
			return s, nil
		}
		return "", errors.New("nothing was given")
	}
	return readSecretLine(stdin)
}

// readSecretLine reads one line (at most maxSecretLine bytes) from r.
func readSecretLine(r io.Reader) (string, error) {
	sc := bufio.NewScanner(io.LimitReader(r, maxSecretLine+1))
	sc.Buffer(make([]byte, 0, 256), maxSecretLine+1)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return "", err
		}
		return "", errors.New("nothing was given")
	}
	line := strings.TrimSpace(sc.Text())
	if line == "" {
		return "", errors.New("nothing was given")
	}
	return line, nil
}
