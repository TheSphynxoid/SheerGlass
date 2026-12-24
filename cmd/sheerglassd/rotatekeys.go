package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/masterkey"
	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/units"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// What rotate-keys uses of the box; tests replace them.
var (
	rotateLockFile = upgrade.LockFile
	rotateSystemd  interface {
		Systemctl(ctx context.Context, args ...string) error
	} = upgrade.Systemctl{}
	rotateAsRoot = func() bool { return os.Geteuid() == 0 }
	newMasterKey = secrets.NewMasterKey
	// rotateChown gives files the owner of the state folder (the server's
	// user).
	rotateChown = upgrade.ChownLike
	// rotateAt, when set, is called at each step of rotate-keys --master.
	rotateAt func(step string)
)

func rotateStep(name string) {
	if rotateAt != nil {
		rotateAt(name)
	}
}

// rotateBatch is how many values one transaction of rotate-keys seals again:
// a write of the server waits for at most one batch.
const rotateBatch = 50

// rotationActor is who rotate-keys is in the audit log: a person on the box.
const rotationActor = "sheerglassd"

// runRotateKeys is `sheerglassd rotate-keys [--master]`.
func runRotateKeys(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("rotate-keys", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	master := fs.Bool("master", false, "rotate the master key itself (as root); a new recovery key replaces the old one")
	backups := fs.String("backups", defaultBackups, "where upgrades copy the current release aside (--master)")
	keepOld := fs.Bool("keep-old-recovery", false, "with --master: leave the old recovery key's restic key on the state repository, so that it alone still opens it")
	adopt := fs.Bool("adopt-next", false, "with --master: go on with a master.key.next that this box's root has no record of starting (a rotation begun by hand, or by a release before v0.20.2), "+
		"after showing its recovery key and having it typed back")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keepOld && !*master {
		return fmt.Errorf("rotate-keys: --keep-old-recovery goes with --master\n%s", usage)
	}
	if *adopt && !*master {
		return fmt.Errorf("rotate-keys: --adopt-next goes with --master\n%s", usage)
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("rotate-keys: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		return fmt.Errorf("rotate-keys: %w", err)
	}
	if *master {
		return rotateMaster(context.Background(), cfg, *cfgPath, *backups, *keepOld, *adopt, out)
	}
	return rotateDataKeys(context.Background(), cfg, *cfgPath, out)
}

// rotateDataKeys replaces every data key but the hash key, and seals every
// value again with the new ones, 50 to a transaction, while the server runs.
// A run that is stopped is finished by the next one, or by the server, at its
// start and once a minute.
func rotateDataKeys(ctx context.Context, cfg *config.Server, cfgPath string, out io.Writer) error {
	asRoot := rotateAsRoot()
	if !asRoot {
		if err := ownState(cfg.StateDir); err != nil {
			return fmt.Errorf("rotate-keys: %w", err)
		}
	}
	_, st, log, err := openState(cfgPath)
	if err != nil {
		return fmt.Errorf("rotate-keys: %w", err)
	}
	defer func() {
		st.Close()
		if asRoot {
			ownDatabaseFiles(cfg.StateDir)
		}
	}()
	started, err := st.StartRotation(ctx)
	if err != nil {
		return fmt.Errorf("rotate-keys: %w", err)
	}
	state, err := st.RotationState(ctx)
	if err != nil {
		return fmt.Errorf("rotate-keys: %w", err)
	}
	if state.Rotated > 0 {
		// Once for each rotation, also when a run was killed before it.
		since := strconv.FormatInt(state.Since.UnixNano(), 10)
		if err := auditOnce(ctx, st, log, "keys.rotated", "data_keys", map[string]any{"keys": state.Rotated, "since": since}, "since"); err != nil {
			fmt.Fprintf(out, "warning: the rotation could not be recorded in the audit log: %v\n", err)
		}
	}
	if started {
		fmt.Fprintf(out, "%d data keys were replaced by new ones (the hash key stays). Every value is now encrypted again with the new keys.\n", state.Rotated)
	} else if state.Rotated > 0 {
		fmt.Fprintf(out, "A rotation of the data keys from %s is unfinished: it goes on.\n", state.Since.UTC().Format("2006-01-02 15:04 UTC"))
	} else {
		fmt.Fprintln(out, "There are no data keys to rotate.")
		return nil
	}
	return finishDataRotation(ctx, st, out)
}

// finishDataRotation seals values again until no rotated key is left.
func finishDataRotation(ctx context.Context, st *store.Store, out io.Writer) error {
	shown := int64(-1)
	for {
		left, err := st.RotateStep(ctx, rotateBatch)
		if errors.Is(err, store.ErrRotationStuck) {
			return fmt.Errorf("rotate-keys: %w. Everything else is under the new keys. Those values may open again once a damaged row is put back from a backup; "+
				"until then their old keys stay in the database", err)
		}
		if err != nil {
			return fmt.Errorf("rotate-keys: %w (run it again to go on: nothing is lost)", err)
		}
		if left == 0 {
			fmt.Fprintln(out, "Done: every value is under the new keys, and the old keys are deleted.")
			return nil
		}
		if shown < 0 || shown-left >= 1000 {
			fmt.Fprintf(out, "about %d values left\n", left)
			shown = left
		}
	}
}

// platformAuditOrg is the audit log of the box itself (api's platformOrg).
const platformAuditOrg = "_platform"

// ownDatabaseFiles gives the database's files that root may have made the
// state folder's owner, so that the server can open them.
func ownDatabaseFiles(stateDir string) {
	db := filepath.Join(stateDir, stateDB)
	_ = upgrade.ChownLike(stateDir, db, db+"-wal", db+"-shm")
}

// rotateMaster is rotate-keys --master: a new master key, and with it a new
// recovery key. The order keeps every value open whatever stops it:
//
//  1. master.key.next is written and flushed; the server, restarted, opens
//     with either key from now on.
//  2. The person types the new recovery key back: nothing is wrapped with a
//     key whose recovery key nobody has.
//  3. The data keys are wrapped with it, in one transaction, with a new hash
//     key and new data keys.
//  4. The old key is kept in master.key.old.enc, encrypted with the new one,
//     and flushed; then master.key.next takes master.key's place.
//  5. The server is restarted with the new key alone.
//  6. Each upgrade backup gets the key its database opens with, encrypted
//     with the new key, and then its files are rewrapped (RewrapBackups).
//  7. master.key.old.enc goes once every backup is done.
//  8. The values are sealed again with the new data keys (finishRenewedKeys).
//
// Step 3 also makes a new hash key and new data keys under the new key
// (store.RenewKeys), and step 4 retires the old recovery key: the next state
// backup takes its restic key off the state repository, unless keepOld
// (--keep-old-recovery).
//
// A run that was stopped is finished by the next one, which says so. It holds
// the upgrade's lock throughout: two rewraps of one file would damage it.
//
// Root records the rotation it starts, by its new key's id, in its own
// folder backups (upgrade.NoteRotationStarted) before it writes
// master.key.next, which the server's user could write as well: a run goes
// on only with the key root started with. One it has no record of is
// refused, unless adopt (--adopt-next), which shows that key's recovery key
// and has it typed back, whatever was done with it already.
func rotateMaster(ctx context.Context, cfg *config.Server, cfgPath, backups string, keepOld, adopt bool, out io.Writer) error {
	if !rotateAsRoot() {
		return errors.New("rotate-keys --master: run it as root (sudo): it changes the master key's files and the upgrade backups")
	}
	release, err := upgrade.TryLock(rotateLockFile)
	if errors.Is(err, upgrade.ErrLocked) {
		err = errors.New("an upgrade, a rollback or another rotation is running on this box")
	}
	if err != nil {
		return fmt.Errorf("rotate-keys --master: %w; run it again when that has ended. Nothing was changed", err)
	}
	defer release()
	dir := cfg.StateDir
	keyPath := filepath.Join(dir, masterKeyFile)
	nextPath := filepath.Join(dir, secrets.NextMasterKeyFile)
	oldPath := filepath.Join(dir, secrets.OldMasterKeyFile)
	// A bind-key (or its --undo) stopped half way leaves both master.key and
	// the binding: which key the server starts with then depends on how far
	// it got, and a rotation would put the new key in one and leave the old
	// in the other.
	if fileExists(keyPath) && fileExists(filepath.Join(dir, masterkey.BoundFile)) {
		return fmt.Errorf("rotate-keys --master: %s is there beside %s: a `sheerglassd bind-key` (or its --undo) was stopped half way. "+
			"Run `sudo sheerglassd bind-key` again to finish binding the key to the TPM, or `sudo sheerglassd bind-key --undo` to stop using it, "+
			"then rotate. Nothing was changed", keyPath, filepath.Join(dir, masterkey.BoundFile))
	}
	// Every key file there is the server's: a run killed before it gave one
	// its owner left it root's, which the server can't read.
	if err := rotateChown(dir, keyPath, nextPath, oldPath); err != nil {
		return fmt.Errorf("rotate-keys --master: give the key files the owner of %s: %w. Nothing was changed", dir, err)
	}
	if _, err := finishRemovals(dir); errors.Is(err, safefile.ErrNotOverwritten) {
		fmt.Fprintf(out, "warning: %v\n", err)
	} else if err != nil {
		return fmt.Errorf("rotate-keys --master: %w", err)
	}
	in := bufio.NewReader(stdin)
	u := &upgrade.Upgrader{Paths: upgrade.Paths{Backups: backups, MasterKey: keyPath, StateDB: filepath.Join(dir, stateDB)}, Log: out, DBOptions: dbOptions}

	var current, old []byte
	_, nextErr := os.Lstat(nextPath)
	if b, err := readStateFile(oldPath, maxOldKeyFile); err == nil && errors.Is(nextErr, os.ErrNotExist) {
		// Only the backups were left to do.
		if current, err = upgrade.LoadMasterKey(keyPath); err != nil {
			return fmt.Errorf("rotate-keys --master: %w", err)
		}
		defer clear(current)
		if old, err = upgrade.OpenOldMasterKey(b, current); err != nil {
			return fmt.Errorf("rotate-keys --master: %s: %w; it holds the old master key, which the upgrade backups still need. Nothing was changed", oldPath, err)
		}
		defer clear(old)
		// The key in place and the old key's file are both the server's
		// user's to write: root goes on only with a key it started the
		// rotation with, or one whose recovery key is typed back now.
		started, err := upgrade.RotationStartedWith(backups, current)
		if err != nil {
			return fmt.Errorf("rotate-keys --master: read root's record of the rotation in %s: %w. Nothing was changed", backups, err)
		}
		if !started && !adopt {
			return fmt.Errorf("rotate-keys --master: %s is there, but this box's root started no rotation with the master key in place (%s has no record of it). "+
				"Unless you began one yourself, by hand or with a release before v0.20.2, someone with the server's user may have put that key there, "+
				"and finishing would move the upgrade backups to a key they know. Nothing was changed. "+
				"See \"A rotation root did not start\" in docs/install.md: once you know where it came from, go on with --adopt-next, which shows the key's recovery key first",
				oldPath, backups)
		}
		fmt.Fprintln(out, "A rotation of the master key is unfinished: the new key is in place, and the upgrade backups are moved to it now.")
		if err := confirm(in, out, "Type yes to finish it: "); err != nil {
			return err
		}
		if !started {
			if err := showAndTypeBack(in, out, current); err != nil {
				return fmt.Errorf("rotate-keys --master: %w. Nothing was changed", err)
			}
			if err := upgrade.NoteRotationStarted(backups, current); err != nil {
				return fmt.Errorf("rotate-keys --master: record the rotation in %s: %w. Nothing was changed", backups, err)
			}
			if err := upgrade.MarkRecoveryKeyChecked(backups, recoveryKeyNote, current); err != nil {
				fmt.Fprintf(out, "warning: %v\n", err)
			}
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("rotate-keys --master: %w", err)
	} else {
		keys, err := loadMasters(dir)
		if err != nil {
			return fmt.Errorf("rotate-keys --master: %w", err)
		}
		next := keys.next
		resumed := next != nil
		if next == nil {
			fmt.Fprint(out, `This makes a new master key, and with it a new recovery key.

  - The state database and the upgrade backups on this box are moved to the new key.
  - The data keys and the hash key are replaced too: whoever has the old key and a
    copy of the database from before opens nothing written from now on.
  - Off-box backups of the state database taken before now still need the OLD
    recovery key: keep it for as long as you may restore one of them. The next
    state backup takes the old recovery key off the state repository, unless you
    ran this with --keep-old-recovery. That stops only someone who has the old
    recovery key alone: the repository's own master key stays the same. If a key
    may have been seen, also point backup.self_target at a new repository, and
    keep the old one only to restore from.
  - The control plane restarts twice; apps keep running.

`)
			if err := confirm(in, out, "Type yes to rotate the master key: "); err != nil {
				return err
			}
			// Its recovery key is shown below, once the key is on disk.
			if next, _, err = newMasterKey(); err != nil {
				return fmt.Errorf("rotate-keys --master: %w", err)
			}
			if _, err := os.Lstat(nextPath); err == nil {
				return fmt.Errorf("rotate-keys --master: %s is there already; nothing was changed", nextPath)
			}
			if err := upgrade.NoteRotationStarted(backups, next); err != nil {
				return fmt.Errorf("rotate-keys --master: record the rotation in %s: %w; nothing was changed", backups, err)
			}
			if err := writeKeyLikeFolder(dir, secrets.NextMasterKeyFile, next); err != nil {
				return fmt.Errorf("rotate-keys --master: write %s: %w; nothing was changed", nextPath, err)
			}
			rotateStep("next written")
		} else {
			started, err := upgrade.RotationStartedWith(backups, next)
			if err != nil {
				return fmt.Errorf("rotate-keys --master: read root's record of the rotation in %s: %w. Nothing was changed", backups, err)
			}
			if !started && !adopt {
				clear(next)
				return fmt.Errorf("rotate-keys --master: %s is there, but this box's root started no rotation with that key (%s has no record of it). "+
					"Unless you began one yourself, by hand or with a release before v0.20.2, someone with the server's user may have put it there, "+
					"and a rotation would move everything to a key they know. Nothing was changed. "+
					"See \"A rotation root did not start\" in docs/install.md: once you know where it came from, remove the file, or go on with it with --adopt-next",
					nextPath, backups)
			}
			fmt.Fprintln(out, "A rotation of the master key is unfinished: it goes on from where it stopped.")
			if err := confirm(in, out, "Type yes to finish it: "); err != nil {
				return err
			}
			if !started {
				// Adopted: its recovery key is shown and typed back before
				// anything more is done with it, and root records it.
				if err := showAndTypeBack(in, out, next); err != nil {
					return fmt.Errorf("rotate-keys --master: %w. Nothing more was done", err)
				}
				if err := upgrade.NoteRotationStarted(backups, next); err != nil {
					return fmt.Errorf("rotate-keys --master: record the rotation in %s: %w. Nothing more was done", backups, err)
				}
				if err := upgrade.MarkRecoveryKeyChecked(backups, recoveryKeyNote, next); err != nil {
					fmt.Fprintf(out, "warning: %v\n", err)
				}
			}
		}
		current = keys.current
		defer clear(current)
		defer clear(next)
		if resumed && subtle.ConstantTimeCompare(current, next) == 1 {
			// The key in place is the next one already: a bound rotation put
			// it into the credential and was stopped before master.key.next
			// went. The old key is in master.key.old.enc, which stays as it is.
			b, err := readStateFile(oldPath, maxOldKeyFile)
			if err != nil {
				return fmt.Errorf("rotate-keys --master: the new key is in place, but %s can't be read: %w", oldPath, err)
			}
			if old, err = upgrade.OpenOldMasterKey(b, current); err != nil {
				return fmt.Errorf("rotate-keys --master: %s: %w", oldPath, err)
			}
			defer clear(old)
			if err := removeKeyFile(nextPath); err != nil {
				return fmt.Errorf("rotate-keys --master: %w; run it again", err)
			}
			rotateStep("new key in place")
		} else {
			if err := rotateDatabase(ctx, cfgPath, cfg, current, next, keepOld, in, out, oldPath, nextPath, keyPath, backups); err != nil {
				return err
			}
			current, old = next, current
		}
	}
	if err := u.RewrapBackups(ctx, old, current); err != nil {
		return fmt.Errorf("rotate-keys --master: the new master key is in place, but not every upgrade backup is moved to it yet: %w. "+
			"The old key is kept in %s, encrypted with the new one, until they are: run `sudo sheerglassd rotate-keys --master` again", err, oldPath)
	}
	rotateStep("backups rewrapped")
	// A running server that still seals with the old key would write its next
	// signing key under a key that is gone once the old key's file is: it is
	// kept until the server has started with the new one.
	if err := serverSealsWith(dir, current); err != nil {
		return fmt.Errorf("rotate-keys --master: the new master key is in place, but %w. The old key is kept in %s, encrypted with the new one: "+
			"restart the server (sudo systemctl restart %s), then run `sudo sheerglassd rotate-keys --master` again", err, oldPath, units.Server)
	}
	// Again, before the old key goes: the server may have moved the signing
	// key under the old one in between.
	if err := rewrapAuditKeysAt(ctx, cfgPath, dir, current, old, out); err != nil {
		return fmt.Errorf("rotate-keys --master: the new master key is in place, but %w. "+
			"The old key is kept in %s, encrypted with the new one: run `sudo sheerglassd rotate-keys --master` again", err, oldPath)
	}
	if err := safefile.Remove(oldPath); err != nil {
		return fmt.Errorf("rotate-keys --master: remove %s: %w", oldPath, err)
	}
	if err := syncFolder(dir); err != nil {
		return fmt.Errorf("rotate-keys --master: %w", err)
	}
	rotateStep("old key removed")
	// The key is the recovery key's only when root started the rotation with
	// it (its recovery key was typed back before anything was wrapped with
	// it) or it was adopted (typed back above; recorded the same way).
	if started, err := upgrade.RecoveryKeyCheckedFor(backups, current); err != nil {
		fmt.Fprintf(out, "warning: root's record of the recovery key can't be read (%v); the key in place is not noted as your recovery key's: run `sudo sheerglassd check-recovery-key`\n", err)
	} else if !started {
		fmt.Fprintln(out, "warning: root has no record of the recovery key of the key in place being typed back; it is not noted as your recovery key's: run `sudo sheerglassd check-recovery-key`")
	} else if err := upgrade.MarkRecoveryKeyChecked(backups, recoveryKeyNote, current); err != nil {
		fmt.Fprintf(out, "warning: %v\n", err)
	}
	if err := upgrade.ForgetRotationStarted(backups); err != nil {
		fmt.Fprintf(out, "warning: %v\n", err)
	}
	if err := finishRenewedKeys(ctx, cfgPath, dir, out); err != nil {
		fmt.Fprintf(out, "warning: %v; the server finishes it by itself, once a minute\n", err)
	}
	holder := keyPath
	if fileExists(filepath.Join(dir, masterkey.BoundFile)) {
		holder = masterkey.CredPath + " (with this machine's TPM)"
	}
	fmt.Fprintf(out, "The master key is rotated. Only %s and the new recovery key open the state database and the upgrade backups on this box. "+
		"Off-box state backups from before the rotation need the old recovery key.\n", holder)
	return nil
}

// finishRenewedKeys seals every value again with the data keys that RenewKeys
// made, as rotate-keys does; the server does the same once a minute.
func finishRenewedKeys(ctx context.Context, cfgPath, stateDir string, out io.Writer) (err error) {
	_, st, _, err := openState(cfgPath)
	if err != nil {
		return fmt.Errorf("the values are sealed again with the new data keys later: %w", err)
	}
	defer func() {
		if cerr := st.Close(); err == nil && cerr != nil {
			err = cerr
		}
		ownDatabaseFiles(stateDir)
	}()
	state, err := st.RotationState(ctx)
	if err != nil || state.Rotated == 0 {
		return err
	}
	fmt.Fprintf(out, "%d data keys were replaced by new ones, and the hash key too. Every value is now encrypted again with the new keys.\n", state.Rotated)
	return finishDataRotation(ctx, st, out)
}

// rotateDatabase is steps 1 to 5 of rotateMaster, with current and next.
func rotateDatabase(ctx context.Context, cfgPath string, cfg *config.Server, current, next []byte, keepOld bool, in *bufio.Reader, out io.Writer,
	oldPath, nextPath, keyPath, backups string) (err error) {
	_, st, log, err := openState(cfgPath)
	if err != nil {
		return fmt.Errorf("rotate-keys --master: %w", err)
	}
	defer func() {
		if cerr := st.Close(); err == nil && cerr != nil {
			err = cerr
		}
		ownDatabaseFiles(cfg.StateDir)
	}()
	wrapped, err := st.KeysWrappedBy(ctx, next)
	if err != nil {
		return fmt.Errorf("rotate-keys --master: %w", err)
	}
	if !wrapped {
		// The data keys are replaced with the master key, in one transaction:
		// an unfinished rotation of theirs goes first, as its new keys may be
		// in a copy of the database from before.
		if state, err := st.RotationState(ctx); err != nil {
			return fmt.Errorf("rotate-keys --master: %w", err)
		} else if state.Rotated > 0 {
			fmt.Fprintf(out, "A rotation of the data keys from %s is unfinished: it is finished first.\n", state.Since.UTC().Format("2006-01-02 15:04 UTC"))
			if err := finishDataRotation(ctx, st, out); err != nil {
				return fmt.Errorf("%w. Nothing is under the new master key yet", err)
			}
		}
		// Nothing is under the new key yet: its recovery key is shown, and
		// typed back, before anything is.
		if err := showAndTypeBack(in, out, next); err != nil {
			return fmt.Errorf("rotate-keys --master: %w. Nothing is under the new key yet; run this again, which shows it again", err)
		}
		// From here the owner holds the new key's recovery key: the server
		// compares its key with this note (it knows both keys meanwhile).
		if err := upgrade.MarkRecoveryKeyChecked(backups, recoveryKeyNote, next); err != nil {
			fmt.Fprintf(out, "warning: %v\n", err)
		}
		// The server opens with either key once it has read both.
		if err := rotateSystemd.Systemctl(ctx, "try-restart", units.Server); err != nil {
			return fmt.Errorf("rotate-keys --master: restart the server, so that it reads the new key: %w; nothing is under the new key yet: run this again", err)
		}
		rotateStep("server knows both keys")
		// Wrapped with the new key, and a new hash key and new data keys
		// under it, in one transaction.
		if err := st.RenewKeys(ctx, next); err != nil {
			return fmt.Errorf("rotate-keys --master: %w; run it again", err)
		}
	}
	if wrapped {
		// Taken up again with the data keys under the new key already: its
		// recovery key is shown and typed back unless root recorded that it
		// was, as somebody else may have wrapped them before it ever was.
		checked, err := upgrade.RecoveryKeyCheckedFor(backups, next)
		if err != nil {
			return fmt.Errorf("rotate-keys --master: read root's record of the recovery key in %s: %w", backups, err)
		}
		if !checked {
			if err := showAndTypeBack(in, out, next); err != nil {
				return fmt.Errorf("rotate-keys --master: %w. Run this again, which shows it again", err)
			}
			if err := upgrade.MarkRecoveryKeyChecked(backups, recoveryKeyNote, next); err != nil {
				fmt.Fprintf(out, "warning: %v\n", err)
			}
		}
	}
	rotateStep("data keys rewrapped")
	// Once for each new key, also when a run was killed before it: the key's
	// id is no secret (every backup's manifest has it).
	if id, err := atrest.MasterKey(next); err == nil {
		if err := auditOnce(ctx, st, log, "keys.master_rotated", masterKeyFile, map[string]any{"key_id": id.ID().String()}, "key_id"); err != nil {
			fmt.Fprintf(out, "warning: the rotation could not be recorded in the audit log: %v\n", err)
		}
	}
	// master.key.old.enc is written once, and never over another key than
	// the one it holds: it may be the only copy of the old key on the box.
	if b, err := readStateFile(oldPath, maxOldKeyFile); err == nil {
		kept, err := upgrade.OpenOldMasterKey(b, next)
		same := err == nil && subtle.ConstantTimeCompare(kept, current) == 1
		clear(kept)
		if !same {
			return fmt.Errorf("rotate-keys --master: %s holds another key than the one in use (%v); it is left as it is, and nothing more is done. "+
				"Keep the file and the old recovery key", oldPath, err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		enc, err := upgrade.SealOldMasterKey(current, next)
		if err == nil {
			err = upgrade.WriteAtomic(oldPath, enc, 0o600)
		}
		if err != nil {
			return fmt.Errorf("rotate-keys --master: keep the old key: %w; run it again", err)
		}
	} else {
		return fmt.Errorf("rotate-keys --master: %w", err)
	}
	if err := rotateChown(cfg.StateDir, oldPath); err != nil {
		return fmt.Errorf("rotate-keys --master: give %s its owner: %w; run it again", oldPath, err)
	}
	rotateStep("old key kept")
	// The old recovery key's restic key is taken off the state repository by
	// the next state backup, unless the person keeps it; the ones earlier
	// rotations retired go under the new key, which alone the server will have.
	write := func(p string, b []byte) error {
		if err := upgrade.WriteAtomic(p, b, 0o600); err != nil {
			return err
		}
		return rotateChown(cfg.StateDir, p)
	}
	aside, err := backup.ResealRetired(cfg.StateDir, current, next, write)
	// One that can't be opened is set aside, so that it stops no rotation
	// and no upgrade; its restic key stays on the state repository.
	for _, name := range aside {
		fmt.Fprintf(out, "warning: %s, a recovery key an earlier rotation retired, can't be opened: it is set aside as %s, "+
			"and its restic key stays on the state backup repository\n", name, name+backup.DamagedSuffix)
		if aerr := auditOnce(ctx, st, log, "keys.retired_recovery_set_aside", name, map[string]any{"file": name}, "file"); aerr != nil {
			fmt.Fprintf(out, "warning: setting it aside could not be recorded in the audit log: %v\n", aerr)
		}
	}
	if err != nil {
		return fmt.Errorf("rotate-keys --master: keep the recovery keys earlier rotations retired: %w; run it again", err)
	}
	if !keepOld && subtle.ConstantTimeCompare(current, next) != 1 {
		if err := backup.RetireRecoveryKey(cfg.StateDir, current, next, write); err != nil {
			return fmt.Errorf("rotate-keys --master: retire the old recovery key: %w; run it again", err)
		}
	}
	rotateStep("old recovery key retired")
	// The audit log's signing key goes to the new key now, before the server
	// runs with it alone; the server opens it with either meanwhile.
	if err := rewrapAuditKeys(ctx, st, cfg.StateDir, next, current, out); err != nil {
		return fmt.Errorf("rotate-keys --master: %w; run it again", err)
	}
	rotateStep("audit key moved")
	if fileExists(filepath.Join(cfg.StateDir, masterkey.BoundFile)) && !fileExists(keyPath) {
		// Bound to the TPM: the new key goes into the credential, and the
		// file of the next key goes.
		if err := replaceCredential(ctx, keyEnv(), next); err != nil {
			return fmt.Errorf("rotate-keys --master: put the new key into the TPM's credential: %w; run it again", err)
		}
		rotateStep("credential replaced")
		if err := removeKeyFile(nextPath); err != nil {
			return fmt.Errorf("rotate-keys --master: %w; run it again", err)
		}
	} else if err := renameInFolder(nextPath, keyPath); err != nil {
		return fmt.Errorf("rotate-keys --master: put the new key in place: %w; run it again", err)
	}
	if err := syncFolder(cfg.StateDir); err != nil {
		return fmt.Errorf("rotate-keys --master: %w; run it again", err)
	}
	rotateStep("new key in place")
	if err := rotateSystemd.Systemctl(ctx, "try-restart", units.Server); err != nil {
		fmt.Fprintf(out, "warning: restarting the server with the new key alone: %v; it opens with it at its next start\n", err)
	}
	rotateStep("server restarted")
	return nil
}

// showAndTypeBack shows the recovery key of next and has it typed back.
func showAndTypeBack(in *bufio.Reader, out io.Writer, next []byte) error {
	fmt.Fprintf(out, `
New recovery key (store it OUTSIDE this box, e.g. in a password manager, in place of
the old one; it is the only way to the state database and its backups if this machine
is lost):

    %s

`, secrets.RecoveryKey(next))
	line, err := readRecoveryLine(in)
	var typed []byte
	if err == nil {
		typed, err = secrets.MasterKeyFromRecovery(line)
	}
	if err == nil && subtle.ConstantTimeCompare(typed, next) != 1 {
		err = errors.New("that is not the new recovery key")
	}
	clear(typed)
	return err
}

// serverHoldsState reports whether a server runs on stateDir (serverHoldsLock;
// a test's own in tests).
var serverHoldsState = serverHoldsLock

// serverHoldsLock reports whether a server runs on stateDir: it holds
// serve.lock, under systemd or not. Any error but a free lock counts as one
// that runs.
func serverHoldsLock(stateDir string) bool {
	release, err := lockState(stateDir)
	if err != nil {
		return true
	}
	release()
	return false
}

// serverSealsWith is nil when no server runs, or the one that runs seals new key
// files with current: sealingKeyFile, which it writes at its start, names
// current's id. The file is read only to compare; nothing of it is shown.
func serverSealsWith(stateDir string, current []byte) error {
	if !serverHoldsState(stateDir) {
		return nil // a server that starts reads the new key
	}
	k, err := atrest.MasterKey(current)
	if err != nil {
		return err
	}
	f, err := openStateFile(filepath.Join(stateDir, sealingKeyFile))
	if err == nil {
		defer f.Close()
		b, rerr := io.ReadAll(io.LimitReader(f, 128))
		if rerr == nil && strings.TrimSpace(string(b)) == k.ID().String() {
			return nil
		}
	}
	return errors.New("the running server started before it was, and would seal the audit log's next signing key with the old key")
}

// rewrapAuditKeys encrypts the audit log's key files with to, from from
// (audit.RewrapKeyFiles), with st's write lock. A file that neither key opens
// was lost or damaged before, which the audit check reports: it is said here
// and left, and the rotation goes on.
func rewrapAuditKeys(ctx context.Context, st *store.Store, stateDir string, to, from []byte, out io.Writer) error {
	err := audit.RewrapKeyFiles(ctx, st, stateDir, to, from)
	if errors.Is(err, audit.ErrKeyFileUnopened) {
		fmt.Fprintf(out, "warning: the audit log's signing key opens with neither master key, and is left as it is: %v. "+
			"The audit check reports it; see \"The audit log's signatures\" in docs/install.md\n", err)
		return nil
	}
	if err != nil {
		return fmt.Errorf("the audit log's signing key could not be encrypted with the new master key: %w", err)
	}
	return nil
}

// rewrapAuditKeysAt is rewrapAuditKeys on the state of cfgPath, opened for it.
func rewrapAuditKeysAt(ctx context.Context, cfgPath, stateDir string, to, from []byte, out io.Writer) (err error) {
	_, st, _, err := openState(cfgPath)
	if err != nil {
		return fmt.Errorf("the audit log's signing key could not be moved: %w", err)
	}
	defer func() {
		if cerr := st.Close(); err == nil && cerr != nil {
			err = cerr
		}
		ownDatabaseFiles(stateDir)
	}()
	return rewrapAuditKeys(ctx, st, stateDir, to, from, out)
}

// confirm asks the person to type yes.
func confirm(in *bufio.Reader, out io.Writer, prompt string) error {
	fmt.Fprint(promptOut, prompt)
	s, err := in.ReadString('\n')
	if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
		return errors.New("rotate-keys --master: no answer on stdin; nothing was changed")
	}
	if strings.TrimSpace(s) != "yes" {
		return errors.New("rotate-keys --master: not confirmed; nothing was changed")
	}
	return nil
}

// readRecoveryLine reads the recovery key: from the terminal without echo, or
// one line of in.
func readRecoveryLine(in *bufio.Reader) (string, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return readRecoveryKey()
	}
	fmt.Fprint(promptOut, "Type the new recovery key: ")
	s, err := in.ReadString('\n')
	if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
		return "", errors.New("no recovery key on stdin")
	}
	if s = strings.TrimSpace(s); s == "" {
		return "", errors.New("nothing was given")
	}
	return s, nil
}

// syncFolder flushes a folder's names to disk.
func syncFolder(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return nil
}

// finishRotations finishes a rotation of the data keys that rotate-keys left,
// at the server's start and once a minute, a batch to a transaction. One that
// is stuck on values that don't open is said once, and not tried again until
// the next start.
func finishRotations(ctx context.Context, st *store.Store, log *audit.Log, clk clock.Clock, logw io.Writer) {
	for {
		if stuck := finishRotationNow(ctx, st, log, logw); stuck {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-clk.After(time.Minute):
		}
	}
}

// finishRotationNow is one try of finishRotations.
func finishRotationNow(ctx context.Context, st *store.Store, log *audit.Log, logw io.Writer) (stuck bool) {
	state, err := st.RotationState(ctx)
	if err != nil || state.Rotated == 0 {
		return false
	}
	// A run of rotate-keys killed before its entry: written once, here too.
	since := strconv.FormatInt(state.Since.UnixNano(), 10)
	if err := auditOnce(ctx, st, log, "keys.rotated", "data_keys", map[string]any{"keys": state.Rotated, "since": since}, "since"); err != nil {
		fmt.Fprintf(logw, "sheerglassd: the rotation of the data keys could not be recorded in the audit log: %v\n", err)
	}
	for ctx.Err() == nil {
		left, err := st.RotateStep(ctx, rotateBatch)
		if errors.Is(err, store.ErrRotationStuck) {
			fmt.Fprintf(logw, "sheerglassd: ERROR: %v\n", err)
			return true
		}
		if err != nil {
			fmt.Fprintf(logw, "sheerglassd: finishing the rotation of the data keys: %v (tried again in a minute)\n", err)
			return false
		}
		if left == 0 {
			fmt.Fprintln(logw, "sheerglassd: the rotation of the data keys is finished; the old keys are deleted")
			return false
		}
	}
	return false
}

// warnNotRecoveryKeys says, at the start, when the master key (or, during a
// rotation, its next key) is not the one whose recovery key root last saw
// shown (upgrade.RecoveryKeyNote at note): the server's user, who owns the
// state folder, may have put another in place. No note says nothing.
func warnNotRecoveryKeys(note string, master, next []byte, logw io.Writer) {
	n, err := upgrade.ReadRecoveryKeyNote(note)
	if err != nil || n.KeyID == "" {
		return
	}
	for _, k := range [][]byte{master, next} {
		if k == nil {
			continue
		}
		if id, err := upgrade.KeyID(k); err == nil && id == n.KeyID {
			return
		}
	}
	fmt.Fprintf(logw, "sheerglassd: WARNING: %s\n", upgrade.NotRecoveryKeys)
}

// warnUnfinishedRotation says that a rotation of the master key is unfinished.
func warnUnfinishedRotation(stateDir string, logw io.Writer) {
	if p, ok := upgrade.RotationUnfinished(stateDir); ok {
		fmt.Fprintf(logw, "sheerglassd: WARNING: a rotation of the master key isn't finished (%s is there): run `sudo sheerglassd rotate-keys --master` "+
			"to finish it; until then an upgrade is refused\n", p)
	}
}

// auditOnce appends an entry of action to the box's audit log unless one with
// the same value under key is there.
// auditOnce writes action to the platform's log through log (signed), unless
// an entry with the same data[key] is there.
func auditOnce(ctx context.Context, st *store.Store, log *audit.Log, action, target string, data map[string]any, key string) error {
	es, err := log.List(ctx, st.For(store.NewScope(platformAuditOrg, store.AppSet{All: true})), audit.Filter{Action: action})
	if err != nil {
		return err
	}
	for _, e := range es {
		if fmt.Sprint(e.Data[key]) == fmt.Sprint(data[key]) {
			return nil
		}
	}
	_, err = log.Append(ctx, audit.Entry{OrgID: platformAuditOrg, Actor: rotationActor, Action: action, Target: target, Data: data})
	return err
}

// maxOldKeyFile is more than master.key.old.enc ever holds: one sealed key.
const maxOldKeyFile = 4096
