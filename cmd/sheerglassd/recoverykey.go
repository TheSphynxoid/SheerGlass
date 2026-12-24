package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// recoveryLockFile is the upgrade lock that check-recovery-key takes; tests
// replace it.
var recoveryLockFile = upgrade.LockFile

// recoveryNote is where check-recovery-key tells the server of the older
// backups; tests replace it.
var recoveryNote = filepath.Join(updateStateDir, upgrade.OldBackupsNoteName)

// recoveryKeyNote is where root notes, for the server, the id of the master
// key whose recovery key a person last showed (upgrade.RecoveryKeyNoteName);
// tests replace it.
var recoveryKeyNote = filepath.Join(updateStateDir, upgrade.RecoveryKeyNoteName)

// runCheckRecoveryKey compares the recovery key that a person types with the
// box's master key. Only when they match are the copies of the master key in
// older upgrade backups removed (upgrade.RecoveryKeyChecked): after that, the
// recovery key is the only way back to the data when master.key is lost.
func runCheckRecoveryKey(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("check-recovery-key", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	backups := fs.String("backups", defaultBackups, "where upgrades copy the current release aside")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: sudo sheerglassd check-recovery-key [--config FILE]; the recovery key is read on stdin")
	}
	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		return fmt.Errorf("check-recovery-key: %w", err)
	}
	keyPath := filepath.Join(cfg.StateDir, masterKeyFile)
	master, err := upgrade.LoadMasterKey(keyPath)
	if err != nil {
		return fmt.Errorf("check-recovery-key: %w", err)
	}
	var key []byte
	line, err := readRecoveryKey()
	if err != nil {
		err = fmt.Errorf("read the recovery key on stdin: %w", err)
	} else {
		key, err = secrets.MasterKeyFromRecovery(line)
	}
	if err == nil && subtle.ConstantTimeCompare(key, master) != 1 {
		err = errors.New("it is not the recovery key of " + keyPath)
	}
	// The typed key is cleared as far as Go allows: the line it came as is a
	// string, which can't be. master stays for what follows, and goes with it.
	clear(key)
	defer clear(master)
	if err != nil {
		return fmt.Errorf("check-recovery-key: %w. Nothing was changed: the older upgrade backups keep their copies of the master key. "+
			"Find the right recovery key, and run this again", err)
	}
	fmt.Fprintf(out, "The recovery key is the one of %s.\n", keyPath)
	release, err := upgrade.TryLock(recoveryLockFile)
	if errors.Is(err, upgrade.ErrLocked) {
		err = errors.New("an upgrade is running on this box")
	}
	if err != nil {
		return fmt.Errorf("check-recovery-key: %w; run it again when that has ended", err)
	}
	defer release()
	u := &upgrade.Upgrader{
		Paths: upgrade.Paths{Backups: *backups, MasterKey: keyPath, StateDB: filepath.Join(cfg.StateDir, stateDB),
			OldBackupsNote: recoveryNote, RecoveryKeyNote: recoveryKeyNote},
		Log:       out,
		DBOptions: dbOptions,
	}
	if err := u.RecoveryKeyChecked(context.Background(), master); err != nil {
		return fmt.Errorf("check-recovery-key: the key is right, but: %w", err)
	}
	return nil
}
