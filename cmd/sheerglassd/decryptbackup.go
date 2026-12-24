package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// runDecryptBackup writes the database of an upgrade's backup to a file: to
// look something up in it, or to put it back by hand where a rollback can't. It
// changes nothing on the box, and needs neither a server nor a config with the
// recovery key.
func runDecryptBackup(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("decrypt-backup", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file, for the master key's place")
	to := fs.String("out", "", "the file to write, which must not exist")
	recovery := fs.Bool("recovery-key-stdin", false, "read the recovery key on stdin, instead of this box's master key")
	const use = "usage: sheerglassd decrypt-backup <folder> --out <file> [--recovery-key-stdin]"
	dir := ""
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		if dir != "" {
			return errors.New(use)
		}
		dir, rest = fs.Arg(0), fs.Args()[1:]
	}
	if dir == "" || *to == "" {
		return errors.New(use)
	}
	var master []byte
	if *recovery {
		line, err := readRecoveryKey()
		if err != nil {
			return fmt.Errorf("decrypt-backup: read the recovery key on stdin: %w", err)
		}
		if master, err = secrets.MasterKeyFromRecovery(line); err != nil {
			return fmt.Errorf("decrypt-backup: %w", err)
		}
	} else {
		cfg, err := config.LoadServer(*cfgPath)
		if err != nil {
			return fmt.Errorf("decrypt-backup: %w (or give the recovery key, with --recovery-key-stdin)", err)
		}
		if master, err = upgrade.LoadMasterKey(filepath.Join(cfg.StateDir, masterKeyFile)); err != nil {
			return fmt.Errorf("decrypt-backup: %w (or give the recovery key, with --recovery-key-stdin)", err)
		}
	}
	defer clear(master) // as far as Go allows
	made, err := upgrade.DecryptBackup(dir, *to, master)
	if err != nil {
		return fmt.Errorf("decrypt-backup: %w", err)
	}
	fmt.Fprintf(out, "Wrote the state database of %s to %s (mode 0600). One of before v0.20.0 holds env values and more as plain text: remove the file when you don't need it any more.\n", made, *to)
	return nil
}
