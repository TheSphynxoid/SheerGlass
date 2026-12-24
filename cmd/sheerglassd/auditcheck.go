package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// auditCheckFiles are what audit-check reads of a state folder: the database
// and the audit log's files beside it.
var auditCheckFiles = []string{stateDB, stateDB + "-wal", audit.KeyFile, audit.NextKeyFile, audit.HeadsFile, audit.NextHeadsFile, secrets.OldMasterKeyFile}

// auditCheckPrefix begins the name of audit-check's copy in the temporary
// folder.
const auditCheckPrefix = "sheerglass-audit-check-"

// auditCheckCopied is called once the copy is made; tests stop there.
var auditCheckCopied = func(work string) {}

// maxCheckedFile bounds a file of the folder that is not the database.
const maxCheckedFile = 64 << 20

// runAuditCheck checks the audit logs of a stopped server's state folder, or of
// a copy of it on another machine, with its master key. It changes no byte of
// the folder and runs no migration: what it reads is copied into a folder of
// its own first, and a database of another release's schema is refused.
func runAuditCheck(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit-check", flag.ContinueOnError)
	dir := fs.String("state-dir", "", "the state folder to check, or a copy of it (required)")
	keyFile := fs.String("master-key-file", "", "the master key (default: master.key in --state-dir)")
	logID := fs.String("log-id", "", "the log id that this log must have, as remembered elsewhere")
	headFile := fs.String("head", "", "a file with a head line (sheerglass audit head, sheerglass-agent audit-heads) that the log must still hold")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("audit-check: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	if *dir == "" {
		return errors.New("audit-check: --state-dir is required: the state folder of a stopped server, or a copy of it")
	}
	var heads []audit.Head
	if *headFile != "" {
		raw, err := os.ReadFile(*headFile)
		if err != nil {
			return fmt.Errorf("audit-check: --head: %w", err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			h, _, err := audit.ParseHead(line)
			if err != nil {
				return fmt.Errorf("audit-check: --head: a line is no head: %w", err)
			}
			heads = append(heads, h)
		}
		if len(heads) == 0 {
			return errors.New("audit-check: --head: the file has no head")
		}
	}
	var master, next []byte
	if *keyFile != "" {
		k, err := secrets.ReadMasterKey(*keyFile)
		if err != nil {
			return fmt.Errorf("audit-check: %w", err)
		}
		master = k
	} else {
		keys, err := loadMasters(*dir)
		if err != nil {
			return fmt.Errorf("audit-check: %w", err)
		}
		master, next = keys.current, keys.next
	}
	defer clear(master)
	work, err := os.MkdirTemp("", auditCheckPrefix)
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	// Interrupted (Ctrl-C, SIGTERM), the copy goes too: it is a copy of the
	// database. Only a SIGKILL leaves it (install.md says where).
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	go func() {
		if _, ok := <-sigs; ok {
			os.RemoveAll(work)
			os.Exit(130)
		}
	}()
	for _, n := range auditCheckFiles {
		if err := copyChecked(filepath.Join(*dir, n), filepath.Join(work, n)); err != nil {
			return fmt.Errorf("audit-check: %w", err)
		}
	}
	auditCheckCopied(work)
	ctx := context.Background()
	opts := dbOptions(master)
	opts.MasterNext = next
	st, err := store.OpenCurrent(ctx, filepath.Join(work, stateDB), opts)
	var mismatch *store.SchemaMismatchError
	switch {
	case errors.As(err, &mismatch):
		return fmt.Errorf("audit-check: the database is of schema %d, and this release checks %d: run the audit-check of the release that made it. Nothing was changed", mismatch.Have, mismatch.Want)
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("audit-check: no %s in %s", stateDB, *dir)
	case err != nil:
		return fmt.Errorf("audit-check: %w", err)
	}
	defer st.Close()
	log := newLog(st, work, master, next)
	r, err := log.CheckAll(ctx, 0)
	if err != nil {
		return fmt.Errorf("audit-check: %w", err)
	}
	fmt.Fprintf(out, "Log id: %s\n", orNone(r.LogID))
	for _, b := range r.Breaks {
		fmt.Fprintf(out, "A break was accepted on %s by %s: %q\n", b.At.Format("2006-01-02 15:04 UTC"), store.Printed(orNone(b.By)), b.Reason)
	}
	failed := r.State() != audit.Intact
	if failed {
		printFound(out, r)
	}
	if *logID != "" && *logID != r.LogID {
		fmt.Fprintf(out, "The log id is not the one given (%s): this is another log, or one that began again.\n", store.Printed(*logID))
		failed = true
	}
	for _, h := range heads {
		got, err := log.HashAt(ctx, systemSettings(st, h.Org), h.Seq)
		switch {
		case err != nil:
			fmt.Fprintf(out, "Entry %d of the log of %s can't be read: %v\n", h.Seq, store.Printed(h.Org), err)
			failed = true
		case h.LogID != r.LogID && got == h.Hash:
			fmt.Fprintf(out, "Entry %d of the log of %s is as the head says, under another log id.\n", h.Seq, store.Printed(h.Org))
		case got != h.Hash:
			fmt.Fprintf(out, "Entry %d of the log of %s is not as the head says: it is gone or changed.\n", h.Seq, store.Printed(h.Org))
			failed = true
		default:
			fmt.Fprintf(out, "Entry %d of the log of %s is as the head says.\n", h.Seq, store.Printed(h.Org))
		}
	}
	if failed {
		return errors.New("audit-check: the audit log does not check out")
	}
	fmt.Fprintln(out, "The audit logs are intact.")
	return nil
}

// copyChecked copies the regular file src to dst, alone readable by this user;
// one that isn't there is left out. src is never followed through a link.
func copyChecked(src, dst string) error {
	fi, err := os.Lstat(src)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", src)
	}
	if filepath.Base(src) != stateDB && filepath.Base(src) != stateDB+"-wal" && fi.Size() > maxCheckedFile {
		return fmt.Errorf("%s is larger than SheerGlass makes it", src)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if now, err := in.Stat(); err != nil || !os.SameFile(fi, now) {
		return fmt.Errorf("%s changed while it was read", src)
	}
	o, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(o, in)
	if cerr := o.Close(); err == nil {
		err = cerr
	}
	return err
}
