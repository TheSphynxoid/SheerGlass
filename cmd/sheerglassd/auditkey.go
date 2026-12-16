package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// newLog is the audit log of the state in stateDir, signed with its key. Every
// command makes its log here: one without the key would leave entries unsigned.
func newLog(st *store.Store, stateDir string, master []byte) *audit.Log {
	return audit.New(st, audit.WithSigner(audit.FileSigner(stateDir, master)))
}

// runAuditAccept shows what is wrong with the audit logs and their signing key
// and, with a reason, accepts it: the logs are sealed as they are, under a new
// key and a new log id, and every later check still names the break. It is the
// way out when the key is lost or the database was put back. A person runs it,
// as the server's user: the key file it makes must be that user's. The server
// may run meanwhile.
func runAuditAccept(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit-accept", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	reason := fs.String("reason", "", "why the break is right; it is kept in the platform's audit log. Without it, nothing is changed")
	leaveOut := fs.Bool("leave-out-locked", false, "accept although an organisation's key is missing from the database, because it is lost for good; that log stays unsigned")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("audit-accept: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	if isRoot() {
		return errors.New("audit-accept runs as the server's user, who must own the key it makes: sudo -u sheerglass sheerglassd audit-accept")
	}
	cfg, st, log, err := openState(*cfgPath)
	if err != nil {
		return fmt.Errorf("audit-accept: %w", err)
	}
	defer st.Close()
	ctx := audit.WithSource(context.Background(), audit.SourceCLI)
	was, err := log.CheckAll(ctx, 0)
	if err != nil {
		return fmt.Errorf("audit-accept: %w", err)
	}
	for _, b := range was.Breaks {
		fmt.Fprintf(out, "A break was accepted on %s by %s: %q\n", b.At.Format("2006-01-02 15:04 UTC"), store.Printed(orNone(b.By)), b.Reason)
	}
	if len(was.Problems) == 0 {
		fmt.Fprintln(out, "The audit logs are intact: there is nothing to accept.")
		return nil
	}
	fmt.Fprintln(out, "The audit logs can't be vouched for:")
	for _, p := range was.Problems {
		if p.Org == "" {
			fmt.Fprintf(out, "  - %s\n", p.Reason)
		} else {
			fmt.Fprintf(out, "  - organisation %s, entries %d to %d: %s\n", store.Printed(p.Org), p.From, p.To, p.Reason)
		}
	}
	// Each name quoted and cut: whoever made them may have written them for
	// this terminal.
	for _, s := range was.Schema[:min(len(was.Schema), 50)] {
		fmt.Fprintf(out, "  - in the database: %v\n", s)
	}
	if n := len(was.Schema); n > 50 {
		fmt.Fprintf(out, "  - in the database: and %d more\n", n-50)
	}
	if slices.ContainsFunc(was.Problems, func(p audit.Problem) bool { return p.Reason == audit.ReasonWorded }) {
		fmt.Fprintln(out, "This began with an update of SheerGlass, so it is most likely a fault of that update and no attack.\n"+
			"Accepting doesn't help here. Please report it, and install the version that puts it right.")
	} else if len(was.Schema) > 0 {
		fmt.Fprintln(out, "Accepting removes what was added to the database, with any rows in it. What made it is kept in a file of the state folder.\n"+
			"Copy the state folder first if you don't know where it came from.")
	}
	if strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(out, "Nothing was changed. Find out first what happened: see \"The audit log's signatures\" in docs/install.md.\n"+
			"If you know the cause, accept it with --reason \"...\". The break stays named in every later check.")
		return nil
	}
	// Whoever is the server's user can set the name to anything.
	by := "box"
	if u := os.Getenv("SUDO_USER"); u != "" {
		by = "box (not proven: " + u + ")"
	}
	evidence, err := log.Accept(ctx, by, *reason, was.Fingerprint(), *leaveOut)
	if evidence != "" {
		fmt.Fprintf(out, "What was removed from the database is in %s.\n", filepath.Join(cfg.StateDir, evidence))
	}
	switch {
	case errors.Is(err, audit.ErrLocked):
		return fmt.Errorf("audit-accept: %w. Nothing was changed. Put a backup back that has it, or, if it is lost for good, add --leave-out-locked", err)
	case errors.Is(err, audit.ErrNotErased):
		fmt.Fprintf(out, "Note: %v\n", err)
	case err != nil:
		return fmt.Errorf("audit-accept: %w", err)
	}
	now, err := log.CheckAll(ctx, 0)
	if err != nil {
		return fmt.Errorf("audit-accept: accepted, but the check after it failed: %w", err)
	}
	fmt.Fprintf(out, "Accepted. The logs are signed again from here on, under a new log id:\n  old: %s\n  new: %s\n"+
		"The platform's audit log says so (audit.break_accepted).\n", orNone(was.LogID), now.LogID)
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
