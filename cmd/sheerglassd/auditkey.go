package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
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
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("audit-accept: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	if isRoot() {
		return errors.New("audit-accept runs as the server's user, who must own the key it makes: sudo -u sheerglass sheerglassd audit-accept")
	}
	_, st, log, err := openState(*cfgPath)
	if err != nil {
		return fmt.Errorf("audit-accept: %w", err)
	}
	defer st.Close()
	ctx := audit.WithSource(context.Background(), audit.SourceCLI)
	was, err := log.CheckAll(ctx, 0)
	if err != nil {
		return fmt.Errorf("audit-accept: %w", err)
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
			fmt.Fprintf(out, "  - organisation %s, entries %d to %d: %s\n", p.Org, p.From, p.To, p.Reason)
		}
	}
	if strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(out, "Nothing was changed. Find out first what happened: see \"The audit log's signatures\" in docs/install.md.\n"+
			"If you know the cause, accept it with --reason \"...\". The break stays named in every later check.")
		return nil
	}
	by := "box"
	if u := os.Getenv("SUDO_USER"); u != "" {
		by = "box:" + u
	}
	if err := log.Accept(ctx, by, *reason); err != nil {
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
