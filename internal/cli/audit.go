package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// audit prints the audit log; with --verify it also checks it as `audit verify`
// does, and fails if it does not check out.
func (c *CLI) audit(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "verify" {
		return c.auditVerify(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "head" {
		return c.auditHead(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "forget" {
		return c.auditForget(ctx, args[1:])
	}
	f := c.newFlags("audit", "audit [--verify] [--source cli|ui|agent|system] [--app NAME] [--json]")
	verify := f.Bool("verify", false, "check the log as well, as audit verify does")
	source := f.String("source", "", "only entries from cli, ui, agent or system")
	app := f.String("app", "", "only entries about this app")
	jsonOut := f.Bool("json", false, "print JSON (with --verify, verified, first_bad, state and breaks too)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return unknownSub(pos, f.usageError())
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	res, listErr := cl.AuditList(ctx, api.AuditQuery{Source: *source, App: *app})
	if listErr != nil && !*verify {
		return listErr
	}
	if listErr != nil {
		res = &api.AuditResponse{} // the chain is checked all the same
	}
	if !*jsonOut && listErr == nil {
		t := newTable(c.Stdout)
		fmt.Fprintln(t, "SEQ\tAT\tSOURCE\tACTOR\tACTION\tTARGET")
		for _, e := range res.Entries {
			t.row(strconv.FormatInt(e.Seq, 10), when(e.At), e.Source, e.Actor, e.Action, auditTarget(e))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}
	if !*verify {
		r := c.witness(ctx, cl, f, witness{})
		c.report(r, true)
		if r.conflict != nil {
			fmt.Fprintln(c.Stderr, "! audit log: "+termSafe(r.conflict.Error()))
		}
		if *jsonOut {
			return printJSON(c.Stdout, auditJSON(res, nil))
		}
		return nil
	}
	v, err := verifyAudit(ctx, cl)
	if err != nil {
		return errors.Join(listErr, err)
	}
	if *jsonOut && listErr == nil {
		if err := printJSON(c.Stdout, auditJSON(res, v)); err != nil {
			return err
		}
	}
	if !*jsonOut {
		c.printAuditState(v)
	}
	return errors.Join(auditVerdict(v), listErr)
}

// verifyAudit asks the server to check the organisation's log.
func verifyAudit(ctx context.Context, cl *api.Client) (*api.AuditVerifyResponse, error) {
	v, err := cl.VerifyAudit(ctx)
	var he *api.Error
	if errors.As(err, &he) && he.Status == http.StatusNotFound {
		// An older server without /v1/audit/verify: ask the list instead.
		old, err := cl.AuditList(ctx, api.AuditQuery{Limit: 1, Verify: true})
		if err != nil {
			return nil, err
		}
		return &api.AuditVerifyResponse{Verified: old.Verified != nil && *old.Verified, FirstBad: old.FirstBad}, nil
	}
	return v, err
}

// auditVerify checks the organisation's log and fails unless it is intact.
func (c *CLI) auditVerify(ctx context.Context, args []string) error {
	f := c.newFlags("audit verify", "audit verify [--head FILE] [--accept-restart [--reason \"...\"]] [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
	headFile := f.String("head", "", "compare with the head in FILE, from `audit head --out` on another computer, instead of this computer's memory")
	restart := f.Bool("accept-restart", false, "remember the log under its new log id, once an operator told you of an accepted break; the old head is kept")
	reason := f.String("reason", "", "with --accept-restart, where the old head can't be found in the new log: why you take it all the same (kept in the memory)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	w := witness{entries: true, restart: *restart, reason: *reason}
	if *headFile != "" {
		if w.base, err = readHeadFile(*headFile); err != nil {
			return err
		}
	}
	v, err := verifyAudit(ctx, cl)
	if err != nil {
		return err
	}
	if *jsonOut {
		if err := printJSON(c.Stdout, v); err != nil {
			return err
		}
	} else {
		c.printAuditState(v)
	}
	// The server's verdict is a second opinion: this computer checks itself.
	r := c.witness(ctx, cl, f, w)
	c.report(r, *jsonOut)
	return errors.Join(auditVerdict(v), r.conflict)
}

// printAuditState prints the accepted breaks, and what an intact log proves.
func (c *CLI) printAuditState(v *api.AuditVerifyResponse) {
	printAuditBreaks(c.Stdout, v.Breaks)
	if !v.Verified {
		return
	}
	fmt.Fprintln(c.Stdout, "audit chain intact")
	if v.OldEntries > 0 {
		what := "the log was signed"
		if len(v.Breaks) > 0 {
			what = "the last accepted break"
		}
		fmt.Fprintf(c.Stdout, "Entries 1 to %d were there before %s: the check proves that they have not changed since then, not before.\n", v.OldEntries, what)
	}
}

// printAuditBreaks prints one line for each break an operator accepted: an
// intact log never hides one.
func printAuditBreaks(out io.Writer, breaks []api.AuditBreak) {
	for _, b := range breaks {
		if b.FirstBad > 0 {
			fmt.Fprintf(out, "! An operator accepted a break of this log on %s: it was broken from entry %d on.\n", when(b.At), b.FirstBad)
		} else {
			fmt.Fprintf(out, "! An operator had the logs signed anew on %s, for a break that was not in this log.\n", when(b.At))
		}
	}
}

// auditVerdict is nil for an intact log. A log that can't be checked is not
// called broken.
func auditVerdict(v *api.AuditVerifyResponse) error {
	if v.Verified {
		return nil
	}
	what, then := "audit chain broken", "A restored backup explains this as well as somebody changing the log. Ask an operator of this server; if nobody knows of a cause, treat it as a break-in"
	if v.State == "unknown" {
		what, then = "the audit log can't be checked", "Nothing says that this log was changed, but it can't be ruled out. An operator of this server sees more with `sheerglass platform audit verify`"
	}
	if v.Reason == "" {
		return fmt.Errorf("%s at seq %d", what, v.FirstBad)
	}
	return fmt.Errorf("%s at seq %d: %s. %s", what, v.FirstBad, v.Reason, then)
}

// auditTarget is e's target as the tables print it, with a mark when the
// rest of the entry can't be read.
func auditTarget(e api.AuditEntry) string {
	if e.Unreadable {
		return strings.TrimSpace(e.Target + " (can't be opened)")
	}
	return e.Target
}

// auditJSON is what audit --json prints: the entries, and when the chain was
// checked, whether it holds, where it first breaks, its state and the breaks
// an operator accepted.
func auditJSON(res *api.AuditResponse, v *api.AuditVerifyResponse) api.AuditResponse {
	out := api.AuditResponse{Entries: res.Entries}
	if out.Entries == nil {
		out.Entries = []api.AuditEntry{}
	}
	if v != nil {
		ok := v.Verified
		out.Verified, out.FirstBad, out.State, out.Breaks = &ok, v.FirstBad, v.State, v.Breaks
	}
	return out
}
