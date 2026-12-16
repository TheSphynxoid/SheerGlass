package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// audit prints the audit log; with --verify it also checks the hash chain
// and fails if it is broken.
func (c *CLI) audit(ctx context.Context, args []string) error {
	f := c.newFlags("audit", "audit [--verify] [--source cli|ui|agent|system] [--app NAME] [--json]")
	verify := f.Bool("verify", false, "check the hash chain")
	source := f.String("source", "", "only entries from cli, ui, agent or system")
	app := f.String("app", "", "only entries about this app")
	jsonOut := f.Bool("json", false, "print JSON (with --verify, verified and first_bad too)")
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
			fmt.Fprintf(t, "%d\t%s\t%s\t%s\t%s\t%s\n", e.Seq, when(e.At), e.Source, e.Actor, e.Action, auditTarget(e))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}
	if !*verify {
		if *jsonOut {
			return printJSON(c.Stdout, auditJSON(res, nil))
		}
		return nil
	}
	v, err := cl.VerifyAudit(ctx)
	var he *api.Error
	if errors.As(err, &he) && he.Status == http.StatusNotFound {
		// An older server without /v1/audit/verify: ask the list instead.
		old, lerr := cl.AuditList(ctx, api.AuditQuery{Limit: 1, Verify: true})
		if lerr != nil {
			return errors.Join(listErr, lerr)
		}
		v, err = &api.AuditVerifyResponse{Verified: old.Verified != nil && *old.Verified, FirstBad: old.FirstBad}, nil
	}
	if err != nil {
		return errors.Join(listErr, err)
	}
	if *jsonOut && listErr == nil {
		if err := printJSON(c.Stdout, auditJSON(res, v)); err != nil {
			return err
		}
	}
	if !*jsonOut {
		for _, b := range v.Breaks {
			if b.FirstBad > 0 {
				fmt.Fprintf(c.Stdout, "! An operator accepted a break of this log on %s: it was broken from entry %d on.\n", when(b.At), b.FirstBad)
			} else {
				fmt.Fprintf(c.Stdout, "! An operator had the logs signed anew on %s, for a break that was not in this log.\n", when(b.At))
			}
		}
	}
	if !v.Verified {
		err := fmt.Errorf("audit chain broken at seq %d", v.FirstBad)
		if v.Reason != "" {
			err = fmt.Errorf("%w: %s", err, v.Reason)
		}
		return errors.Join(err, listErr)
	}
	if !*jsonOut {
		fmt.Fprintln(c.Stdout, "audit chain intact")
		if v.OldEntries > 0 {
			what := "the log was signed"
			if len(v.Breaks) > 0 {
				what = "the last accepted break"
			}
			fmt.Fprintf(c.Stdout, "Entries 1 to %d were there before %s: the check proves that they have not changed since then, not before.\n", v.OldEntries, what)
		}
	}
	return listErr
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
// checked, whether it holds and where it first breaks.
func auditJSON(res *api.AuditResponse, v *api.AuditVerifyResponse) api.AuditResponse {
	out := api.AuditResponse{Entries: res.Entries}
	if out.Entries == nil {
		out.Entries = []api.AuditEntry{}
	}
	if v != nil {
		ok := v.Verified
		out.Verified, out.FirstBad = &ok, v.FirstBad
	}
	return out
}
