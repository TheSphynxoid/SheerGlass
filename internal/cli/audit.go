package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"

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
	res, err := cl.AuditList(ctx, api.AuditQuery{Source: *source, App: *app})
	if err != nil {
		return err
	}
	if !*jsonOut {
		t := newTable(c.Stdout)
		fmt.Fprintln(t, "SEQ\tAT\tSOURCE\tACTOR\tACTION\tTARGET")
		for _, e := range res.Entries {
			fmt.Fprintf(t, "%d\t%s\t%s\t%s\t%s\t%s\n", e.Seq, when(e.At), e.Source, e.Actor, e.Action, e.Target)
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
			return lerr
		}
		v, err = &api.AuditVerifyResponse{Verified: old.Verified != nil && *old.Verified, FirstBad: old.FirstBad}, nil
	}
	if err != nil {
		return err
	}
	if *jsonOut {
		if err := printJSON(c.Stdout, auditJSON(res, v)); err != nil {
			return err
		}
	}
	if !v.Verified {
		return fmt.Errorf("audit chain broken at seq %d", v.FirstBad)
	}
	if !*jsonOut {
		fmt.Fprintln(c.Stdout, "audit chain intact")
	}
	return nil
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
