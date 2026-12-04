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
	f := c.newFlags("audit", "audit [--verify] [--source cli|ui|agent|system] [--app NAME]")
	verify := f.Bool("verify", false, "check the hash chain")
	source := f.String("source", "", "only entries from cli, ui, agent or system")
	app := f.String("app", "", "only entries about this app")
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
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "SEQ\tAT\tSOURCE\tACTOR\tACTION\tTARGET")
	for _, e := range res.Entries {
		fmt.Fprintf(t, "%d\t%s\t%s\t%s\t%s\t%s\n", e.Seq, when(e.At), e.Source, e.Actor, e.Action, e.Target)
	}
	if err := t.Flush(); err != nil {
		return err
	}
	if !*verify {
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
	if !v.Verified {
		return fmt.Errorf("audit chain broken at seq %d", v.FirstBad)
	}
	fmt.Fprintln(c.Stdout, "audit chain intact")
	return nil
}
