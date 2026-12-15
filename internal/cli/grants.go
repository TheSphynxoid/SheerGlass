package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const grantsUsage = "grants [--json] | grants revoke <id> | grants set <id> --mode careful | --drop-auto <entry>..."

// grants lists and revokes agent grants: the agent access people approved.
func (c *CLI) grants(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "revoke" {
		return c.grantsRevoke(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "set" {
		return c.grantsSet(ctx, args[1:])
	}
	f := c.newFlags("grants", "grants [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: sheerglass " + grantsUsage)
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	gs, err := cl.Grants(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, gs)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "ID\tAGENT\tLABEL\tMODE\tAUTO\tACCOUNT\tSCOPES\tAPPS\tAPPROVED\tEXPIRES\tLAST USED")
	for _, g := range gs {
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", g.ID, g.Client, g.Label, modeColumn(g.Mode, g.SetByUpgrade),
			orDash(strings.Join(g.AutoActions, ",")), g.Account, strings.Join(g.Scopes, ","), appsColumn(g.Apps),
			when(g.Created), when(g.Expires), when(g.LastUsed))
	}
	return t.Flush()
}

func (c *CLI) grantsRevoke(ctx context.Context, args []string) error {
	f := c.newFlags("grants revoke", "grants revoke <id>")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if err := cl.RevokeGrant(ctx, pos[0]); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "revoked grant %s\n", pos[0])
	return nil
}

// modeColumn is a grant's mode, marked when the upgrade set it.
func modeColumn(mode string, byUpgrade bool) string {
	if byUpgrade {
		return mode + " (set by the upgrade)"
	}
	return mode
}

// grantsSet lowers an agent's access: careful from auto, or auto entries
// dropped. It takes effect at the agent's next call.
func (c *CLI) grantsSet(ctx context.Context, args []string) error {
	f := c.newFlags("grants set", "grants set <id> --mode careful | --drop-auto <entry>...")
	mode := f.String("mode", "", "careful: hold every write for approval (lowering only)")
	var drop listFlags
	f.Var(&drop, "drop-auto", "an auto entry to take away (repeatable)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || (*mode == "" && len(drop) == 0) {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	g, err := cl.SetGrantMode(ctx, pos[0], api.GrantModeRequest{Mode: *mode, DropAuto: drop})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "grant %s is %s; auto: %s\n", g.ID, g.Mode, orDash(strings.Join(g.AutoActions, ",")))
	return nil
}
