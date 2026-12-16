package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const grantsUsage = "grants [--json] | grants revoke <id>"

// grants lists and revokes agent grants: the agent access people approved.
func (c *CLI) grants(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "revoke" {
		return c.grantsRevoke(ctx, args[1:])
	}
	f := c.newFlags("grants", "grants [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return unknownSub(pos, errors.New("usage: sheerglass "+grantsUsage))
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
	fmt.Fprintln(t, "ID\tAGENT\tACCOUNT\tSCOPES\tAPPS\tAPPROVED\tEXPIRES\tLAST USED")
	for _, g := range gs {
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", g.ID, g.Client, g.Account, strings.Join(g.Scopes, ","), appsColumn(g.Apps),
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
