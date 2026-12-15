package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const agentUsage = "agent status [--json]"

// agent shows the calling agent's own access: what it may do without a
// person, and until when.
func (c *CLI) agent(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "status" {
		return errors.New("usage: sheerglass " + agentUsage)
	}
	f := c.newFlags("agent status", agentUsage)
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args[1:])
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
	v, err := cl.AgentSelf(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, v)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "LABEL\tCLIENT\tORG\tMODE\tAUTO\tSCOPES\tAPPS\tEXPIRES")
	fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", v.Label, v.Client, v.Org, v.Mode, orDash(strings.Join(v.AutoActions, ",")),
		strings.Join(v.Scopes, ","), appsColumn(v.Apps), when(v.ExpiresAt))
	return t.Flush()
}
