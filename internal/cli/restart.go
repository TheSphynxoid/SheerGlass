package cli

import (
	"context"
	"fmt"
	"strings"
)

// restart restarts one service of an app through its update mode, with no
// new deployment: a start-first service rolls, a stop-first one stops
// first.
func (c *CLI) restart(ctx context.Context, args []string) error {
	f := c.newFlags("restart", "restart <app> <service> [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	res, err := cl.RestartService(ctx, pos[0], pos[1])
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, res)
	}
	fmt.Fprintf(c.Stdout, "restarting %s of %s (restart %d) on %s\n", res.Service, res.App, res.Gen, strings.Join(res.Nodes, ", "))
	return nil
}
