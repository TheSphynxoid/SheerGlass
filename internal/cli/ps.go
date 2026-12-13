package cli

import (
	"context"
	"fmt"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// ps lists the containers of the organisation's nodes, or with --all-orgs
// (operators only) of every organisation.
func (c *CLI) ps(ctx context.Context, args []string) error {
	f := c.newFlags("ps", "ps [--app A] [--node N] [--json] | ps --all-orgs [--app A] [--node N] [--json]")
	app := f.String("app", "", "only this app's containers")
	node := f.String("node", "", "only this node's containers")
	all := f.Bool("all-orgs", false, "every organisation's containers (operators only)")
	jsonOut := f.Bool("json", false, "print JSON")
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
	filter := api.PSFilter{App: *app, Node: *node}
	var rows []api.PSRow
	if *all {
		rows, err = cl.PlatformPS(ctx, filter)
	} else {
		rows, err = cl.PS(ctx, filter)
	}
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(c.Stdout, "no containers")
		return nil
	}
	t := newTable(c.Stdout)
	head := "APP\tSERVICE\tCONTAINER\tNODE\tSTATE\tUP\tREPORT AGE"
	if *all {
		head = "ORG\t" + head
	}
	fmt.Fprintln(t, head)
	for _, r := range rows {
		line := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%s", orDash(r.App), orDash(r.Service), r.Container, r.Node,
			r.State, orDash(r.Up), orDash(r.ReportAge))
		if *all {
			line = orDash(r.Org) + "\t" + line
		}
		fmt.Fprintln(t, line)
	}
	return t.Flush()
}
