package cli

import (
	"context"
	"fmt"
	"strings"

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
	head := "APP\tSERVICE\tCONTAINER\tNODE\tSTATE\tUP\tREPORT AGE\tDIGEST"
	if *all {
		head = "ORG\t" + head
	}
	fmt.Fprintln(t, head)
	for _, r := range rows {
		cells := []string{orDash(r.App), orDash(r.Service), r.Container, r.Node, r.State, orDash(r.Up), orDash(r.ReportAge), orDash(shortDigest(r.Digest))}
		if *all {
			cells = append([]string{orDash(r.Org)}, cells...)
		}
		t.row(cells...)
	}
	return t.Flush()
}

// shortDigest is a digest as ps shows it: its algorithm and first 12 hex.
func shortDigest(d string) string {
	if alg, hex, ok := strings.Cut(d, ":"); ok && len(hex) > 12 {
		return alg + ":" + hex[:12]
	}
	return d
}
