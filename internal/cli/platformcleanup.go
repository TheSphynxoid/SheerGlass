package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const platformCleanupUsage = "platform cleanup [--json] | platform cleanup run <node>"

// platformCleanup shows each node's image cleanup (its pending requests
// and latest runs) or, with run, asks a node to clean up now. Operators
// only: the server refuses anyone else.
func (c *CLI) platformCleanup(ctx context.Context, args []string) error {
	f := c.newFlags("platform cleanup", platformCleanupUsage)
	jsonOut := f.Bool("json", false, "print JSON (the listing)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 0:
		cl, err := c.client(f)
		if err != nil {
			return err
		}
		views, err := cl.PlatformCleanup(ctx)
		if err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(c.Stdout, views)
		}
		return printCleanup(c, views)
	case len(pos) == 2 && pos[0] == "run" && !*jsonOut:
		cl, err := c.client(f)
		if err != nil {
			return err
		}
		id, err := cl.RequestCleanup(ctx, pos[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(c.Stdout, "cleanup of %s requested (%s): the node runs it at its next check\n", pos[1], id)
		return nil
	}
	return unknownSub(pos, f.usageError(), "run")
}

// printCleanup prints one line per node, then its runs, newest first,
// each with the images it removed.
func printCleanup(c *CLI, views []api.NodeCleanupView) error {
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "NODE\tPENDING\tLAST RUN\tRESULT\tFREED")
	for _, v := range views {
		last, result, freed := "-", "-", "-"
		if len(v.Runs) > 0 {
			r := v.Runs[0]
			last = r.Finished.Local().Format(time.DateTime)
			result, freed = runResult(r.OK, r.Error), humanBytes(r.FreedBytes)
		}
		fmt.Fprintf(t, "%s\t%d\t%s\t%s\t%s\n", v.Node, v.Pending, last, result, freed)
	}
	if err := t.Flush(); err != nil {
		return err
	}
	for _, v := range views {
		for _, r := range v.Runs {
			if len(r.Removed) == 0 && r.OK {
				continue
			}
			fmt.Fprintf(c.Stdout, "\n%s, %s: %s, %s freed\n", v.Node, r.Finished.Local().Format(time.DateTime),
				runResult(r.OK, r.Error), humanBytes(r.FreedBytes))
			for _, ri := range r.Removed {
				fmt.Fprintf(c.Stdout, "  removed %s (%s)\n", ri.Ref, humanBytes(ri.SizeBytes))
			}
		}
	}
	return nil
}

// runResult is a run's outcome in a word, or its error on one line.
func runResult(ok bool, errText string) string {
	if ok {
		return "ok"
	}
	return "failed: " + strings.Join(strings.Fields(errText), " ")
}
