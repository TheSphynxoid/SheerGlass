package cli

import (
	"context"
	"fmt"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const platformHostsUsage = "platform hosts [--json] | platform hosts assign <host> [--subtree] --to <org> | platform hosts unassign <host>"

// platformHosts lists the hosts assigned to organisations or, with assign
// or unassign, changes one assignment (operators only).
func (c *CLI) platformHosts(ctx context.Context, args []string) error {
	f := c.newFlags("platform hosts", platformHostsUsage)
	jsonOut := f.Bool("json", false, "print JSON (the listing)")
	subtree := f.Bool("subtree", false, "assign the host and every name under it")
	to := f.String("to", "", "the organisation (its slug) the host is assigned to")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		if *subtree || *to != "" {
			return f.usageError()
		}
		cl, err := c.client(f)
		if err != nil {
			return err
		}
		hs, err := cl.PlatformHosts(ctx)
		if err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(c.Stdout, hs)
		}
		t := newTable(c.Stdout)
		fmt.Fprintln(t, "HOST\tSUBTREE\tORGANISATION\tIN USE\tASSIGNED")
		for _, h := range hs {
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", h.Host, yesNo(h.Subtree), h.Org, yesNo(h.InUse), when(h.CreatedAt))
		}
		return t.Flush()
	}
	if len(pos) != 2 || *jsonOut {
		return unknownSub(pos, f.usageError(), "assign", "unassign")
	}
	host := pos[1]
	switch pos[0] {
	case "assign":
		if *to == "" {
			return f.usageError()
		}
		cl, err := c.client(f)
		if err != nil {
			return err
		}
		h, err := cl.AssignHost(ctx, host, api.HostAssignRequest{Org: *to, Subtree: *subtree})
		if err != nil {
			return err
		}
		what := h.Host
		if h.Subtree {
			what += " and every name under it"
		}
		fmt.Fprintf(c.Stdout, "%s assigned to %s\n", what, h.Org)
		return nil
	case "unassign":
		if *subtree || *to != "" {
			return f.usageError()
		}
		cl, err := c.client(f)
		if err != nil {
			return err
		}
		if err := cl.UnassignHost(ctx, host); err != nil {
			return err
		}
		fmt.Fprintf(c.Stdout, "%s is no longer assigned\n", host)
		return nil
	}
	return unknownSub(pos, f.usageError())
}
