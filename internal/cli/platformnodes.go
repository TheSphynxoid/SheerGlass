package cli

import (
	"context"
	"fmt"
)

const platformNodesUsage = "platform nodes [--json] | platform nodes show <node> [--json] | platform nodes grant <node> <org> | platform nodes revoke <node> <org>"

// platformNodes lists the box's nodes with the organisations each is
// granted to, its state and its disks, shows one of them or, with grant or
// revoke, changes one grant (operators only).
func (c *CLI) platformNodes(ctx context.Context, args []string) error {
	f := c.newFlags("platform nodes", platformNodesUsage)
	jsonOut := f.Bool("json", false, "print JSON (the listing, and show)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		cl, err := c.client(f)
		if err != nil {
			return err
		}
		now := c.serverNow(cl)
		ns, err := cl.PlatformNodes(ctx)
		if err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(c.Stdout, ns)
		}
		narrowTable(c.Stdout, nodeRows(ns, now()))
		return nil
	}
	if len(pos) == 2 && pos[0] == "show" {
		return c.platformNodeShow(ctx, f, pos[1], *jsonOut)
	}
	if len(pos) != 3 || *jsonOut || (pos[0] != "grant" && pos[0] != "revoke") {
		return unknownSub(pos, f.usageError(), "grant", "revoke")
	}
	node, org := pos[1], pos[2]
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if pos[0] == "grant" {
		if err := cl.GrantNode(ctx, node, org); err != nil {
			return err
		}
		fmt.Fprintf(c.Stdout, "%s may now place its apps on node %s\n", org, node)
		return nil
	}
	if err := cl.RevokeNodeGrant(ctx, node, org); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "%s no longer uses node %s\n", org, node)
	return nil
}
