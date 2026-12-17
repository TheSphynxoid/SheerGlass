package cli

import (
	"context"
	"fmt"
	"strings"
)

const platformNodesUsage = "platform nodes [--json] | platform nodes grant <node> <org> | platform nodes revoke <node> <org>"

// platformNodes lists the box's nodes with the organisations each is
// granted to or, with grant or revoke, changes one grant (operators only).
func (c *CLI) platformNodes(ctx context.Context, args []string) error {
	f := c.newFlags("platform nodes", platformNodesUsage)
	jsonOut := f.Bool("json", false, "print JSON (the listing)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		cl, err := c.client(f)
		if err != nil {
			return err
		}
		ns, err := cl.PlatformNodes(ctx)
		if err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(c.Stdout, ns)
		}
		t := newTable(c.Stdout)
		fmt.Fprintln(t, "NODE\tORGANISATIONS\tAPPS\tLAST SEEN")
		for _, n := range ns {
			seen := "never"
			if !n.LastSeen.IsZero() {
				seen = when(n.LastSeen)
			}
			fmt.Fprintf(t, "%s\t%s\t%d\t%s\n", n.Name, dash(strings.Join(n.Orgs, ", ")), n.Apps, seen)
		}
		return t.Flush()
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
