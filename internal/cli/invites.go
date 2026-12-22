package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const invitesUsage = "invites [--platform] [--json] | invites revoke <id> [--platform]"

// invites lists the open invites of the organisation, or with --platform
// the operator invites: never their codes.
func (c *CLI) invites(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "revoke" {
		return c.invitesRevoke(ctx, args[1:])
	}
	f := c.newFlags("invites", "invites [--platform] [--json]")
	platform := f.Bool("platform", false, "the operator invites (operators only)")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return unknownSub(pos, errors.New("usage: sheerglass "+invitesUsage))
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	var vs []api.InviteView
	if *platform {
		vs, err = cl.PlatformInvites(ctx)
	} else {
		vs, err = cl.Invites(ctx)
	}
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, vs)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "ID\tROLE\tAPPS\tBY\tEXPIRES")
	for _, v := range vs {
		role := v.Role
		if v.Operator {
			role = "operator"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", v.ID, role, appsColumn(v.Apps), v.By, when(v.ExpiresAt))
	}
	return t.Flush()
}

func (c *CLI) invitesRevoke(ctx context.Context, args []string) error {
	f := c.newFlags("invites revoke", "invites revoke <id> [--platform]")
	platform := f.Bool("platform", false, "an operator invite (operators only)")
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
	if *platform {
		err = cl.RevokePlatformInvite(ctx, pos[0])
	} else {
		err = cl.RevokeInvite(ctx, pos[0])
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "revoked invite %s: nobody can accept it\n", pos[0])
	return nil
}
