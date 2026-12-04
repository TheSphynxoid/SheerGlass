package cli

import (
	"context"
	"fmt"
	"strings"
)

// zones lists the Cloudflare zones the API token can see, each marked
// managed when it is in cloudflare.zones, and the token check: the same as
// the Cloudflare settings page's zone picker. It only reads.
func (c *CLI) zones(ctx context.Context, args []string) error {
	f := c.newFlags("zones", "zones [--json]")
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
	v, err := cl.Zones(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, v)
	}
	if len(v.Zones) == 0 {
		fmt.Fprintln(c.Stdout, "no zones (the API token sees none)")
	} else {
		t := newTable(c.Stdout)
		fmt.Fprintln(t, "ZONE\tSTATUS\tMANAGED\tID")
		for _, z := range v.Zones {
			managed := "no"
			if z.Managed {
				managed = "yes"
			}
			status := orDash(z.Status)
			if z.Unlisted {
				status = "not visible to the token"
			}
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", z.Name, status, managed, z.ID)
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}
	token := "token: active"
	if !v.Token.Active {
		token = "token: not active"
	}
	if len(v.Token.Missing) > 0 {
		token += "; missing " + strings.Join(v.Token.Missing, ", ")
	}
	fmt.Fprintln(c.Stdout, token)
	return nil
}
