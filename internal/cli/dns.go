package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// dns lists what SheerGlass created in Cloudflare (DNS records and tunnel
// routes) and deletes an unused DNS record.
func (c *CLI) dns(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "list":
			return c.dnsList(ctx, args[1:])
		case "delete":
			return c.dnsDelete(ctx, args[1:])
		}
	}
	return unknownSub(args, errors.New("usage: sheerglass dns list [--json] | dns delete <host> [--yes]"))
}

// dnsState is how a record is shown: in use, unused, or not managed.
func dnsState(r api.DNSRow) string {
	switch {
	case !r.Managed:
		return "not managed"
	case r.Assigned:
		return "assigned" // to another organisation, by an operator
	case r.InUse:
		return "in use"
	}
	return "unused"
}

// dnsUser is who uses a host: the app, SheerGlass itself (the public
// entry), or a dash.
func dnsUser(app, usedBy string) string {
	if app == "" && usedBy != "" {
		return "SheerGlass (" + usedBy + ")"
	}
	return orDash(app)
}

func (c *CLI) dnsList(ctx context.Context, args []string) error {
	f := c.newFlags("dns list", "dns list [--json]")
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
	v, err := cl.DNS(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, v)
	}
	if v.BoxPublished {
		// Outside the default organisation: the hosts an operator assigned
		// to it, published by the box.
		if len(v.AssignedHosts) == 0 {
			fmt.Fprintln(c.Stdout, "no hostname is assigned to this organisation (an operator assigns one: sheerglass platform hosts assign <host> --to <org>)")
		} else {
			t := newTable(c.Stdout)
			fmt.Fprintln(t, "ASSIGNED HOST\tSUBTREE\tSTATE")
			for _, h := range v.AssignedHosts {
				state := "unused"
				if h.InUse {
					state = "in use"
				}
				fmt.Fprintf(t, "%s\t%s\t%s\n", h.Host, yesNo(h.Subtree), state)
			}
			if err := t.Flush(); err != nil {
				return err
			}
			fmt.Fprintln(c.Stdout, "the box publishes these hosts (tunnel route and DNS record) when an app is deployed on one")
		}
		if len(v.Records) == 0 && len(v.Routes) == 0 {
			for _, w := range v.Warnings {
				fmt.Fprintf(c.Stdout, "warning: %s\n", w)
			}
			return nil
		}
		fmt.Fprintln(c.Stdout)
	}
	if len(v.Records) == 0 {
		fmt.Fprintln(c.Stdout, "no DNS records (no managed zone, or none holds a SheerGlass record)")
	} else {
		t := newTable(c.Stdout)
		fmt.Fprintln(t, "ZONE\tHOST\tTYPE\tTARGET\tSTATE\tAPP\tDEPLOYMENT\tCREATED\tUPDATED")
		for _, r := range v.Records {
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Zone, r.Host, r.Type, r.Target, dnsState(r),
				dnsUser(r.App, r.UsedBy), orDash(r.Deployment), when(r.Created), when(r.Modified))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}
	if len(v.Routes) > 0 {
		fmt.Fprintln(c.Stdout)
		t := newTable(c.Stdout)
		fmt.Fprintln(t, "ROUTES\tSTATE\tAPP")
		for _, r := range v.Routes {
			state := "unused"
			switch {
			case r.InUse:
				state = "in use"
			case r.Assigned:
				state = "assigned"
			}
			fmt.Fprintf(t, "%s\t%s\t%s\n", r.Host, state, dnsUser(r.App, r.UsedBy))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}
	for _, w := range v.Warnings {
		fmt.Fprintf(c.Stdout, "warning: %s\n", w)
	}
	return nil
}

// dnsDelete deletes the one tagged record of a host. Without --yes it
// shows the record and asks; without a terminal to ask on, it shows it and
// changes nothing.
func (c *CLI) dnsDelete(ctx context.Context, args []string) error {
	f := c.newFlags("dns delete", "dns delete <host> [--yes]")
	yes := f.Bool("yes", false, "delete without asking")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] == "" {
		return f.usageError()
	}
	host := strings.TrimSuffix(strings.ToLower(pos[0]), ".")
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	v, err := cl.DNS(ctx)
	if err != nil {
		return err
	}
	var tagged, other []api.DNSRow
	for _, r := range v.Records {
		switch {
		case r.Host != host:
		case r.Managed:
			tagged = append(tagged, r)
		default:
			other = append(other, r)
		}
	}
	switch {
	case len(tagged) == 0 && len(other) > 0:
		return fmt.Errorf("the records of %s are not managed by SheerGlass: delete them in the Cloudflare dashboard if you mean to", host)
	case len(tagged) == 0:
		return fmt.Errorf("no record of %s that SheerGlass manages (see `sheerglass dns list`)", host)
	case slices.ContainsFunc(tagged, func(r api.DNSRow) bool { return r.Assigned }):
		// The server refuses it too; refused here before asking.
		return fmt.Errorf("the record of %s belongs to a host an operator assigned to another organisation; it cannot be changed here", host)
	case len(tagged) > 1:
		var ids []string
		for _, r := range tagged {
			ids = append(ids, fmt.Sprintf("%s %s (id %s)", r.Type, r.Target, r.ID))
		}
		return fmt.Errorf("%s has %d records managed by SheerGlass, so none is deleted: %s", host, len(tagged), strings.Join(ids, "; "))
	}
	r := tagged[0]
	if r.InUse && r.App == "" && r.UsedBy == api.UsedByPublicEntry {
		return fmt.Errorf("%s is the public entry's hostname (public.hostname), so SheerGlass uses it: turn the public entry off (public.mode off) before deleting its record", host)
	}
	if r.InUse {
		return fmt.Errorf("%s is in use by app %s: change the app's domain first (sheerglass domain set), then delete the record", host, r.App)
	}
	fmt.Fprintf(c.Stdout, "delete the %s record of %s in zone %s (target %s)\n", r.Type, r.Host, r.Zone, r.Target)
	if !*yes {
		if !stdinIsTerminal(c.Stdin) {
			fmt.Fprintln(c.Stdout, "nothing changed: pass --yes to delete")
			return nil
		}
		fmt.Fprint(c.Stdout, "Delete? [y/N] ")
		line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return errors.New("record not deleted")
		}
	}
	if err := cl.DeleteDNS(ctx, r.ZoneID, r.ID); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "deleted the %s record of %s\n", r.Type, r.Host)
	return nil
}
