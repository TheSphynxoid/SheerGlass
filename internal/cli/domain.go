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

// domain changes an exposed service's domain without a commit in the app's
// repo: the domain is stored as a dashboard override on top of
// sheerglass.yaml and the app's current images are redeployed with it.
func (c *CLI) domain(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "set":
			return c.domainChange(ctx, "domain set", "domain set <app> <service> <host> [--delete-old] [--yes] [--no-wait] [--timeout 10m]", args[1:], 3)
		case "reset":
			return c.domainChange(ctx, "domain reset", "domain reset <app> <service> [--delete-old] [--yes] [--no-wait] [--timeout 10m]", args[1:], 2)
		}
	}
	return unknownSub(args, errors.New("usage: sheerglass domain set <app> <service> <host> [--delete-old] | domain reset <app> <service> [--delete-old]"))
}

// domainChange is domain set (n = 3 arguments, the host last) and domain
// reset (n = 2): it prints the plan, asks unless --yes, then applies it and
// follows the redeploy. Without --yes and without a terminal to ask on, it
// prints the plan only and changes nothing. With --delete-old, the old
// host's DNS record is deleted once the change is applied; if it cannot be,
// that is a warning and the change stands.
func (c *CLI) domainChange(ctx context.Context, name, usage string, args []string, n int) error {
	f := c.newFlags(name, usage)
	yes := f.Bool("yes", false, "apply without asking")
	deleteOld := f.Bool("delete-old", false, "also delete the old host's DNS record (one SheerGlass manages) once the change is applied")
	noWait := f.Bool("no-wait", false, "do not follow the redeploy")
	timeout := f.Duration("timeout", DefaultDeployTimeout, "how long to follow the redeploy")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != n || slices.Contains(pos, "") {
		return f.usageError()
	}
	app, service, host := pos[0], pos[1], ""
	if n == 3 {
		host = pos[2]
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	plan, err := cl.PlanDomain(ctx, app, service, host)
	if err != nil {
		return err
	}
	c.printDomainPlan(app, service, plan, *deleteOld)
	if !*yes {
		if !stdinIsTerminal(c.Stdin) {
			fmt.Fprintln(c.Stdout, "nothing changed: pass --yes to apply")
			return nil
		}
		fmt.Fprint(c.Stdout, "Apply? [y/N] ")
		line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return errors.New("domain not changed")
		}
	}
	var res *api.DomainChangeResponse
	if host == "" {
		res, err = cl.ResetDomain(ctx, app, service, *deleteOld)
	} else {
		res, err = cl.SetDomain(ctx, app, service, host, *deleteOld)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "deployment %s started\n", res.DeploymentID)
	if res.OldRecordDeleted {
		fmt.Fprintf(c.Stdout, "deleted the DNS record of %s\n", plan.From)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(c.Stdout, "warning: %s\n", w)
	}
	if *noWait {
		return nil
	}
	return c.follow(ctx, cl, res.DeploymentID, *timeout)
}

// printDomainPlan prints what a domain change does; deleteOld: the old
// host's record is to be deleted.
func (c *CLI) printDomainPlan(app, service string, p *api.DomainPlan, deleteOld bool) {
	zone := func(z string) string {
		if z == "" {
			return "no managed zone"
		}
		return "zone " + z
	}
	host := func(h string) string {
		if h == "" {
			return "(no domain)"
		}
		return h
	}
	fmt.Fprintf(c.Stdout, "domain of %s/%s\n", app, service)
	fmt.Fprintf(c.Stdout, "  from: %s (%s)\n", host(p.From), zone(p.ZoneFrom))
	if p.To == "" {
		fmt.Fprintf(c.Stdout, "  to:   %s: the service gets no public route\n", host(p.To))
	} else {
		fmt.Fprintf(c.Stdout, "  to:   %s (%s): a tunnel route and a DNS record pointing at the tunnel\n", p.To, zone(p.ZoneTo))
	}
	switch {
	case deleteOld && p.OldRecordManaged:
		fmt.Fprintf(c.Stdout, "  old record: the DNS record of %s is deleted once the change is applied (--delete-old)\n", p.From)
	case deleteOld:
		fmt.Fprintf(c.Stdout, "  old record: %s has no DNS record SheerGlass manages, so --delete-old deletes nothing\n", host(p.From))
	case p.OldRecordKept:
		fmt.Fprintf(c.Stdout, "  old record: the DNS record of %s is kept; the host stops answering once its route moves "+
			"(pass --delete-old to delete it, or remove it later with `sheerglass dns delete`)\n", p.From)
	}
	if p.Gap != "" {
		fmt.Fprintf(c.Stdout, "  %s\n", p.Gap)
	}
}
