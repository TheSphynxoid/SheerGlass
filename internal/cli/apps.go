package cli

import (
	"context"
	"fmt"
	"strings"
)

// apps lists the apps with their status, node and domains.
func (c *CLI) apps(ctx context.Context, args []string) error {
	f := c.newFlags("apps", "apps [--json]")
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
	apps, err := cl.Apps(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, apps)
	}
	if len(apps) == 0 {
		fmt.Fprintln(c.Stdout, "no apps")
		return nil
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "APP\tSTATUS\tNODE\tDOMAINS\tDEPLOYED")
	for _, a := range apps {
		deployed := "-"
		if d := a.LatestDeployment; d != nil {
			deployed = when(d.StartedAt)
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", a.Name, marked(a.Status, a.Status == "failed" || a.Status == "degraded"),
			orDash(a.Node), orDash(strings.Join(a.Domains, ", ")), deployed)
	}
	return t.Flush()
}

// app prints one app: its spec with an explanation of each value, its
// containers and its last deployments.
func (c *CLI) app(ctx context.Context, args []string) error {
	f := c.newFlags("app", "app <app> [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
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
	d, err := cl.App(ctx, pos[0])
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, d)
	}
	fmt.Fprintf(c.Stdout, "%s  %s  (spec v%d, node %s)\n", d.Name, d.Status, d.SpecVersion, orDash(d.Node))
	if d.LatestDeployment != nil && d.LatestDeployment.Commit != "" {
		fmt.Fprintf(c.Stdout, "commit: %s\n", shortCommit(d.LatestDeployment.Commit))
	}
	if len(d.Domains) > 0 {
		fmt.Fprintf(c.Stdout, "domains: %s\n", strings.Join(d.Domains, ", "))
	}
	if len(d.Resources) > 0 {
		fmt.Fprintf(c.Stdout, "resources: %s\n", strings.Join(d.Resources, ", "))
	}

	fmt.Fprintln(c.Stdout, "\nSPEC")
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "FIELD\tVALUE\tMEANING")
	for _, sf := range d.Spec {
		fmt.Fprintf(t, "%s\t%s\t%s\n", sf.Path, sf.Value, sf.Explain)
	}
	if err := t.Flush(); err != nil {
		return err
	}

	fmt.Fprintln(c.Stdout, "\nCONTAINERS")
	if len(d.Containers) == 0 {
		fmt.Fprintln(c.Stdout, "none reported")
	} else {
		t = newTable(c.Stdout)
		fmt.Fprintln(t, "CONTAINER\tNODE\tSTATE\tHEALTH\tERROR")
		for _, ct := range d.Containers {
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", ct.Name, ct.Node, ct.State, orDash(ct.Health), orDash(ct.Error))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}

	fmt.Fprintln(c.Stdout, "\nDEPLOYMENTS")
	if len(d.Deployments) == 0 {
		fmt.Fprintln(c.Stdout, "none")
		return nil
	}
	t = newTable(c.Stdout)
	fmt.Fprintln(t, "ID\tSPEC\tSTATE\tSTARTED\tACTOR\tCOMMIT\tERROR")
	for _, dep := range d.Deployments {
		fmt.Fprintf(t, "%s\tv%d\t%s\t%s\t%s\t%s\t%s\n", dep.ID, dep.SpecVersion, marked(dep.State, dep.State == "failed"),
			when(dep.StartedAt), orDash(dep.Actor), orDash(shortCommit(dep.Commit)), orDash(dep.Error))
	}
	return t.Flush()
}
