package cli

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// env prints an app's variables per service with their sources; secret
// values come masked from the server.
func (c *CLI) env(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "set" {
		return c.envSet(ctx, args[1:])
	}
	if len(args) > 0 && args[0] == "reset" {
		return c.envReset(ctx, args[1:])
	}
	f := c.newFlags("env", "env <app> [--json]")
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
	services, err := cl.Env(ctx, pos[0])
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, api.EnvResponse{Services: services})
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "SERVICE\tNAME\tVALUE\tSOURCE")
	for _, s := range slices.Sorted(maps.Keys(services)) {
		for _, v := range services[s] {
			source := v.Source
			if v.Conflict {
				source += " (overrides file)"
			}
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", s, v.Name, v.Value, source)
		}
	}
	return t.Flush()
}

// envSet sets a dashboard override: <service>.<NAME>=<value>.
func (c *CLI) envSet(ctx context.Context, args []string) error {
	f := c.newFlags("env set", "env set <app> <service>.<NAME>=<value>")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return f.usageError()
	}
	name, value, ok := strings.Cut(pos[1], "=")
	if service, _, dotted := strings.Cut(name, "."); !ok || !dotted || service == "" {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if err := cl.SetEnv(ctx, pos[0], name, value); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "%s of %s set; it applies at the next deploy\n", name, pos[0])
	return nil
}

// envReset removes a dashboard override: <service>.<NAME>.
func (c *CLI) envReset(ctx context.Context, args []string) error {
	f := c.newFlags("env reset", "env reset <app> <service>.<NAME>")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return f.usageError()
	}
	if service, name, dotted := strings.Cut(pos[1], "."); !dotted || service == "" || name == "" {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if err := cl.ResetEnv(ctx, pos[0], pos[1]); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "override %s of %s removed; the spec file's value applies at the next deploy\n", pos[1], pos[0])
	return nil
}
