package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// redeploy re-runs the latest deployment, or an earlier deployment's images
// with the current spec, overrides and secrets; it prints the image changes
// and follows the deployment like deploy.
func (c *CLI) redeploy(ctx context.Context, args []string) error {
	f := c.newFlags("redeploy", "redeploy <app> [--deployment <id>] [--dry-run] [--no-wait] [--timeout 10m]")
	id := f.String("deployment", "", "the deployment whose images to run (default: the latest)")
	dry := f.Bool("dry-run", false, "print the image changes and change nothing")
	noWait := f.Bool("no-wait", false, "do not follow the deployment")
	timeout := f.Duration("timeout", DefaultDeployTimeout, "how long to follow the deployment")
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
	res, err := cl.Redeploy(ctx, pos[0], api.RedeployRequest{DeploymentID: *id}, *dry)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "images of %s\n", res.Plan.From)
	if len(res.Plan.Changes) == 0 {
		fmt.Fprintln(c.Stdout, "no image changes")
	}
	for _, ch := range res.Plan.Changes {
		fmt.Fprintf(c.Stdout, "  %s: %s -> %s\n", ch.Service, ch.From, ch.To)
	}
	if len(res.Plan.Ignored) > 0 {
		fmt.Fprintf(c.Stdout, "ignored (not in the current spec): %s\n", strings.Join(res.Plan.Ignored, ", "))
	}
	fmt.Fprintln(c.Stdout, "services with image: follow the current spec")
	if *dry {
		return nil
	}
	fmt.Fprintf(c.Stdout, "deployment %s started\n", res.DeploymentID)
	for _, w := range res.Warnings {
		fmt.Fprintf(c.Stdout, "warning: %s\n", w)
	}
	if *noWait {
		return nil
	}
	return c.follow(ctx, cl, res.DeploymentID, *timeout)
}
