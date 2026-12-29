package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// DefaultLogsSince is how far back logs starts.
const DefaultLogsSince = time.Hour

// logs prints an app's (or one service's or resource's) log lines; with
// -f it keeps printing new ones until interrupted.
func (c *CLI) logs(ctx context.Context, args []string) error {
	f := c.newFlags("logs", "logs <app> [service|resource] [-f] [--since 1h]")
	follow := f.Bool("f", false, "follow new lines")
	since := f.Duration("since", DefaultLogsSince, "how far back to start")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 {
		return f.usageError()
	}
	var service string
	if len(pos) == 2 {
		service = pos[1]
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	rc, err := cl.Logs(ctx, pos[0], service, *since, *follow)
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusForbidden && strings.Contains(ae.Message, "logs.read") {
		// A viewer reads no app logs: they can carry the app's secrets.
		// Keep the API's status and code, so the exit code and --json stay
		// those of a refusal; only the sentence is the CLI's own.
		refused := *ae
		refused.Message = "your role can't read logs: a viewer doesn't, as an app's logs can carry its secrets; ask for the deployer role if you need them"
		if c.agent {
			// An agent's access is its scopes within the person's role:
			// db.read alone reads no logs, whatever the role.
			refused.Message = "this agent's access can't read logs: its scopes don't give logs.read (db.read doesn't). " +
				"If the person's role reads logs, they can sign it in again with `sheerglass login --agent --scope read`"
		}
		return &refused
	}
	if err != nil {
		return err
	}
	defer rc.Close()
	if _, err := io.Copy(c.Stdout, rc); err != nil && !errors.Is(ctx.Err(), context.Canceled) {
		return err
	}
	return nil
}

// metrics prints each service's latest CPU and memory and its restarts
// over the last hour.
func (c *CLI) metrics(ctx context.Context, args []string) error {
	f := c.newFlags("metrics", "metrics <app> [--json]")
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
	m, err := cl.Metrics(ctx, pos[0])
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, m)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "SERVICE\tCPU\tMEMORY\tRESTARTS (1H)")
	for _, s := range m.Services {
		name := s.Service
		if name == "" {
			name = s.Resource + " (resource)"
		}
		cpu := "-" // not known yet
		if s.CPUPercent != nil {
			cpu = fmt.Sprintf("%.1f%%", *s.CPUPercent)
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%d\n", name, cpu, humanBytes(s.MemoryBytes), s.Restarts1h)
	}
	return t.Flush()
}
