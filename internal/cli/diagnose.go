package cli

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

// diagnose prints everything about an app that bears on what is wrong
// with it, in one read: as JSON with --json, or as headed plain text.
func (c *CLI) diagnose(ctx context.Context, args []string) error {
	f := c.newFlags("diagnose", "diagnose <app> [--since 1h] [--json]")
	since := f.Duration("since", DefaultLogsSince, "how far back logs go (at most 24h)")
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
	d, err := cl.Diagnose(ctx, pos[0], *since)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, d)
	}
	printDiagnosis(c.Stdout, d)
	return nil
}

func printDiagnosis(w io.Writer, d *api.Diagnosis) {
	at := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.UTC().Format(time.RFC3339)
	}
	head := func(s string) { fmt.Fprintf(w, "\n== %s\n", s) }

	fmt.Fprintf(w, "Diagnosis of %s at %s\n", d.App, at(d.At))
	if d.Truncated {
		fmt.Fprintln(w, "(cut to fit: the oldest log lines were left out)")
	}
	if len(d.Omitted) > 0 {
		keys := make([]string, 0, len(d.Omitted))
		for k := range d.Omitted {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "Left out: %s (%s)\n", k, d.Omitted[k])
		}
	}

	head("App")
	a := d.AppInfo
	fmt.Fprintf(w, "status %s, nodes %s\n", a.Status, strings.Join(a.Nodes, ", "))
	if a.State != "" {
		fmt.Fprintf(w, "now: %s\n", a.State)
	}
	if cd := a.CurrentDeployment; cd != nil {
		fmt.Fprintf(w, "current deployment %s (spec v%d, %s)\n", cd.ID, cd.SpecVersion, cd.State)
	}
	for _, svc := range sortedKeys(a.UpdateModes) {
		fmt.Fprintf(w, "update mode of %s: %s\n", svc, a.UpdateModes[svc])
	}
	if a.Auto != nil {
		fmt.Fprintf(w, "auto: %s, %d left in budget", a.Auto.Mode, a.Auto.BudgetLeft)
		if a.Auto.Breaker != "" {
			fmt.Fprintf(w, ", breaker %s", a.Auto.Breaker)
		}
		fmt.Fprintln(w)
	}

	head("Deployments")
	t := newTable(w)
	fmt.Fprintln(t, "ID\tSPEC\tSTATE\tSTARTED\tERROR")
	for _, dep := range d.Deployments {
		fmt.Fprintf(t, "%s\tv%d\t%s\t%s\t%s\n", dep.ID, dep.SpecVersion, dep.State, at(dep.StartedAt), dep.Error)
	}
	t.Flush()
	for _, dep := range d.Deployments {
		for _, wn := range dep.Warnings {
			fmt.Fprintf(w, "warning on %s: %s\n", dep.ID, wn)
		}
	}

	head("Spec changes")
	printChanges(w, "since the previous deployment", d.SpecDiffs.Previous, d.SpecDiffs.PreviousDiff)
	printChanges(w, "since the last that succeeded", d.SpecDiffs.LastSucceeded, d.SpecDiffs.LastSucceededTo)

	head("Containers")
	t = newTable(w)
	fmt.Fprintln(t, "SERVICE\tNODE\tSTATE\tHEALTH\tRESTARTS (1H)\tSTARTED\tERROR")
	for _, ct := range d.Containers {
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", ct.Service, ct.Node, ct.State, ct.Health, ct.Restarts1h, at(ct.StartedAt), ct.Error)
	}
	t.Flush()

	if len(d.Health) > 0 {
		head("Health probes")
		for _, h := range d.Health {
			for _, p := range h.Probes {
				fmt.Fprintf(w, "%s on %s at %s: exit %d: %s\n", h.Service, h.Node, at(p.End), p.ExitCode, strings.TrimSpace(p.Output))
			}
		}
	}

	head("Metrics")
	if d.Metrics.Unavailable != "" {
		fmt.Fprintf(w, "unavailable: %s\n", d.Metrics.Unavailable)
	} else {
		t = newTable(w)
		fmt.Fprintln(t, "SERVICE\tCPU\tMEMORY\tRESTARTS (1H)")
		for _, s := range d.Metrics.Now {
			name := s.Service
			if name == "" {
				name = s.Resource + " (resource)"
			}
			fmt.Fprintf(t, "%s\t%.1f%%\t%s\t%d\n", name, s.CPUPercent, humanBytes(s.MemoryBytes), s.Restarts1h)
		}
		t.Flush()
	}

	for _, l := range d.Logs {
		head("Logs of " + l.Service)
		if l.Truncated {
			fmt.Fprintln(w, "(older lines left out)")
		}
		for _, line := range l.Lines {
			fmt.Fprintln(w, line)
		}
	}

	if len(d.Events) > 0 {
		head("Events")
		for _, e := range d.Events {
			open := ""
			if e.Open {
				open = " (open)"
			}
			fmt.Fprintf(w, "%s %s %s%s: %s\n", at(e.At), e.Severity, e.Kind, open, e.Summary)
		}
	}

	head("Runs")
	t = newTable(w)
	fmt.Fprintln(t, "ID\tJOB\tSERVICE\tSTATE\tEXIT\tAT\tERROR")
	for _, r := range d.Runs {
		exit, when := "-", "-"
		if r.ExitCode != nil {
			exit = fmt.Sprint(*r.ExitCode)
		}
		if r.At != nil {
			when = at(*r.At)
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Job, r.Service, r.State, exit, when, r.Error)
	}
	t.Flush()

	head("Backups")
	t = newTable(w)
	fmt.Fprintln(t, "RESOURCE\tTARGET\tKIND\tOK\tSIZE\tAT\tERROR")
	for _, b := range d.Backups {
		fmt.Fprintf(t, "%s\t%s\t%s\t%t\t%s\t%s\t%s\n", b.Resource, b.Target, b.Kind, b.OK, humanBytes(b.SizeBytes), at(b.At), b.Error)
	}
	t.Flush()

	if len(d.Audit) > 0 {
		head("Audit")
		for _, e := range d.Audit {
			fmt.Fprintf(w, "%s %s %s %s\n", at(e.At), e.Actor, e.Action, e.Target)
		}
	}

	head("Nodes")
	t = newTable(w)
	fmt.Fprintln(t, "NODE\tREPORTING\tLAST SEEN\tDISKS")
	for _, n := range d.Nodes {
		name := n.Name
		if name == "" {
			name = n.ID
		}
		var disks []string
		for _, dk := range n.Disks {
			disks = append(disks, fmt.Sprintf("%s %s free of %s", dk.Mount, humanBytes(dk.FreeBytes), humanBytes(dk.SizeBytes)))
		}
		fmt.Fprintf(t, "%s\t%t\t%s\t%s\n", name, n.Reporting, at(n.LastSeen), strings.Join(disks, "; "))
	}
	t.Flush()

	head("Proposals")
	if len(d.Proposals.Open) == 0 {
		fmt.Fprintln(w, "none open")
	}
	for _, p := range d.Proposals.Open {
		fmt.Fprintf(w, "%s by %s, %s, %d actions, opened %s\n", p.ID, p.Label, p.State, len(p.Actions), at(p.CreatedAt))
	}
	for _, x := range d.Proposals.Auto {
		fmt.Fprintf(w, "auto: %s %s at %s\n", x.Method, x.State, at(x.At))
	}
}

func printChanges(w io.Writer, what, id string, cs []spec.Change) {
	if id == "" {
		fmt.Fprintf(w, "%s: no earlier deployment\n", what)
		return
	}
	if len(cs) == 0 {
		fmt.Fprintf(w, "%s (%s): none\n", what, id)
		return
	}
	fmt.Fprintf(w, "%s (%s):\n", what, id)
	for _, ch := range cs {
		switch ch.Kind {
		case spec.ChangeChanged:
			fmt.Fprintf(w, "  %s: %s -> %s\n", ch.Path, ch.Old, ch.New)
		case spec.ChangeAdded:
			fmt.Fprintf(w, "  + %s %s\n", ch.Path, ch.New)
		default:
			fmt.Fprintf(w, "  - %s %s\n", ch.Path, ch.Old)
		}
	}
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
