package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
)

// status prints the control plane's own backup state first, then the
// warnings, then apps with their latest deployment, nodes, backups and
// volumes. Warnings, backups that are off, failed, unverified or on-box
// only, and volumes at warn or full, are marked "!".
func (c *CLI) status(ctx context.Context, args []string) error {
	f := c.newFlags("status", "status [--json]")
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
	st, err := cl.Status(ctx)
	if err != nil {
		return err
	}
	// The audit log, compared with what this computer saw: one page at most,
	// and quiet unless something is new or wrong.
	if r := c.witness(ctx, cl, f, witness{onePage: true}); r.conflict != nil {
		fmt.Fprintln(c.Stderr, "! audit log: "+termSafe(r.conflict.Error())+". `sheerglass audit verify` says more.")
	} else {
		c.report(r, true)
	}
	if *jsonOut {
		return printJSON(c.Stdout, st)
	}
	if st.SelfBackup != "" {
		fmt.Fprintln(c.Stdout, st.SelfBackup)
	}
	for _, w := range st.Warnings {
		// The self-backup line above already says it.
		if w.Kind == api.WarnSelfBackup && st.SelfBackup != "" {
			continue
		}
		msg := w.Message
		if w.Kind == api.WarnUpdateAvailable {
			if v, r, ok := parseUpdateWarning(msg); ok {
				msg = "update available: " + v + " (running " + r + ")"
			}
		}
		if w.Key != "" {
			msg = w.Key + ": " + msg
		}
		fmt.Fprintln(c.Stdout, marked(msg, true))
	}

	fmt.Fprintln(c.Stdout)
	if len(st.Apps) == 0 {
		fmt.Fprintln(c.Stdout, "no apps")
	} else {
		t := newTable(c.Stdout)
		fmt.Fprintln(t, "APP\tSPEC\tDEPLOYMENT\tSTATE\tSTARTED\tERROR")
		for _, a := range st.Apps {
			d := a.LatestDeployment
			if d == nil {
				d = &api.Deployment{}
			}
			fmt.Fprintf(t, "%s\t%d\t%s\t%s\t%s\t%s\n", a.Name, a.SpecVersion, orDash(d.ID),
				marked(orDash(d.State), d.State == api.DeployFailed), when(d.StartedAt), orDash(d.Error))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}

	if len(st.Nodes) > 0 {
		fmt.Fprintln(c.Stdout)
		t := newTable(c.Stdout)
		fmt.Fprintln(t, "NODE\tID\tARCH\tLOCATION\tLAST SEEN")
		for _, n := range st.Nodes {
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", n.Name, n.ID, n.Arch, orDash(n.Location), when(n.LastSeen))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}

	if len(st.Backups) > 0 {
		fmt.Fprintln(c.Stdout)
		if err := printBackups(c.Stdout, st.Backups); err != nil {
			return err
		}
	}

	var vols [][]string
	for _, a := range st.Apps {
		for _, v := range a.Volumes {
			capacity := "grows"
			if v.CapBytes > 0 {
				capacity = humanBytes(v.CapBytes)
			}
			vols = append(vols, []string{a.Name + "/" + v.Name, humanBytes(v.UsedBytes), capacity,
				marked(v.Level, v.Level == volume.Warn || v.Level == volume.Full)})
		}
	}
	if len(vols) > 0 {
		fmt.Fprintln(c.Stdout)
		t := newTable(c.Stdout)
		fmt.Fprintln(t, "VOLUME\tUSED\tCAP\tLEVEL")
		for _, v := range vols {
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", v[0], v[1], v[2], v[3])
		}
		return t.Flush()
	}
	return nil
}

// printBackups writes a table of backup states, marking the ones that
// are not protected off-box.
func printBackups(w io.Writer, bs []api.BackupStatus) error {
	t := newTable(w)
	fmt.Fprintln(t, "BACKUP\tSTATE\tLAST OK\tLAST CHECK\tSIZE\tERROR")
	for _, b := range bs {
		size := "-"
		if b.SizeBytes > 0 {
			size = humanBytes(b.SizeBytes)
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\n", b.Resource, marked(b.State, b.State != backup.StateProtectedOffbox),
			when(b.LastOK), when(b.LastCheck), size, orDash(b.LastError))
	}
	return t.Flush()
}
