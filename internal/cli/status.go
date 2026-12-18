package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
)

// statusWait bounds how long status waits for the server's answer: a server
// that can't start (its master key, say) stays behind its socket, which takes
// the connection and never answers. A variable so tests need not wait.
var statusWait = 30 * time.Second

// statusDeadline is status's one deadline, statusWait from now, for the
// status and the audit log's comparison together. A variable so tests can
// count them.
var statusDeadline = func(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, statusWait, errNoAnswer)
}

var errNoAnswer = errors.New("no answer in time")

// noAnswer is status's error for a server that took the connection and said
// nothing.
func noAnswer(server string) error {
	return fmt.Errorf("the server at %s took the connection but didn't answer within %s. A server that can't start does that: "+
		"its socket waits for it. On the box, `systemctl status sheerglassd` and `journalctl -u sheerglassd -n 50` say why", termLine(server), statusWait)
}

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
	sctx, cancel := statusDeadline(ctx)
	defer cancel()
	st, err := cl.Status(sctx)
	if err != nil {
		if errors.Is(context.Cause(sctx), errNoAnswer) {
			return noAnswer(shownServer(cl.BaseURL))
		}
		return err
	}
	// The audit log, compared with what this computer saw: one page at most,
	// and quiet unless something is new or wrong, within what is left of the
	// same deadline.
	if r := c.witness(sctx, cl, f, witness{onePage: true}); r.conflict != nil {
		fmt.Fprintln(c.Stderr, "! audit log: "+termSafe(r.conflict.Error())+". `sheerglass audit verify` says more.")
	} else {
		c.report(r, true)
	}
	if *jsonOut {
		return printJSON(c.Stdout, st)
	}
	if st.SelfBackup != "" {
		fmt.Fprintln(c.Stdout, termLine(st.SelfBackup))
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
		// A security problem's text comes from outside.
		fmt.Fprintln(c.Stdout, marked(termLine(oneLineCell(msg)), true))
	}

	// An accepted break of the audit log is said wherever the log is, even
	// while it is intact since: within what is left of the deadline, and
	// only for a token that may check the whole log.
	if v, err := verifyAudit(sctx, cl); err == nil {
		printAuditBreaks(c.Stdout, v.Breaks)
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
			t.row(a.Name, strconv.Itoa(a.SpecVersion), orDash(d.ID),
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
			t.row(n.Name, n.ID, n.Arch, orDash(n.Location), when(n.LastSeen))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}

	if len(st.Backups) > 0 {
		fmt.Fprintln(c.Stdout)
		if err := printBackups(c.Stdout, st.Backups, false); err != nil {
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
			t.row(v...)
		}
		return t.Flush()
	}
	return nil
}

// printBackups writes a table of backup states, marking the ones that
// are not protected off-box; with notes, each one's missing access keys
// under it (status says them among its warnings).
func printBackups(w io.Writer, bs []api.BackupStatus, notes bool) error {
	t := newTable(w)
	fmt.Fprintln(t, "BACKUP\tSTATE\tLAST OK\tLAST CHECK\tSIZE\tERROR")
	for _, b := range bs {
		size := "-"
		if b.SizeBytes > 0 {
			size = humanBytes(b.SizeBytes)
		}
		t.row(b.Resource, marked(b.State, b.State != backup.StateProtectedOffbox),
			when(b.LastOK), when(b.LastCheck), size, orDash(b.LastError))
	}
	if err := t.Flush(); err != nil {
		return err
	}
	// Too long for the table: under it, each on its own line.
	for _, b := range bs {
		if notes && b.NoKeys != "" {
			fmt.Fprintln(w, marked(termLine(oneLineCell(b.Resource+": "+b.NoKeys)), true))
		}
	}
	return nil
}
