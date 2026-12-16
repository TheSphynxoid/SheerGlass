package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const notificationsUsage = "notifications [--unread] [--org S] [--app A] [--kind K] [--severity S] [--json] | notifications read <id>... | --all"

// notifications lists the caller's inbox, across their organisations (an
// agent's: its grant's), and marks it read.
func (c *CLI) notifications(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "read" {
		return c.notificationsRead(ctx, args[1:])
	}
	f := c.newFlags("notifications", "notifications [--unread] [--org S] [--app A] [--kind K] [--severity S] [--json]")
	unread := f.Bool("unread", false, "only unread notifications")
	org := f.String("org", "", "only this organisation's (its slug)")
	app := f.String("app", "", "only this app's")
	kind := f.String("kind", "", "only this kind (deploy.failed, service.down...)")
	severity := f.String("severity", "", "only this severity: critical, warning or info")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return unknownSub(pos, errors.New("usage: sheerglass "+notificationsUsage))
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	ns, err := cl.Notifications(ctx, api.InboxQuery{Unread: *unread, Org: *org, App: *app, Kind: *kind, Severity: *severity})
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, ns)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "ID\tWHEN\tSEVERITY\tWHERE\tTITLE\tREAD")
	for _, n := range ns {
		where := n.Org
		if n.Box {
			where = "box"
		}
		if n.App != "" {
			where += "/" + n.App
		}
		read := "no"
		if n.Read {
			read = "yes"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\n", n.ID, when(n.At), n.Severity, where, oneLineCell(n.Title), read)
	}
	return t.Flush()
}

// oneLineCell is s on one line, for a table cell: a space for each break
// and tab, and without other control and format characters, which a
// terminal would act on.
func oneLineCell(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r == '\u2028' || r == '\u2029':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

func (c *CLI) notificationsRead(ctx context.Context, args []string) error {
	f := c.newFlags("notifications read", "notifications read <id>... | --all")
	all := f.Bool("all", false, "mark every notification read")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if *all == (len(pos) > 0) {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if err := cl.MarkRead(ctx, api.MarkReadRequest{IDs: pos, All: *all}); err != nil {
		return err
	}
	if *all {
		fmt.Fprintln(c.Stdout, "marked every notification read")
	} else {
		fmt.Fprintf(c.Stdout, "marked %d notification(s) read\n", len(pos))
	}
	return nil
}

// notifyMutes lists the caller's mutes in the organisation.
func (c *CLI) notifyMutes(ctx context.Context, args []string) error {
	f := c.newFlags("notify mutes", "notify mutes [--json]")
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
	ms, err := cl.Mutes(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, ms)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "ID\tKIND\tAPP\tUNTIL")
	for _, m := range ms {
		until := "removed"
		if !m.Until.IsZero() {
			until = when(m.Until)
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", m.ID, anyCell(m.Kind), anyCell(m.App), until)
	}
	return t.Flush()
}

// anyCell shows an empty filter as "any".
func anyCell(s string) string {
	if s == "" {
		return "any"
	}
	return s
}

// notifyMute mutes a kind, an app, or both: email only.
func (c *CLI) notifyMute(ctx context.Context, args []string) error {
	f := c.newFlags("notify mute", "notify mute [--kind K] [--app A] [--for D]")
	kind := f.String("kind", "", "the kind to mute (deploy.failed, service.down...)")
	app := f.String("app", "", "the app to mute")
	dur := f.String("for", "", "how long (2h, 30m); empty: until removed")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *kind == "" && *app == "" {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	m, err := cl.SetMute(ctx, api.MuteRequest{Kind: *kind, App: *app, For: *dur})
	if err != nil {
		return err
	}
	until := "until removed"
	if !m.Until.IsZero() {
		until = "until " + when(m.Until)
	}
	fmt.Fprintf(c.Stdout, "muted %s of %s by email, %s (mute %s); the inbox still gets them\n", anyCell(m.Kind), anyCell(m.App), until, m.ID)
	return nil
}

// notifyUnmute removes one of the caller's mutes.
func (c *CLI) notifyUnmute(ctx context.Context, args []string) error {
	f := c.newFlags("notify unmute", "notify unmute <id>")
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
	if err := cl.DeleteMute(ctx, pos[0]); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "removed mute %s\n", pos[0])
	return nil
}
