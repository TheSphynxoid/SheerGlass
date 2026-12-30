package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// apps lists the apps with their status, node and domains.
func (c *CLI) apps(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "rename":
			return c.appsRename(ctx, args[1:])
		case "move":
			return c.appsMove(ctx, args[1:])
		case "remove":
			return c.appsRemove(ctx, args[1:])
		}
	}
	f := c.newFlags("apps", "apps [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return unknownSub(pos, f.usageError())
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
		t.row(a.Name, marked(a.Status, a.Status == "failed" || a.Status == "degraded"),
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
	if d.Status == api.StatusNone && d.SpecVersion == 0 {
		name := termLine(d.Name)
		fmt.Fprintf(c.Stdout, "%s  %s  (never deployed)\nIts secrets wait for the first deploy: sheerglass secret list %s\n"+
			"Made by mistake? sheerglass apps remove %s\n", name, termLine(d.Status), name, name)
		return nil
	}
	fmt.Fprintf(c.Stdout, "%s  %s  (spec v%d, node %s)\n", termLine(d.Name), termLine(d.Status), d.SpecVersion, termLine(orDash(d.Node)))
	if d.LatestDeployment != nil && d.LatestDeployment.Commit != "" {
		fmt.Fprintf(c.Stdout, "commit: %s\n", termLine(shortCommit(d.LatestDeployment.Commit)))
	}
	if d.RenamedFrom != "" {
		fmt.Fprintf(c.Stdout, "renamed: it was %s until %s; a project whose %s still says so does not deploy to it\n", termLine(d.RenamedFrom), when(*d.RenamedAt), SpecFile)
	}
	if d.RenameWarning != "" {
		fmt.Fprintf(c.Stdout, "warning: %s\n", termLine(d.RenameWarning))
	}
	if len(d.Domains) > 0 {
		fmt.Fprintf(c.Stdout, "domains: %s\n", termLine(strings.Join(d.Domains, ", ")))
	}
	if len(d.Resources) > 0 {
		fmt.Fprintf(c.Stdout, "resources: %s\n", termLine(strings.Join(d.Resources, ", ")))
	}
	fmt.Fprintln(c.Stdout, "\nSPEC")
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "FIELD\tVALUE\tMEANING")
	for _, sf := range d.Spec {
		t.row(sf.Path, sf.Value, sf.Explain)
	}
	if err := t.Flush(); err != nil {
		return err
	}

	if err := printAppAccess(c.Stdout, d.Exposed, d.Routes); err != nil {
		return err
	}

	fmt.Fprintln(c.Stdout, "\nCONTAINERS")
	if len(d.Containers) == 0 {
		fmt.Fprintln(c.Stdout, "none reported")
	} else {
		t = newTable(c.Stdout)
		fmt.Fprintln(t, "CONTAINER\tNODE\tSTATE\tHEALTH\tERROR")
		for _, ct := range d.Containers {
			t.row(ct.Name, ct.Node, ct.State, orDash(ct.Health), orDash(ct.Error))
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}

	if ld := d.LatestDeployment; ld != nil && len(ld.Digests) > 0 {
		// What the nodes pulled for the latest deployment: the registry's
		// digest of each image, as a node reported it.
		fmt.Fprintln(c.Stdout, "\nIMAGES")
		t = newTable(c.Stdout)
		fmt.Fprintln(t, "SERVICE\tIMAGE")
		for _, name := range slices.Sorted(maps.Keys(ld.Digests)) {
			t.row(name, ld.Digests[name])
		}
		if err := t.Flush(); err != nil {
			return err
		}
	}
	if ld := d.LatestDeployment; ld != nil {
		for _, w := range ld.Warnings {
			fmt.Fprintf(c.Stdout, "warning: %s\n", termLine(w))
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
		t.row(dep.ID, fmt.Sprintf("v%d", dep.SpecVersion), marked(dep.State, dep.State == "failed"),
			when(dep.StartedAt), orDash(dep.Actor), orDash(shortCommit(dep.Commit)), orDash(dep.Error))
	}
	return t.Flush()
}

// confirm asks question on the terminal and returns nil when the answer
// is yes. Without a terminal, or with any other answer, it returns the
// error that ends the command (exit 1) and the caller changes nothing: a
// script that left out --yes must not read success.
func (c *CLI) confirm(out io.Writer, question string) error {
	if !stdinIsTerminal(c.Stdin) {
		return errors.New("nothing changed: pass --yes to go ahead")
	}
	fmt.Fprint(out, question+" [y/N] ")
	line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		return errors.New("cancelled: nothing changed")
	}
	return nil
}

// waitSettled polls the app until it shows no state (renaming, moving).
func (c *CLI) waitSettled(ctx context.Context, cl *api.Client, app string) error {
	clk := c.clock()
	deadline := clk.Now().Add(2 * time.Minute)
	for {
		d, err := cl.App(ctx, app)
		if err != nil {
			return err
		}
		if d.State == "" {
			return nil
		}
		if !clk.Now().Before(deadline) {
			return fmt.Errorf("app %s is still %s; it settles on its own (see sheerglass app %s)", app, d.State, app)
		}
		if err := clk.Sleep(ctx, time.Second); err != nil {
			return err
		}
	}
}

// appsRename renames an app inside the organisation. Nothing restarts.
func (c *CLI) appsRename(ctx context.Context, args []string) error {
	f := c.newFlags("apps rename", "apps rename <app> <new> [--yes] [--update-spec]")
	yes := f.Bool("yes", false, "rename without asking; leaves ./"+SpecFile+" as it is")
	update := f.Bool("update-spec", false, "also change the name in ./"+SpecFile+", if it has the old one (a "+tmpPrefix+"* file that a crash left beside it can be deleted)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 2 || pos[0] == "" || pos[1] == "" {
		return f.usageError()
	}
	app, name := pos[0], pos[1]
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "rename %s to %s in this organisation:\n", app, name)
	fmt.Fprintln(c.Stdout, "  nothing restarts; the app's containers, volumes and data keep their names")
	fmt.Fprintln(c.Stdout, "  its logs, metrics and history stay with the app")
	fmt.Fprintf(c.Stdout, "  the name %s is free for another app at once\n", app)
	fmt.Fprintf(c.Stdout, "  the project's %s has to say name: %s before the next deploy: one under %s does not reach this app, and may reach another one\n", SpecFile, name, app)
	if !*yes {
		// Before the question too: the answer of the rename says it again.
		_, taken := cl.App(ctx, name)
		if ae := (*api.Error)(nil); errors.As(taken, &ae) && ae.OldName && ae.RenamedTo != app {
			fmt.Fprintf(c.Stdout, "  warning: %s was another app's name before; a project that still has it would deploy to this app\n", name)
		}
		if err := c.confirm(c.Stdout, fmt.Sprintf("rename %s to %s?", app, name)); err != nil {
			return err
		}
	}
	res, err := cl.RenameApp(ctx, app, name)
	if err != nil {
		return err
	}
	settled := c.waitSettled(ctx, cl, res.To)
	fmt.Fprintf(c.Stdout, "renamed %s to %s (%d secrets followed)\n", res.From, res.To, res.Secrets)
	if res.Warning != "" {
		fmt.Fprintf(c.Stdout, "warning: %s\n", res.Warning)
	}
	c.specFollows(c.Stdout, cl.BaseURL, res.From, res.To, *update, !*yes)
	return settled
}

// appsRemove removes an app that was never deployed: it shows what goes
// with it, asks, and sends the digest of what it showed.
func (c *CLI) appsRemove(ctx context.Context, args []string) error {
	f := c.newFlags("apps remove", "apps remove <app> [--yes]")
	yes := f.Bool("yes", false, "remove without asking")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] == "" {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	p, err := cl.PlanRemoveApp(ctx, pos[0])
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "remove %s, which was never deployed, for good\n", p.App)
	for _, l := range p.Lines() {
		fmt.Fprintf(c.Stdout, "  %s\n", l)
	}
	fmt.Fprintf(c.Stdout, "  the audit log stays, and the name %s is free at once\n", p.App)
	if !*yes {
		if err := c.confirm(c.Stdout, fmt.Sprintf("remove %s? It can't be undone.", p.App)); err != nil {
			return err
		}
	}
	if _, err := cl.RemoveApp(ctx, p.App, p.Digest); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "removed %s (%d secrets went with it)\n", p.App, len(p.Secrets))
	return nil
}

// printMovePlan prints everything the move will do, plainly.
func printMovePlan(w io.Writer, p *api.MovePlan) {
	fmt.Fprintf(w, "move %s to organisation %s as %s\n", p.App, p.To, p.Name)
	section := func(title string, lines []string) {
		fmt.Fprintf(w, "%s:\n", title)
		if len(lines) == 0 {
			fmt.Fprintln(w, "  none")
		}
		for _, l := range lines {
			fmt.Fprintf(w, "  %s\n", l)
		}
	}
	var nodes, hosts []string
	for _, n := range p.GrantNodes {
		nodes = append(nodes, "grant node "+n)
	}
	for _, h := range p.Hosts {
		hosts = append(hosts, h.Action+" host "+h.Host)
	}
	section("nodes", nodes)
	section("hosts", hosts)
	section("access dropped in the source organisation (revoked, never narrowed)", p.Dropped)
	section("secrets that follow the app (names only)", p.Secrets)
	fmt.Fprintf(w, "backups taken before the move: %d stay in the source organisation's repositories; an operator can restore one held in an off-box target by hand "+
		"(see \"Restoring a backup from before a move\" in docs/install.md), but not one held only in the node's local repository; "+
		"take a backup in the target right after the move\n", p.PreMoveSnapshots)
	for _, x := range p.Warnings {
		fmt.Fprintf(w, "warning: %s\n", x)
	}
	fmt.Fprintln(w, "nothing restarts; the app's data keeps its original organisation and name")
}

// appsMove moves an app into another organisation: it fetches the plan,
// shows it, asks, and sends the digest of that plan.
func (c *CLI) appsMove(ctx context.Context, args []string) error {
	f := c.newFlags("apps move", "apps move <app> --to <org> [--name N] [--yes] [--json]")
	to := f.String("to", "", "the organisation (slug) to move the app into")
	name := f.String("name", "", "the app's name there (default: unchanged)")
	yes := f.Bool("yes", false, "move without asking")
	jsonOut := f.Bool("json", false, "print the result as JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] == "" || *to == "" {
		return f.usageError()
	}
	app := pos[0]
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	plan, err := cl.PlanMove(ctx, app, *to, *name)
	if err != nil {
		return err
	}
	// With --json, stdout stays the result alone and stderr the one error
	// object a failure prints: the plan (which the result carries) is
	// shown only to a person asked on a terminal.
	out := c.Stdout
	if *jsonOut {
		out = c.Stderr
	}
	if !*jsonOut || (!*yes && stdinIsTerminal(c.Stdin)) {
		printMovePlan(out, plan)
	}
	if !*yes {
		if err := c.confirm(out, fmt.Sprintf("move %s to %s as %s?", plan.App, plan.To, plan.Name)); err != nil {
			return err
		}
	}
	res, err := cl.MoveApp(ctx, app, *to, *name, plan.Digest)
	if err != nil {
		return err
	}
	// The app is no longer in this session's organisation: it is not read
	// again here.
	if *jsonOut {
		if res.State != "" {
			fmt.Fprintf(c.Stderr, "%s is still %s; run sheerglass org use %s, then sheerglass apps or ps to watch it\n", res.Name, res.State, res.To)
		}
		moveFollows(c.Stderr, res)
		return printJSON(c.Stdout, res)
	}
	fmt.Fprintf(c.Stdout, "moved %s to %s as %s (%d secrets followed)\n", res.App, res.To, res.Name, res.Secrets)
	if res.State != "" {
		fmt.Fprintf(c.Stdout, "%s is still %s; run sheerglass org use %s, then sheerglass apps or ps to watch it\n", res.Name, res.State, res.To)
	}
	moveFollows(c.Stdout, res)
	return nil
}

// moveFollows says what is left to do for the project after a move. Its file
// is never changed: this session is still signed in to the organisation the
// app left, where a deploy under the new name would make a second app.
func moveFollows(out io.Writer, res *api.MoveResult) {
	if res.Name == res.App {
		fmt.Fprintf(out, "left to do: run sheerglass org use %s before the next deploy of this project; from this organisation it does not reach the app\n", res.To)
		return
	}
	fmt.Fprintf(out, "left to do: run sheerglass org use %s first, then change name: in the project's %s to %s and commit it; until then a deploy of this project does not reach the app\n", res.To, SpecFile, res.Name)
}
