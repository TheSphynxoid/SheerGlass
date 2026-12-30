package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

const (
	accessShowUsage  = "access show <app> [<service>] [--json]"
	accessSetUsage   = "access set <app> <service> (--entry <conditions>)... | --everybody [--yes] [--no-wait] [--timeout 10m]"
	accessClearUsage = "access clear <app> <service> [--yes] [--no-wait] [--timeout 10m]"
)

// access shows and changes who may reach an app's exposed services without
// a commit in the app's repo: the list is stored as a dashboard override on
// top of sheerglass.yaml, and the app's current images are redeployed with
// it. A token is named by its secret; its value is never read here.
func (c *CLI) access(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "show":
			return c.accessShow(ctx, args[1:])
		case "set":
			return c.accessChange(ctx, "access set", accessSetUsage, args[1:], true)
		case "clear":
			return c.accessChange(ctx, "access clear", accessClearUsage, args[1:], false)
		}
	}
	// As every group since v0.15.0: exit 1 (TestEveryGroupKnowsAnUnknownSubcommand).
	return unknownSub(args, errors.New("usage: sheerglass "+accessShowUsage+" | "+accessSetUsage+" | "+accessClearUsage))
}

// accessShow prints who may reach each exposed service of an app, or of the
// one service named.
func (c *CLI) accessShow(ctx context.Context, args []string) error {
	f := c.newFlags("access show", accessShowUsage)
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 || slices.Contains(pos, "") {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	all, err := cl.AppAccess(ctx, pos[0])
	if err != nil {
		return err
	}
	// The routes are on the app's page (its JSON's routes): with --json,
	// only the services, as the API's access answer has them, unless the
	// name given is no service's.
	var routes []api.RouteAccess
	unnamed := len(pos) == 2 && !slices.ContainsFunc(all, func(a api.ServiceAccess) bool { return a.Service == pos[1] })
	if !*jsonOut || unnamed {
		d, err := cl.App(ctx, pos[0])
		var ae *api.Error
		switch {
		case err == nil:
			routes = d.Routes
		case !errors.As(err, &ae) || ae.Status != http.StatusNotFound:
			return err
		}
	}
	if len(pos) == 2 {
		i := slices.IndexFunc(all, func(a api.ServiceAccess) bool { return a.Service == pos[1] })
		if i < 0 {
			if j := slices.IndexFunc(routes, func(r api.RouteAccess) bool { return r.Route == pos[1] }); j >= 0 {
				if *jsonOut {
					return printJSON(c.Stdout, routes[j])
				}
				c.printRouteAccess(routes[j])
				return nil
			}
		}
		if i < 0 {
			return codedErr{exitNotFound, fmt.Sprintf("app %s has no exposed service %q, nor a route of that name: `sheerglass access show %s` lists them", pos[0], pos[1], pos[0])}
		}
		if *jsonOut {
			return printJSON(c.Stdout, all[i])
		}
		all, routes = all[i:i+1], nil
	} else if *jsonOut {
		return printJSON(c.Stdout, all)
	}
	if len(all)+len(routes) == 0 {
		fmt.Fprintf(c.Stdout, "app %s exposes no service and has no route\n", termLine(pos[0]))
		return nil
	}
	for i, a := range all {
		if i > 0 {
			fmt.Fprintln(c.Stdout)
		}
		c.printAccess(pos[0], a)
	}
	for i, r := range routes {
		if i > 0 || len(all) > 0 {
			fmt.Fprintln(c.Stdout)
		}
		c.printRouteAccess(r)
	}
	return nil
}

// printRouteAccess prints who may reach one route to the ingress node's
// host: its entries, one a line, and that its list changes by its file
// alone.
func (c *CLI) printRouteAccess(r api.RouteAccess) {
	fmt.Fprintf(c.Stdout, "route %s (%s, port %d of the ingress host)\n", termLine(r.Route), termLine(orDash(r.Domain)), r.Port)
	for _, l := range entryLines(r.Everybody, r.Allow) {
		fmt.Fprintf(c.Stdout, "  %s\n", termLine(l))
	}
	if g := gateLine(r.Gate); g != "" {
		fmt.Fprintf(c.Stdout, "  ! %s\n", termLine(g))
	}
	fmt.Fprintf(c.Stdout, "  the spec file's (routes.%s.allow): it changes by the file alone\n", termLine(r.Route))
}

// printAccess prints who may reach one service: its entries, one a line in
// the form access set takes, and where the list comes from.
func (c *CLI) printAccess(app string, a api.ServiceAccess) {
	fmt.Fprintf(c.Stdout, "%s (%s)\n", termLine(a.Service), termLine(orDash(a.Domain)))
	if a.Unreadable {
		fmt.Fprintf(c.Stdout, "  ! unknown: the list set in the dashboard can't be read (access-unreadable); its route keeps the list it was served with\n"+
			"  set it again (sheerglass access set %s %s --entry ...) or go back to the spec file's (sheerglass access clear %s %s)\n",
			termLine(app), termLine(a.Service), termLine(app), termLine(a.Service))
		return
	}
	for _, l := range entryLines(a.Everybody, a.Allow) {
		fmt.Fprintf(c.Stdout, "  %s\n", termLine(l))
	}
	if g := gateLine(a.Gate); g != "" {
		fmt.Fprintf(c.Stdout, "  ! %s\n", termLine(g))
	}
	if a.Overridden {
		fmt.Fprintf(c.Stdout, "  set in the dashboard; the spec file's: %s\n", termLine(strings.Join(entryLines(a.FileEverybody, a.FileAllow), " | ")))
	} else {
		fmt.Fprintln(c.Stdout, "  the spec file's")
	}
}

// entryLines are a list's entries in the form access set takes, one each;
// "everybody" for everybody. A list of no entry admits nobody.
func entryLines(everybody bool, l []api.AccessEntry) []string {
	switch {
	case everybody:
		return []string{"everybody"}
	case len(l) == 0:
		return []string{"nobody: the list has no entry"}
	}
	out := make([]string, len(l))
	for i, e := range l {
		out[i] = e.AllowEntry().String()
	}
	return out
}

// entryFlags collects --entry, each as written: the list's own check words
// what is wrong (a flag error would quote a value, which may be a token's).
type entryFlags []string

func (l *entryFlags) String() string { return "" }

func (l *entryFlags) Set(v string) error {
	*l = append(*l, v)
	return nil
}

// accessChange is access set (set) and access clear: it checks the list as
// the server does, prints the plan, asks unless --yes, then applies it and
// follows the redeploy. Without --yes and without a terminal to ask on, it
// prints the plan only and changes nothing.
func (c *CLI) accessChange(ctx context.Context, name, usage string, args []string, set bool) error {
	f := c.newFlags(name, usage)
	var entries entryFlags
	everybody := new(bool)
	if set {
		f.Var(&entries, "entry", "one entry of the list: ips=<range>[+<range>...], token=<SECRET>, header=<Header>, tailnet, tailnet_tags=<tag>[+<tag>...], joined by commas (repeatable; any one entry admits a request)")
		everybody = f.Bool("everybody", false, "let anyone reach the service, whatever the spec file says")
	}
	yes := f.Bool("yes", false, "apply without asking")
	noWait := f.Bool("no-wait", false, "do not follow the redeploy")
	timeout := f.Duration("timeout", DefaultDeployTimeout, "how long to follow the redeploy")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 2 || slices.Contains(pos, "") {
		return f.usageError()
	}
	app, service := pos[0], pos[1]
	var req *api.ServiceAccessRequest
	if set {
		switch {
		case *everybody && len(entries) > 0:
			return usageErr{"give --entry or --everybody, not both: everybody lets anyone reach the service"}
		case *everybody:
			req = &api.ServiceAccessRequest{Everybody: true}
		case len(entries) == 0:
			return usageErr{"give the list's entries with --entry, or --everybody to let anyone reach the service: usage: sheerglass " + usage}
		default:
			l, err := spec.ParseAllowList(entries)
			if err != nil {
				return usageErr{err.Error()}
			}
			req = &api.ServiceAccessRequest{Allow: make([]api.AccessEntry, len(l))}
			for i, e := range l {
				req.Allow[i] = api.AccessEntryOf(e)
			}
		}
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	plan, err := cl.PlanAccess(ctx, app, service, req)
	if err != nil {
		return err
	}
	c.printAccessPlan(app, service, plan)
	if !*yes {
		if !stdinIsTerminal(c.Stdin) {
			fmt.Fprintln(c.Stdout, "nothing changed: pass --yes to apply")
			return nil
		}
		fmt.Fprint(c.Stdout, "Apply? [y/N] ")
		line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return errors.New("who may reach the service not changed")
		}
		// The answer may have taken a while: what was shown must still be
		// what the change does.
		again, err := cl.PlanAccess(ctx, app, service, req)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(again, plan) {
			return codedErr{exitConflict, fmt.Sprintf("who may reach %s/%s changed while you were asked, so nothing was changed: run the command again to see what it does now", app, service)}
		}
	}
	// The change is made only from the list the plan showed: one changed
	// since is refused (plan_changed), also with --yes.
	var res *api.AccessChangeResponse
	if set {
		req.From = plan.From.Digest
		res, err = cl.SetAccess(ctx, app, service, *req)
	} else {
		res, err = cl.ClearAccess(ctx, app, service, plan.From.Digest)
	}
	if ae := (*api.Error)(nil); errors.As(err, &ae) && ae.Code == api.CodePlanChanged {
		return fmt.Errorf("%w\nsee who may reach it now: sheerglass access show %s %s", err, app, service)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "deployment %s started\n", termLine(res.DeploymentID))
	for _, w := range res.Warnings {
		fmt.Fprintf(c.Stdout, "warning: %s\n", termLine(w))
	}
	if *noWait {
		return nil
	}
	return c.follow(ctx, cl, res.DeploymentID, *timeout)
}

// printAccessPlan prints what a change of who may reach a service does:
// the list now and after, then what it closes and what it opens, as the
// server words them.
func (c *CLI) printAccessPlan(app, service string, p *api.AccessPlan) {
	fmt.Fprintf(c.Stdout, "who may reach %s/%s\n", termLine(app), termLine(service))
	c.printPlanSide("now:  ", p.From)
	c.printPlanSide("after:", p.To)
	for _, s := range p.Closes {
		fmt.Fprintf(c.Stdout, "  closes: %s\n", termLine(s))
	}
	for _, s := range p.Opens {
		fmt.Fprintf(c.Stdout, "  opens: %s\n", termLine(s))
	}
	if len(p.Closes) == 0 && len(p.Opens) == 0 {
		fmt.Fprintln(c.Stdout, "  it admits the same requests as before")
	}
	fmt.Fprintf(c.Stdout, "  App %s is redeployed with its current images.\n", termLine(app))
}

// printPlanSide prints one side of a plan, its entries one a line.
func (c *CLI) printPlanSide(label string, a api.ServiceAccess) {
	if a.Unreadable {
		fmt.Fprintf(c.Stdout, "  %s a list set in the dashboard that can't be read (access-unreadable)\n", label)
		return
	}
	where := "the spec file's"
	if a.Overridden {
		where = "set in the dashboard"
	}
	pad := strings.Repeat(" ", len(label))
	for i, l := range entryLines(a.Everybody, a.Allow) {
		lead := label
		if i > 0 {
			lead = pad
		}
		fmt.Fprintf(c.Stdout, "  %s %s\n", lead, termLine(l))
	}
	fmt.Fprintf(c.Stdout, "  %s (%s)\n", pad, where)
}

// printAppAccess prints, for app's page, who may reach each exposed service:
// one line per entry, in the form access set takes, everybody with none. A
// server older than lists says nothing of them, and nothing is printed.
func printAppAccess(w io.Writer, exposed []api.ExposedDomain, routes []api.RouteAccess) error {
	if !slices.ContainsFunc(exposed, func(e api.ExposedDomain) bool { return e.Access.Service != "" }) && len(routes) == 0 {
		return nil
	}
	fmt.Fprintln(w, "\nACCESS")
	t := newTable(w)
	t.row("SERVICE", "DOMAIN", "WHO", "SET IN")
	for _, e := range exposed {
		a := e.Access
		if a.Service == "" {
			continue
		}
		where := "file"
		if a.Overridden {
			where = "dashboard"
		}
		if a.Unreadable {
			t.row(a.Service, orDash(a.Domain), marked("unknown: the dashboard's list can't be read (access-unreadable)", true), where)
			continue
		}
		for _, l := range entryLines(a.Everybody, a.Allow) {
			t.row(a.Service, orDash(a.Domain), l, where)
		}
		if g := gateLine(a.Gate); g != "" {
			t.row(a.Service, orDash(a.Domain), marked(g, true), where)
		}
	}
	// A route's list is its file's alone.
	for _, r := range routes {
		name := "route " + r.Route
		for _, l := range entryLines(r.Everybody, r.Allow) {
			t.row(name, orDash(r.Domain), l, "file")
		}
		if g := gateLine(r.Gate); g != "" {
			t.row(name, orDash(r.Domain), marked(g, true), "file")
		}
	}
	return t.Flush()
}

// gateLine says why a service's tokens are refused, from its gate word
// (api.ServiceAccess.Gate): one of the app's own refuses only its tokens,
// verifier-not-listening its tokens and tailnet entries, the other words of
// the ingress node's the whole host; "" for none.
func gateLine(word string) string {
	switch word {
	case "":
		return ""
	case api.GateClosedUntilDeploy, api.GateTokenNotAdmitted:
		return "tokens refused (" + word + "): its entries without a token still admit; sheerglass status says what to do"
	case api.GateNotListening:
		return "tokens refused (" + word + "): the ingress node's verifier can't listen, so requests with a token, and tailnet entries, get 403; its ips entries still admit; sheerglass status says what to do"
	case api.GateAgentTooOld, api.GateNoNodeKey, api.GateKeyMissing, api.GateKeyUnreadable, api.GatePortClash,
		api.GateGatewayUnknown, api.GateGatewayRefused:
		return "closed (" + word + "): the ingress node can't check tokens, so every request gets 403; sheerglass status says what to do"
	}
	return "refused (" + word + "): this sheerglass doesn't know the word; sheerglass status says what it means"
}
