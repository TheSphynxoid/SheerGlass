package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const (
	platformUsage         = "platform status | platform orgs | platform nodes [show <node> | grant|revoke <node> <org>] | platform hosts [assign <host> [--subtree] --to <org> | unassign <host>] | platform secret set <NAME> | platform accounts [operator <account> on|off | unlock <account> | reset-totp <account>] --reason \"...\" | platform audit | platform notify channels [add|set|remove|test|rotate-secret] ... | platform cleanup [run <node>] | platform encryption"
	platformAccountsUsage = "platform accounts [operator <account> on|off | unlock <account> | reset-totp <account>] [--json] [--reason \"...\"]"
)

// errNoReason refuses an account write without --reason, before anything
// is sent.
var errNoReason = errors.New("--reason is required: say why (it is recorded in the platform audit log)")

// platform runs the operator's commands: organisations by name, the box's
// nodes and their grants, accounts and the platform audit log.
func (c *CLI) platform(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: sheerglass " + platformUsage)
	}
	switch args[0] {
	case "status":
		return c.platformStatus(ctx, args[1:])
	case "orgs":
		return c.platformOrgs(ctx, args[1:])
	case "nodes":
		return c.platformNodes(ctx, args[1:])
	case "hosts":
		return c.platformHosts(ctx, args[1:])
	case "accounts":
		return c.platformAccounts(ctx, args[1:])
	case "audit":
		return c.platformAudit(ctx, args[1:])
	case "notify":
		if len(args) > 1 && args[1] == "channels" {
			return c.notifyChannels(ctx, boxChannelCmds, args[2:])
		}
		args = args[1:]
	case "cleanup":
		return c.platformCleanup(ctx, args[1:])
	case "encryption":
		return c.platformEncryption(ctx, args[1:])
	case "secret":
		return c.secretScoped(ctx, "platform secret", args[1:], (*api.Client).SetPlatformSecret, (*api.Client).PlanDeletePlatformSecret, (*api.Client).DeletePlatformSecret)
	}
	return unknownSub(args, errors.New("usage: sheerglass "+platformUsage))
}

// platformOrgs lists every organisation: names, members, apps and their
// state. Never env, secrets, logs or settings.
func (c *CLI) platformOrgs(ctx context.Context, args []string) error {
	f := c.newFlags("platform orgs", "platform orgs [--json]")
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
	orgs, err := cl.PlatformOrgs(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, orgs)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "SLUG\tNAME\tAPPS\tNODES\tMEMBERS")
	for _, o := range orgs {
		ms := make([]string, len(o.Members))
		for i, m := range o.Members {
			ms[i] = fmt.Sprintf("%s (%s)", m.Account, m.Role)
		}
		apps := make([]string, len(o.Apps))
		for i, a := range o.Apps {
			apps[i] = a.Name + ": " + a.Status
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%d\t%s\n", o.Slug, o.Name, dash(strings.Join(apps, ", ")), o.Usage.Nodes, dash(strings.Join(ms, ", ")))
	}
	return t.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// platformAccounts lists accounts or, with a subcommand, changes one; each
// change needs --reason.
func (c *CLI) platformAccounts(ctx context.Context, args []string) error {
	f := c.newFlags("platform accounts", platformAccountsUsage)
	jsonOut := f.Bool("json", false, "print JSON (the listing)")
	reason := f.String("reason", "", "why (required for a change; recorded in the platform audit log)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		if *reason != "" {
			return f.usageError()
		}
		return c.listAccounts(ctx, f, *jsonOut)
	}
	var do func(cl *api.Client) error
	var done string
	switch {
	case pos[0] == "operator" && len(pos) == 3 && (pos[2] == "on" || pos[2] == "off"):
		on := pos[2] == "on"
		do = func(cl *api.Client) error { return cl.SetOperator(ctx, pos[1], on, *reason) }
		done = fmt.Sprintf("%s is now %s", pos[1], map[bool]string{true: "an operator", false: "not an operator"}[on])
	case pos[0] == "unlock" && len(pos) == 2:
		do = func(cl *api.Client) error { return cl.UnlockAccount(ctx, pos[1], *reason) }
		done = pos[1] + " is unlocked"
	case pos[0] == "reset-totp" && len(pos) == 2:
		do = func(cl *api.Client) error { return cl.ResetTOTP(ctx, pos[1], *reason) }
		done = pos[1] + "'s TOTP is reset and its sessions and tokens ended; it sets TOTP up again with `sheerglass login --confirm`"
	default:
		return unknownSub(pos, f.usageError(), "operator", "unlock", "reset-totp")
	}
	if strings.TrimSpace(*reason) == "" {
		return errNoReason
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if err := do(cl); err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout, done)
	return nil
}

func (c *CLI) listAccounts(ctx context.Context, f *flags, jsonOut bool) error {
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	as, err := cl.Accounts(ctx)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(c.Stdout, as)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "ACCOUNT\tOPERATOR\tTOTP\tEMAIL\tLOCKED UNTIL\tORGS")
	for _, a := range as {
		locked := "-"
		if !a.LockedUntil.IsZero() {
			locked = when(a.LockedUntil)
		}
		email := a.Email
		if email != "" && !a.EmailVerified {
			email += " (unverified)"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\n", a.Name, yesNo(a.Operator), yesNo(a.TOTP), dash(email), locked,
			dash(strings.Join(a.Orgs, ", ")))
	}
	return t.Flush()
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// platformAudit prints the platform audit log.
func (c *CLI) platformAudit(ctx context.Context, args []string) error {
	f := c.newFlags("platform audit", "platform audit [--action A] [--json]")
	action := f.String("action", "", "only entries with this action")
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
	es, err := cl.PlatformAudit(ctx, api.AuditQuery{Action: *action})
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, es)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "SEQ\tAT\tSOURCE\tACTOR\tACTION\tTARGET")
	for _, e := range es {
		fmt.Fprintf(t, "%d\t%s\t%s\t%s\t%s\t%s\n", e.Seq, when(e.At), e.Source, e.Actor, e.Action, auditTarget(e))
	}
	return t.Flush()
}
