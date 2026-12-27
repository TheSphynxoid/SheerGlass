package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const (
	platformUsage         = "platform status | platform orgs | platform nodes [show <node> | grant|revoke <node> <org>] | platform hosts [assign <host> [--subtree] --to <org> | unassign <host>] | platform secret set <NAME> | platform accounts [operator <account> on|off | unlock <account> | reset-totp <account>] --reason \"...\" | platform audit [verify | accept --reason \"...\"] | platform notify channels [add|set|remove|test|rotate-secret] ... | platform cleanup [run <node>] | platform verifier-key replace <node> | platform encryption"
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
	case "verifier-key":
		return c.platformVerifierKey(ctx, args[1:])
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
	fmt.Fprintln(t, "ACCOUNT\tOPERATOR\tTOTP\tEMAIL\tWRONG CODES\tORGS")
	for _, a := range as {
		email := a.Email
		if email != "" && !a.EmailVerified {
			email += " (unverified)"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%d\t%s\n", a.Name, yesNo(a.Operator), yesNo(a.TOTP), dash(email), a.WrongCodes,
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
	if len(args) > 0 {
		switch args[0] {
		case "verify":
			return c.platformAuditVerify(ctx, args[1:])
		case "accept":
			return c.platformAuditAccept(ctx, args[1:])
		}
	}
	f := c.newFlags("platform audit", "platform audit [--action A] [--json]")
	action := f.String("action", "", "only entries with this action")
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

// platformAuditVerify checks every audit log of the server and fails unless all
// are intact.
func (c *CLI) platformAuditVerify(ctx context.Context, args []string) error {
	f := c.newFlags("platform audit verify", "platform audit verify [--json]")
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
	v, err := cl.PlatformAuditVerify(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		if err := printJSON(c.Stdout, v); err != nil {
			return err
		}
	} else {
		c.printPlatformAudit(v)
	}
	switch v.State {
	case "intact":
		return nil
	case "broken":
		return errors.New("the audit logs do not check out. If you know the cause, accept it: sheerglass platform audit accept --reason \"...\". " +
			"If nobody does, treat it as a break-in, and copy the server's state folder first")
	}
	return errors.New("the audit logs can't all be checked")
}

// platformAuditAccept accepts what platform audit verify finds. Without a reason
// it only shows that.
func (c *CLI) platformAuditAccept(ctx context.Context, args []string) error {
	f := c.newFlags("platform audit accept", "platform audit accept --reason \"...\" [--leave-out-locked] [--without-text]")
	reason := f.String("reason", "", "what caused the break (recorded in the platform audit log)")
	withoutText := f.Bool("without-text", false, "go on although the text of what is removed from the database can't be kept whole; copy the state folder first")
	leaveOut := f.Bool("leave-out-locked", false, "go on although an organisation's key is missing from the database, because it is lost for good")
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
	v, err := cl.PlatformAuditVerify(ctx)
	if err != nil {
		return err
	}
	c.printPlatformAudit(v)
	if v.State == "intact" {
		return nil
	}
	if strings.TrimSpace(*reason) == "" {
		return errors.New("nothing was changed. Find out first what happened, then accept it with --reason \"...\"")
	}
	now, err := cl.AcceptAuditBreak(ctx, api.PlatformAuditAcceptRequest{LogID: v.LogID, ProblemsID: v.ProblemsID, Reason: *reason, LeaveOutLocked: *leaveOut, WithoutText: *withoutText})
	if err != nil {
		var he *api.Error
		if errors.As(err, &he) && he.Status == http.StatusConflict {
			if now, verr := cl.PlatformAuditVerify(ctx); verr == nil && now.ProblemsID != v.ProblemsID {
				fmt.Fprintln(c.Stdout, "\nThis changed while you looked. What is there now:")
				c.printPlatformAudit(now)
			}
		}
		return err
	}
	fmt.Fprintf(c.Stdout, "Accepted. The logs are signed again from here on, under a new log id:\n  old: %s\n  new: %s\n", orDash(v.LogID), now.LogID)
	if now.RemovedFile != "" {
		fmt.Fprintf(c.Stdout, "What was removed from the database is in %s in the server's state folder.\n", now.RemovedFile)
	}
	if now.State != "intact" {
		return errors.New("something is still wrong: look again with sheerglass platform audit verify")
	}
	return nil
}

// printPlatformAudit prints what the check of every log found.
func (c *CLI) printPlatformAudit(v *api.PlatformAuditVerify) {
	for _, b := range v.Breaks {
		if b.By == "" {
			fmt.Fprintf(c.Stdout, "! A break was accepted on %s. The entry that says by whom can't be read.\n", when(b.At))
		} else {
			fmt.Fprintf(c.Stdout, "! %q accepted a break on %s: %q\n", b.By, when(b.At), b.Reason)
		}
	}
	fmt.Fprintf(c.Stdout, "log id: %s\n", orDash(v.LogID))
	for _, w := range v.Witnesses {
		log := "organisation " + w.Org
		if w.Org == api.PlatformSessionOrg {
			log = "the platform's log"
		}
		fmt.Fprintf(c.Stdout, "node %s holds %s up to entry %d (asked %s)\n", w.Node, log, w.Seq, when(w.At))
		if w.Stale {
			fmt.Fprintf(c.Stdout, "  ! node %s has not asked for over an hour\n", w.Node)
		}
		if len(w.Conflicts) > 0 {
			fmt.Fprintf(c.Stdout, "  ! node %s saw entries %v of it that the log doesn't have now as it saw them\n", w.Node, w.Conflicts)
		}
	}
	if v.State == "intact" {
		fmt.Fprintln(c.Stdout, "all audit logs are intact")
		return
	}
	for _, p := range v.Problems {
		where := "all logs"
		if p.Org != "" {
			if where = "organisation " + p.Org; p.Org == api.PlatformSessionOrg {
				where = "the platform's log"
			}
			if p.From > 0 {
				where += fmt.Sprintf(", entries %d to %d", p.From, p.To)
			}
		}
		fmt.Fprintf(c.Stdout, "  - %s: %s\n", where, p.Reason)
	}
	for _, s := range v.Foreign {
		fmt.Fprintf(c.Stdout, "  - in the database: %s\n", s)
	}
	if !v.LastIntact.IsZero() {
		fmt.Fprintf(c.Stdout, "The server's last check that found nothing wrong was on %s.\n", when(v.LastIntact))
	}
	if v.Hint != "" {
		fmt.Fprintln(c.Stdout, v.Hint)
	}
}
