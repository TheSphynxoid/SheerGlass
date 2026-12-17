package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const (
	orgsUsage    = "orgs create <slug> [--name N] | orgs rename [--slug S] [--name N] | orgs delete [--yes]"
	membersUsage = "members [--json] | members set <account> <role> [--app A]... | members unset <account> --app A | members remove <account> | members leave"
)

// orgs creates, renames and deletes organisations. rename and delete act
// on the token's organisation.
func (c *CLI) orgs(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "create":
			return c.orgsCreate(ctx, args[1:])
		case "rename":
			return c.orgsRename(ctx, args[1:])
		case "delete":
			return c.orgsDelete(ctx, args[1:])
		}
	}
	return unknownSub(args, errors.New("usage: sheerglass "+orgsUsage))
}

func (c *CLI) orgsCreate(ctx context.Context, args []string) error {
	f := c.newFlags("orgs create", "orgs create <slug> [--name N]")
	name := f.String("name", "", "display name (default: the slug)")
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
	o, err := cl.CreateOrg(ctx, pos[0], *name)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "created organisation %s (%s); you are its owner\n", o.Slug, o.Name)
	return nil
}

func (c *CLI) orgsRename(ctx context.Context, args []string) error {
	f := c.newFlags("orgs rename", "orgs rename [--slug S] [--name N]")
	slug := f.String("slug", "", "new slug")
	name := f.String("name", "", "new display name")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || (*slug == "" && *name == "") {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if err := cl.RenameOrg(ctx, *slug, *name); err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout, "organisation renamed")
	return nil
}

// orgsDelete deletes the token's organisation. Without --yes it asks on a
// terminal and changes nothing otherwise.
func (c *CLI) orgsDelete(ctx context.Context, args []string) error {
	f := c.newFlags("orgs delete", "orgs delete [--yes]")
	yes := f.Bool("yes", false, "delete without asking")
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
	fmt.Fprintln(c.Stdout, "delete this organisation with its members, invites and tokens (it must have no apps, also none that were never deployed)")
	if !*yes {
		if !stdinIsTerminal(c.Stdin) {
			fmt.Fprintln(c.Stdout, "nothing changed: pass --yes to delete")
			return nil
		}
		fmt.Fprint(c.Stdout, "Delete? [y/N] ")
		line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return errors.New("organisation not deleted")
		}
	}
	if err := cl.DeleteOrg(ctx); err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout, "organisation deleted")
	return nil
}

// members lists the organisation's members, changes a role or removes one.
func (c *CLI) members(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "set":
			return c.membersSet(ctx, args[1:])
		case "unset":
			return c.membersUnset(ctx, args[1:])
		case "remove":
			return c.membersRemove(ctx, args[1:])
		case "leave":
			return c.membersLeave(ctx, args[1:])
		}
	}
	f := c.newFlags("members", "members [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return unknownSub(pos, errors.New("usage: sheerglass "+membersUsage))
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	ms, err := cl.Members(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, ms)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "ACCOUNT\tROLE\tSCOPE")
	for _, m := range ms {
		scope := m.App
		if scope == "" {
			scope = "organisation"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\n", m.Account, m.Role, scope)
	}
	return t.Flush()
}

// membersSet gives a member a role on the organisation (replacing its
// organisation-wide role), or with --app on each named app.
func (c *CLI) membersSet(ctx context.Context, args []string) error {
	f := c.newFlags("members set", "members set <account> <role> [--app A]...")
	var apps listFlags
	f.Var(&apps, "app", "give the role on this app only, not the organisation (repeatable)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	ch, err := cl.SetMemberAccess(ctx, pos[0], api.AccessRequest{Role: api.Role(pos[1]), Apps: apps})
	if err != nil {
		return err
	}
	where := "on the organisation"
	if len(apps) > 0 {
		where = "on " + strings.Join(apps, ", ")
	}
	fmt.Fprintf(c.Stdout, "%s is now %s %s; %s\n", pos[0], pos[1], where, revoked(ch))
	return nil
}

// membersUnset removes a member's role on one app; its last access is
// removed with members remove.
func (c *CLI) membersUnset(ctx context.Context, args []string) error {
	f := c.newFlags("members unset", "members unset <account> --app A")
	app := f.String("app", "", "the app to remove the member's role on")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *app == "" {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	ch, err := cl.RemoveMemberAccess(ctx, pos[0], *app)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "%s no longer has a role on %s; %s\n", pos[0], *app, revoked(ch))
	return nil
}

func (c *CLI) membersRemove(ctx context.Context, args []string) error {
	f := c.newFlags("members remove", "members remove <account>")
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
	ch, err := cl.RemoveMember(ctx, pos[0])
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "removed %s; %s\n", pos[0], revoked(ch))
	return nil
}

// membersLeave removes the calling account from the token's organisation.
func (c *CLI) membersLeave(ctx context.Context, args []string) error {
	f := c.newFlags("members leave", "members leave")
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
	ch, err := cl.LeaveOrg(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "you left the organisation; %s\n", revoked(ch))
	return nil
}

// revoked says what a member change revoked.
func revoked(ch api.MemberChange) string {
	return fmt.Sprintf("%d token(s) and %d session(s) in this organisation revoked", ch.TokensRevoked, ch.SessionsRevoked)
}

// invite issues a single-use invite code to the organisation (or, with
// --platform, for an operator account) and prints it once.
func (c *CLI) invite(ctx context.Context, args []string) error {
	f := c.newFlags("invite", "invite [--role R] [--app A]... | invite --platform --reason \"...\"")
	role := f.String("role", "", "the invitee's role: owner, admin, deployer or viewer (default viewer)")
	var apps listFlags
	f.Var(&apps, "app", "the role is on this app only, not the organisation (repeatable)")
	platform := f.Bool("platform", false, "invite an operator of this SheerGlass (operators only)")
	reason := f.String("reason", "", "why (required with --platform; recorded in the platform audit log)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || (*platform && (*role != "" || len(apps) > 0)) || (!*platform && *reason != "") {
		return f.usageError()
	}
	if *platform && strings.TrimSpace(*reason) == "" {
		return errNoReason
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	var inv api.InviteResponse
	what := ""
	if *platform {
		inv, err = cl.CreatePlatformInvite(ctx, *reason)
		what = "an operator account"
	} else {
		r := api.Role(*role)
		if r == "" {
			r = api.RoleViewer
		}
		inv, err = cl.CreateInvite(ctx, api.InviteRequest{Role: r, Apps: apps})
		what = "a " + string(r) + " of this organisation"
		if len(apps) > 0 {
			what = "a " + string(r) + " on " + strings.Join(apps, ", ")
		}
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "Invite code for %s (single use; expires %s). It will not be shown again.\n\n    %s\n",
		what, when(inv.ExpiresAt), inv.Code)
	return nil
}

// roles lists the built-in roles and their permissions.
func (c *CLI) roles(ctx context.Context, args []string) error {
	f := c.newFlags("roles", "roles [--json]")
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
	rs, err := cl.Roles(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, rs)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "ROLE\tPERMISSIONS")
	for _, r := range rs {
		fmt.Fprintf(t, "%s\t%s\n", r.ID, strings.Join(r.Permissions, " "))
	}
	return t.Flush()
}
