package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const notifyUsage = "notify channels [add|set|remove|test|rotate-secret] ... | notify rules [set|remove] ..."

// notify manages the organisation's notification channels and rules.
func (c *CLI) notify(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: sheerglass " + notifyUsage)
	}
	switch args[0] {
	case "channels":
		return c.notifyChannels(ctx, args[1:])
	case "rules":
		return c.notifyRules(ctx, args[1:])
	}
	return errors.New("usage: sheerglass " + notifyUsage)
}

func (c *CLI) notifyChannels(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "add":
			return c.notifyChannelAdd(ctx, args[1:])
		case "set":
			return c.notifyChannelSet(ctx, args[1:])
		case "remove":
			return c.notifyChannelRemove(ctx, args[1:])
		case "test":
			return c.notifyChannelTest(ctx, args[1:])
		case "rotate-secret":
			return c.notifyChannelRotate(ctx, args[1:])
		}
	}
	f := c.newFlags("notify channels", "notify channels [--json]")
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
	cs, err := cl.NotifyChannels(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, cs)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "NAME\tSERVICE\tSENDS TO\tSTATE\tCREATED BY\tCREATED")
	for _, v := range cs {
		state := "on"
		if !v.Enabled {
			state = "off"
			if v.DisabledReason != "" {
				state = "off: " + v.DisabledReason
			}
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\n", v.Name, v.Service, v.Display, state, orDash(v.CreatedBy), when(v.CreatedAt))
	}
	return t.Flush()
}

// notifyChannelAdd adds a channel; its URL is read from stdin, never from
// the arguments. A webhook's secret is printed once.
func (c *CLI) notifyChannelAdd(ctx context.Context, args []string) error {
	f := c.newFlags("notify channels add", "notify channels add <name> --service S (the URL is read from stdin)")
	service := f.String("service", "", "webhook, or a Shoutrrr service (slack, discord, ntfy, generic...)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *service == "" {
		return f.usageError()
	}
	u, err := c.readSecret("the channel's URL")
	if err != nil {
		return err
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	out, err := cl.CreateChannel(ctx, api.ChannelRequest{Name: pos[0], Service: *service, URL: u})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "added channel %s (%s)\n", out.Channel.Name, out.Channel.Display)
	if out.WebhookSecret != "" {
		fmt.Fprintf(c.Stdout, "Its signing secret (the %s header's key). It will not be shown again.\n\n    %s\n",
			"SheerGlass-Signature", out.WebhookSecret)
	}
	return nil
}

// notifyChannelSet renames a channel, replaces its URL (from stdin), or
// turns it on or off.
func (c *CLI) notifyChannelSet(ctx context.Context, args []string) error {
	f := c.newFlags("notify channels set", "notify channels set <name> [--rename N] [--enable|--disable] [--url]")
	rename := f.String("rename", "", "the channel's new name")
	enable := f.Bool("enable", false, "turn the channel on (and clear its failures)")
	disable := f.Bool("disable", false, "turn the channel off")
	newURL := f.Bool("url", false, "replace the URL, read from stdin")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *enable && *disable || *rename == "" && !*enable && !*disable && !*newURL {
		return f.usageError()
	}
	var req api.ChannelUpdate
	if *rename != "" {
		req.Name = rename
	}
	if *enable || *disable {
		on := *enable
		req.Enabled = &on
	}
	if *newURL {
		u, err := c.readSecret("the channel's URL")
		if err != nil {
			return err
		}
		req.URL = &u
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if err := cl.UpdateChannel(ctx, pos[0], req); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "changed channel %s\n", pos[0])
	return nil
}

func (c *CLI) notifyChannelRemove(ctx context.Context, args []string) error {
	f := c.newFlags("notify channels remove", "notify channels remove <name> [--yes]")
	yes := f.Bool("yes", false, "remove without asking")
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
	if !*yes {
		if err := c.confirm(c.Stdout, fmt.Sprintf("remove the channel %s?", pos[0])); err != nil {
			return err
		}
	}
	if err := cl.DeleteChannel(ctx, pos[0]); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "removed channel %s\n", pos[0])
	return nil
}

// notifyChannelTest sends a test message and prints the provider's answer.
func (c *CLI) notifyChannelTest(ctx context.Context, args []string) error {
	f := c.newFlags("notify channels test", "notify channels test <name>")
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
	res, err := cl.TestChannel(ctx, pos[0])
	if err != nil {
		return err
	}
	if res.OK {
		fmt.Fprintf(c.Stdout, "sent a test message through %s\n", pos[0])
		return nil
	}
	fmt.Fprintf(c.Stdout, "the test message through %s failed", pos[0])
	if res.Status != 0 {
		fmt.Fprintf(c.Stdout, " (status %d)", res.Status)
	}
	fmt.Fprintln(c.Stdout)
	if res.Answer != "" {
		fmt.Fprintf(c.Stdout, "%s\n", res.Answer)
	}
	return ExitError{Code: 1}
}

func (c *CLI) notifyChannelRotate(ctx context.Context, args []string) error {
	f := c.newFlags("notify channels rotate-secret", "notify channels rotate-secret <name>")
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
	secret, err := cl.RotateWebhookSecret(ctx, pos[0])
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "New signing secret of %s; the old one no longer signs. It will not be shown again.\n\n    %s\n", pos[0], secret)
	return nil
}

func (c *CLI) notifyRules(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "set":
			return c.notifyRuleSet(ctx, args[1:])
		case "remove":
			return c.notifyRuleRemove(ctx, args[1:])
		}
	}
	f := c.newFlags("notify rules", "notify rules [--json]")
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
	rs, err := cl.NotifyRules(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, rs)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "NAME\tKINDS\tSEVERITIES\tAPPS\tROLES\tEMAIL\tCHANNELS\tSTATE")
	for _, r := range rs {
		email, state := "no", "on"
		if r.Email {
			email = "yes"
		}
		if !r.Enabled {
			state = "off"
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Name, anyList(r.Kinds), anyList(r.Severities), anyList(r.Apps),
			orDash(strings.Join(r.Roles, ",")), email, orDash(strings.Join(r.Channels, ",")), state)
	}
	return t.Flush()
}

// anyList is a rule's list as the table shows it: "any" when empty.
func anyList(v []string) string {
	if len(v) == 0 {
		return "any"
	}
	return strings.Join(v, ",")
}

// notifyRuleSet sets a rule whole from its flags.
func (c *CLI) notifyRuleSet(ctx context.Context, args []string) error {
	f := c.newFlags("notify rules set",
		"notify rules set <name> [--kind K]... [--severity S]... [--app A]... [--role R]... [--channel C]... [--email] [--disable]")
	var kinds, sevs, apps, roles, chans listFlags
	f.Var(&kinds, "kind", "an event kind, such as deploy.failed (repeatable; none: every kind)")
	f.Var(&sevs, "severity", "critical, warning or info (repeatable; none: every severity)")
	f.Var(&apps, "app", "an app (repeatable; none: every app, which needs notify.manage on the organisation)")
	f.Var(&roles, "role", "owner, admin, deployer or viewer: their inbox (repeatable)")
	f.Var(&chans, "channel", "a channel to send to (repeatable)")
	email := f.Bool("email", false, "also email the roles' people (verified addresses)")
	disable := f.Bool("disable", false, "keep the rule, turned off")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	on := !*disable
	req := api.RuleRequest{Kinds: []string(kinds), Severities: []string(sevs), Apps: []string(apps), Roles: []string(roles),
		Channels: []string(chans), Email: *email, Enabled: &on}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	r, err := cl.SaveRule(ctx, pos[0], req)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "set rule %s\n", r.Name)
	return nil
}

func (c *CLI) notifyRuleRemove(ctx context.Context, args []string) error {
	f := c.newFlags("notify rules remove", "notify rules remove <name> [--yes]")
	yes := f.Bool("yes", false, "remove without asking")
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
	if !*yes {
		if err := c.confirm(c.Stdout, fmt.Sprintf("remove the rule %s?", pos[0])); err != nil {
			return err
		}
	}
	if err := cl.DeleteRule(ctx, pos[0]); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "removed rule %s\n", pos[0])
	return nil
}
