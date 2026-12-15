package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const tokensUsage = "tokens [--json] | tokens create --name N --scope S... [--app A]... [--integration] [--expires D] | tokens create --agent --name <label> --scope S... [--app A]... [--expires D] | tokens revoke <id>"

// tokens lists, creates and revokes API tokens.
func (c *CLI) tokens(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "create":
			return c.tokensCreate(ctx, args[1:])
		case "revoke":
			return c.tokensRevoke(ctx, args[1:])
		}
	}
	f := c.newFlags("tokens", "tokens [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: sheerglass " + tokensUsage)
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	ts, err := cl.Tokens(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, ts)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "ID\tNAME\tKIND\tACCOUNT\tCREATED BY\tSCOPES\tAPPS\tCREATED\tEXPIRES\tLAST USED")
	for _, v := range ts {
		expires := "never"
		if !v.ExpiresAt.IsZero() {
			expires = when(v.ExpiresAt)
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", v.ID, v.Name, v.Kind, orDash(v.Account), orDash(v.CreatedBy),
			strings.Join(v.Scopes, ","), appsColumn(v.Apps), when(v.CreatedAt), expires, when(v.LastUsed))
	}
	return t.Flush()
}

// appsColumn is a token's or grant's apps as a listing shows them: all
// (every app), the apps it is limited to, or - (none the caller reaches).
func appsColumn(apps []string) string {
	if apps == nil {
		return "all"
	}
	return orDash(strings.Join(apps, ","))
}

// tokensCreate creates a token and prints it once.
func (c *CLI) tokensCreate(ctx context.Context, args []string) error {
	f := c.newFlags("tokens create", "tokens create --name N --scope S... [--app A]... [--integration] [--expires D] | tokens create --agent --name <label> --scope S... [--app A]... [--expires 8h|24h|7d|<N>d]")
	name := f.String("name", "", "the token's name (with --agent: the agent's label)")
	var scopes, apps listFlags
	f.Var(&scopes, "scope", "read, deploy, write, secrets, builds or admin (repeatable)")
	f.Var(&apps, "app", "limit the token to this app (repeatable; default: every app your access reaches)")
	integration := f.Bool("integration", false, "a token of the organisation, linked to no account (owners and admins)")
	agent := f.Bool("agent", false, "a token for an agent that cannot sign in itself: its own access, careful mode (a person runs this)")
	expires := f.String("expires", "", "expire after this long, e.g. 720h or 7d (default: never; with --agent, 8h)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *name == "" || len(scopes) == 0 || (*agent && *integration) {
		return f.usageError()
	}
	life, err := parseExpires(*expires)
	if err != nil {
		return err
	}
	sc, err := api.ParseScopes(scopes)
	if err != nil {
		return err
	}
	if *agent {
		return c.tokensCreateAgent(ctx, f, *name, sc, apps, life)
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	req := api.TokenRequest{Name: *name, Scopes: sc, Integration: *integration, Expires: life}
	if len(apps) > 0 {
		req.Apps = []string(apps)
	}
	tok, err := cl.CreateToken(ctx, req)
	if err != nil {
		return err
	}
	exp := "never expires"
	if life > 0 {
		exp = "expires " + when(time.Now().Add(life))
	}
	limit := ""
	if len(apps) > 0 {
		limit = "; apps " + strings.Join(apps, ",")
	}
	fmt.Fprintf(c.Stdout, "Token %s (scopes %s%s; %s). It will not be shown again.\n\n    %s\n",
		*name, strings.Join(scopes, ","), limit, exp, tok)
	return nil
}

// parseExpires reads --expires: a duration in whole seconds (720h) or a
// number of days (7d). Empty is zero.
func parseExpires(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("--expires %q: a duration such as 720h, or a number of days such as 7d", s)
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil || d <= 0 {
			return 0, fmt.Errorf("--expires %q: a duration such as 720h, or a number of days such as 7d", s)
		}
	}
	if d%time.Second != 0 {
		return 0, errors.New("--expires must be whole seconds")
	}
	return d, nil
}

// tokensCreateAgent asks for a pasted agent token: an agent access of the
// caller's, with one token and no refresh, printed once.
func (c *CLI) tokensCreateAgent(ctx context.Context, f *flags, label string, sc []api.Scope, apps []string, life time.Duration) error {
	if life == 0 {
		life = 8 * time.Hour
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	req := api.AgentTokenRequest{Label: label, Scopes: sc, Lifetime: strconv.Itoa(int(life/time.Hour)) + "h"}
	if life%time.Hour != 0 {
		req.Lifetime = life.String()
	}
	if len(apps) > 0 {
		req.Apps = apps
	}
	out, err := cl.ConsentToken(ctx, req)
	if err != nil {
		return err
	}
	limit := ""
	if len(apps) > 0 {
		limit = "; apps " + strings.Join(apps, ",")
	}
	fmt.Fprintf(c.Stdout, "Agent token %s (careful mode; scopes %s%s; expires %s; access %s). It will not be shown again.\n\n    %s\n",
		label, joinScopeNames(sc), limit, when(out.ExpiresAt), out.GrantID, out.Token)
	return nil
}

func joinScopeNames(sc []api.Scope) string {
	out := make([]string, len(sc))
	for i, s := range sc {
		out[i] = string(s)
	}
	return strings.Join(out, ",")
}

func (c *CLI) tokensRevoke(ctx context.Context, args []string) error {
	f := c.newFlags("tokens revoke", "tokens revoke <id>")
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
	if err := cl.RevokeToken(ctx, pos[0]); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "revoked token %s\n", pos[0])
	return nil
}
