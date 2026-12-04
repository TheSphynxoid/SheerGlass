package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const tokensUsage = "tokens [--json] | tokens create --name N --scope S... [--integration] [--expires D] | tokens revoke <id>"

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
	fmt.Fprintln(t, "ID\tNAME\tKIND\tACCOUNT\tCREATED BY\tSCOPES\tCREATED\tEXPIRES\tLAST USED")
	for _, v := range ts {
		expires := "never"
		if !v.ExpiresAt.IsZero() {
			expires = when(v.ExpiresAt)
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", v.ID, v.Name, v.Kind, orDash(v.Account), orDash(v.CreatedBy),
			strings.Join(v.Scopes, ","), when(v.CreatedAt), expires, when(v.LastUsed))
	}
	return t.Flush()
}

// tokensCreate creates a token and prints it once.
func (c *CLI) tokensCreate(ctx context.Context, args []string) error {
	f := c.newFlags("tokens create", "tokens create --name N --scope S... [--integration] [--expires D]")
	name := f.String("name", "", "the token's name")
	var scopes listFlags
	f.Var(&scopes, "scope", "read, deploy, write, secrets, builds or admin (repeatable)")
	integration := f.Bool("integration", false, "a token of the organisation, linked to no account (owners and admins)")
	expires := f.Duration("expires", 0, "expire after this long, e.g. 720h (default: never)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *name == "" || len(scopes) == 0 || *expires < 0 {
		return f.usageError()
	}
	if *expires%time.Second != 0 {
		return errors.New("--expires must be whole seconds")
	}
	sc, err := api.ParseScopes(scopes)
	if err != nil {
		return err
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	tok, err := cl.CreateToken(ctx, api.TokenRequest{Name: *name, Scopes: sc, Integration: *integration, Expires: *expires})
	if err != nil {
		return err
	}
	exp := "never expires"
	if *expires > 0 {
		exp = "expires " + when(time.Now().Add(*expires))
	}
	fmt.Fprintf(c.Stdout, "Token %s (scopes %s; %s). It will not be shown again.\n\n    %s\n",
		*name, strings.Join(scopes, ","), exp, tok)
	return nil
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
