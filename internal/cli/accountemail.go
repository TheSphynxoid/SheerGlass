package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const accountEmailUsage = "account email [--json] | account email set <address> | account email verify <code>"

// accountEmail shows, sets or verifies your own email address, where
// notifications reach you once it is verified.
func (c *CLI) accountEmail(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "set":
			return c.accountEmailSet(ctx, args[1:])
		case "verify":
			return c.accountEmailVerify(ctx, args[1:])
		}
	}
	f := c.newFlags("account email", accountEmailUsage)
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
	v, err := cl.AccountEmail(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, v)
	}
	switch {
	case v.Email == "":
		fmt.Fprintln(c.Stdout, "No email address. Add one with: sheerglass account email set <address>")
	case v.Verified:
		fmt.Fprintf(c.Stdout, "%s (verified)\n", v.Email)
	case v.Pending:
		fmt.Fprintf(c.Stdout, "%s (waiting for the code: sheerglass account email verify <code>)\n", v.Email)
	default:
		fmt.Fprintf(c.Stdout, "%s (not verified: set it again for a new code)\n", v.Email)
	}
	return nil
}

// accountEmailSet sets your address after asking for a code from your
// authenticator (never as an argument); the server mails it a code.
func (c *CLI) accountEmailSet(ctx context.Context, args []string) error {
	f := c.newFlags("account email set", "account email set <address>")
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
	code, err := c.prompter().secret("code from your authenticator: ")
	if err != nil {
		return err
	}
	if err := cl.SetAccountEmail(ctx, api.EmailRequest{Email: pos[0], Code: code}); err != nil {
		return err
	}
	if pos[0] == "" {
		fmt.Fprintln(c.Stdout, "Your email address was removed.")
		return nil
	}
	fmt.Fprintln(c.Stdout, "A code was mailed to the address; it expires in 24 hours. Verify it with: sheerglass account email verify <code>")
	return nil
}

// accountEmailVerify verifies your address with the mailed code.
func (c *CLI) accountEmailVerify(ctx context.Context, args []string) error {
	f := c.newFlags("account email verify", "account email verify <code>")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	if pos[0] == "" {
		return errors.New("give the code from the mail")
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if err := cl.VerifyAccountEmail(ctx, api.EmailVerifyRequest{Code: pos[0]}); err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout, "Your email address is verified: notifications the rules send you by email reach it.")
	return nil
}
