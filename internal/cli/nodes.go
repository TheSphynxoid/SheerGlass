package cli

import (
	"context"
	"fmt"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// joinToken mints a join token over the API and prints it once, as
// `sheerglassd join-token` does.
func (c *CLI) joinToken(ctx context.Context, args []string) error {
	f := c.newFlags("join-token", "join-token [--replace <node>]")
	replace := f.String("replace", "", "let the token re-register this existing node name (its old node token stops working)")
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
	tok, err := cl.JoinToken(ctx, *replace)
	if err != nil {
		return err
	}
	what := "registers a new node name"
	if *replace != "" {
		what = fmt.Sprintf("re-registers node %s; its old node token stops working", *replace)
	}
	if p, _ := api.ParseJoinToken(tok); p != "" {
		fmt.Fprintln(c.Stderr, "The token carries the server's key pin: give the agent an https:// server URL and it trusts exactly that key.")
	}
	fmt.Fprintf(c.Stdout, "Join token (shown once; %s; %s).\nOn the machine, run: sheerglass-agent join --token <token>\n\n    %s\n",
		api.JoinTokenValidity, what, tok)
	return nil
}
