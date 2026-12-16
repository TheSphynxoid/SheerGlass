package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/term"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// maxSecret caps a secret value read from stdin.
const maxSecret = 1 << 20

// errSecretArgv is the rule secret set enforces; it never echoes a value.
var errSecretArgv = errors.New("secret set reads the value from stdin, never from arguments: sheerglass secret set <app> <NAME> < file")

func (c *CLI) secret(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "set":
			return c.secretSet(ctx, args[1:])
		case "fill":
			return c.secretFill(ctx, args[1:])
		case "list":
			return c.secretList(ctx, args[1:])
		case "reveal":
			return c.secretReveal(ctx, args[1:])
		}
	}
	return errors.New("usage: sheerglass secret set|fill|reveal|list <app> [<NAME>]")
}

// secretFill asks the person to type the value of a secret in the web UI.
// The value never passes through this command: it waits (as an agent's
// command does for any approval) until the person has set it.
func (c *CLI) secretFill(ctx context.Context, args []string) error {
	f := c.newFlags("secret fill", "secret fill <app> <NAME>")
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
	if err := cl.RequestSecretFill(ctx, pos[0], pos[1]); err != nil {
		return err
	}
	if cl.ApprovalWait != nil {
		fmt.Fprintf(c.Stdout, "secret %s of %s was set by the person\n", pos[1], pos[0])
	}
	return nil
}

// secretSet stores a secret read from stdin (without echo on a terminal).
// Any argument that could carry the value is refused before anything is
// sent, and the refusal does not repeat it.
func (c *CLI) secretSet(ctx context.Context, args []string) error {
	f := c.newFlags("secret set", "secret set <app> <NAME> [--from <app>/<NAME>] [--new-app] (value on stdin, or copied from another secret)")
	from := f.String("from", "", "copy the value of another secret of this organisation, <app>/<NAME>, instead of reading stdin")
	newApp := f.Bool("new-app", false, "make the app with this secret; refused if there is an app of that name")
	pos, err := f.parse(args)
	if errors.Is(err, errHelpShown) {
		return err
	}
	if err != nil || len(pos) > 2 || (len(pos) == 2 && strings.Contains(pos[1], "=")) {
		return errSecretArgv
	}
	if len(pos) != 2 {
		return f.usageError()
	}
	app, name := pos[0], pos[1]
	if *newApp && *from != "" {
		return usageErr{"--new-app takes the value from stdin, not with --from"}
	}
	var value string
	if *from == "" {
		if value, err = c.readSecret(name); err != nil {
			return err
		}
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if *from != "" {
		err = cl.CopySecret(ctx, app, name, *from)
	} else if *newApp {
		err = cl.MakeApp(ctx, app, name, value)
	} else {
		err = cl.SetSecret(ctx, app, name, value)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "secret %s of %s set\n", name, app)
	return nil
}

// secretScoped is "<what> set <NAME>" (what is "backup secret" or "platform
// secret"): the value is read from stdin, never from arguments, and sent
// through set. Anything that could carry the value is refused before
// anything is sent, and the refusal does not repeat it.
func (c *CLI) secretScoped(ctx context.Context, what string, args []string, set func(*api.Client, context.Context, string, string) error) error {
	if len(args) == 0 || args[0] != "set" {
		return errors.New("usage: sheerglass " + what + " set <NAME> (value on stdin)")
	}
	f := c.newFlags(what+" set", what+" set <NAME> (value on stdin)")
	pos, err := f.parse(args[1:])
	if errors.Is(err, errHelpShown) {
		return err
	}
	if err != nil || len(pos) > 1 || (len(pos) == 1 && strings.Contains(pos[0], "=")) {
		return fmt.Errorf("%s set reads the value from stdin, never from arguments: sheerglass %s set <NAME> < file", what, what)
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	name := pos[0]
	value, err := c.readSecret(name)
	if err != nil {
		return err
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if err := set(cl, ctx, name, value); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "%s %s set\n", what, name)
	return nil
}

// readSecret reads a value from stdin: from a terminal without echo,
// otherwise all of it less one trailing newline.
func (c *CLI) readSecret(name string) (string, error) {
	var value string
	if f, ok := isTerminal(c.Stdin); ok {
		fmt.Fprintf(c.Stderr, "value of %s: ", name)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(c.Stderr)
		if err != nil {
			return "", fmt.Errorf("read the value of %s: %w", name, err)
		}
		value = string(b)
	} else {
		b, err := io.ReadAll(io.LimitReader(c.Stdin, maxSecret+1))
		if err != nil {
			return "", fmt.Errorf("read the value of %s from stdin: %w", name, err)
		}
		if len(b) > maxSecret {
			return "", fmt.Errorf("the value of %s on stdin is over %d bytes", name, maxSecret)
		}
		value = strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	}
	if value == "" {
		return "", fmt.Errorf("no value for %s on stdin", name)
	}
	return value, nil
}

// secretReveal prints a secret's value and nothing else.
func (c *CLI) secretReveal(ctx context.Context, args []string) error {
	f := c.newFlags("secret reveal", "secret reveal <app> <NAME>")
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
	value, err := cl.RevealSecret(ctx, pos[0], pos[1])
	if err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout, value)
	return nil
}

// secretList prints an app's secret names and when each was last set;
// values are never listed.
func (c *CLI) secretList(ctx context.Context, args []string) error {
	f := c.newFlags("secret list", "secret list <app> [--json]")
	jsonOut := f.Bool("json", false, "print JSON (names and times; never values)")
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
	ss, err := cl.Secrets(ctx, pos[0])
	if err != nil {
		return err
	}
	if *jsonOut {
		if ss == nil {
			ss = []api.SecretInfo{}
		}
		return printJSON(c.Stdout, ss)
	}
	if len(ss) == 0 {
		fmt.Fprintln(c.Stdout, "no secrets")
		return nil
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "NAME\tUPDATED")
	for _, s := range ss {
		fmt.Fprintf(t, "%s\t%s\n", s.Name, when(s.UpdatedAt))
	}
	return t.Flush()
}
