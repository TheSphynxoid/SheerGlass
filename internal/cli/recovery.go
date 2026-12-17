package cli

import (
	"context"
	"errors"
	"fmt"
)

func (c *CLI) recoveryKey(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "confirm" {
		return c.recoveryKeyConfirm(ctx, args[1:])
	}
	return unknownSub(args, errors.New("usage: sheerglass recovery-key confirm"))
}

// recoveryKeyConfirm records that the owner stored the recovery key off the
// box. It never reads or prints the key.
func (c *CLI) recoveryKeyConfirm(ctx context.Context, args []string) error {
	f := c.newFlags("recovery-key confirm", "recovery-key confirm")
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
	if err := cl.ConfirmRecoveryKey(ctx); err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout, "Confirmed: the recovery key is stored off this box; the status no longer warns about it.")
	return nil
}
