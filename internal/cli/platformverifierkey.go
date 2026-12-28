package cli

import (
	"context"
	"fmt"
)

const platformVerifierKeyUsage = "platform verifier-key replace <node>"

// platformVerifierKey replaces a node's verifier key that can't be read or
// is gone. Operators only: the server refuses anyone else, and a key that
// can be read.
func (c *CLI) platformVerifierKey(ctx context.Context, args []string) error {
	f := c.newFlags("platform verifier-key", platformVerifierKeyUsage)
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 2 || pos[0] != "replace" {
		return unknownSub(pos, f.usageError(), "replace")
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	res, err := cl.ReplaceVerifierKey(ctx, pos[1])
	if err != nil {
		return err
	}
	if res.Was == "" { // a retry of a replacement that committed
		fmt.Fprintln(c.Stdout, res.Notice)
		return nil
	}
	fmt.Fprintf(c.Stdout, "the verifier key of %s is replaced (it was %s): %d apps, %d token entries made again\n", res.Node, res.Was, res.Apps, res.Entries)
	if res.Left > 0 {
		fmt.Fprintf(c.Stdout, "%d tokens are not set, or are no token: their entries answer 403 until they are set (sheerglass secret set)\n", res.Left)
	}
	if res.Notice != "" {
		fmt.Fprintln(c.Stdout, res.Notice)
	}
	return nil
}
