package cli

import (
	"context"
	"fmt"

	"github.com/TheSphynxoid/sheerglass/internal/docs"
)

// docsCmd prints the documentation shipped in the binary: with no topic,
// the list of topics; with one, that document. It needs no server, so it
// works when the box cannot be reached.
func (c *CLI) docsCmd(_ context.Context, args []string) error {
	switch len(args) {
	case 0:
		t := newTable(c.Stdout)
		for _, d := range docs.Topics() {
			fmt.Fprintf(t, "%s\t%s\n", d.Name, d.About)
		}
		if err := t.Flush(); err != nil {
			return err
		}
		fmt.Fprintln(c.Stdout, "\nsheerglass docs <topic> prints one. A box serves the same at http://<box>:7700/llms.txt.")
		return nil
	case 1:
		b, ok := docs.Topic(args[0])
		if !ok {
			return fmt.Errorf("no topic %q; run sheerglass docs for the list", args[0])
		}
		_, err := c.Stdout.Write(b)
		return err
	}
	return fmt.Errorf("usage: sheerglass docs [<topic>]")
}
