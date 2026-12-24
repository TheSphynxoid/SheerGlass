package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// platformEncryption shows what is encrypted at rest on the box and what is
// left to do, with the command that finishes each: the encryption page's
// facts (api.EncryptionView.Facts). Operators only: the server refuses
// anyone else. The commands it names run on the box.
func (c *CLI) platformEncryption(ctx context.Context, args []string) error {
	f := c.newFlags("platform encryption", "platform encryption [--json]")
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
	v, err := cl.Encryption(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, v)
	}
	for _, fact := range v.Facts(time.Now()) {
		fmt.Fprintf(c.Stdout, "%s: %s\n  %s\n", fact.Topic, factWord(fact.Kind), fact.State)
		if fact.Do != "" {
			fmt.Fprintf(c.Stdout, "  To do: %s\n", fact.Do)
		}
	}
	return nil
}

// factWord is a fact's kind in a word, as the page shows it.
func factWord(kind string) string {
	switch kind {
	case api.FactTodo:
		return "to do"
	case api.FactWaiting:
		return "under way"
	case api.FactChoice:
		return "choice"
	case api.FactNotice:
		return "option"
	}
	return "done"
}
