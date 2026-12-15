package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// propose sends an agent's proposal on an app, read from a JSON file ("-"
// for stdin): {"diagnosis": "...", "actions": [{"method", "path", "body",
// "why"}]}. The person decides it on the Proposals page.
func (c *CLI) propose(ctx context.Context, args []string) error {
	f := c.newFlags("propose", "propose <app> --file plan.json [--json]")
	file := f.String("file", "", "the proposal, as JSON (- for stdin)")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *file == "" {
		return f.usageError()
	}
	var raw []byte
	if *file == "-" {
		raw, err = io.ReadAll(io.LimitReader(c.Stdin, 1<<22))
	} else {
		raw, err = os.ReadFile(*file)
	}
	if err != nil {
		return fmt.Errorf("propose: reading the proposal: %w", err)
	}
	var req api.ProposalRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return fmt.Errorf("propose: the proposal is not valid JSON: %w", err)
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	res, err := cl.Propose(ctx, pos[0], req)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, res)
	}
	fmt.Fprintf(c.Stdout, "proposal %s on %s: %d actions, waiting for the person until %s\n", res.ID, res.App, len(res.Actions),
		res.ExpiresAt.Local().Format("2006-01-02 15:04"))
	for _, a := range res.Actions {
		fmt.Fprintf(c.Stdout, "  %d. [%s] %s\n", a.Idx+1, a.Tag, a.Reason)
	}
	return nil
}
