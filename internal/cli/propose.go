package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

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

const proposalsUsage = "proposals [--app <app>] [--open] [--json] | proposals show <id> [--json] | " +
	"proposals approve <id> [--only 1,3] [--code NNNNNN] | proposals reject <id> | proposals withdraw <id>"

// proposals lists agents' proposals, shows one, and decides them: the
// person approves all or some of an open proposal's actions (numbered
// from 1), or rejects it; the agent that made one withdraws it.
func (c *CLI) proposals(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "show":
			return c.proposalShow(ctx, args[1:])
		case "approve":
			return c.proposalApprove(ctx, args[1:])
		case "reject":
			return c.proposalReject(ctx, args[1:])
		case "withdraw":
			return c.proposalWithdraw(ctx, args[1:])
		}
	}
	f := c.newFlags("proposals", "proposals [--app <app>] [--open] [--json]")
	app := f.String("app", "", "only this app's proposals")
	open := f.Bool("open", false, "only proposals still waiting for a decision")
	jsonOut := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return errors.New("usage: sheerglass " + proposalsUsage)
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	ps, err := cl.Proposals(ctx, *app, *open)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, ps)
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "ID\tAPP\tAGENT\tSTATE\tACTIONS\tCREATED\tEXPIRES")
	for _, p := range ps {
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", p.ID, p.App, orDash(agentName(p)), p.State, len(p.Actions),
			when(p.CreatedAt), when(p.ExpiresAt))
	}
	return t.Flush()
}

// agentName is the agent of p as the person knows it: its label, or its
// client's name.
func agentName(p api.ProposalView) string {
	if p.Label != "" {
		return p.Label
	}
	return p.Client
}

func (c *CLI) proposalShow(ctx context.Context, args []string) error {
	f := c.newFlags("proposals show", "proposals show <id> [--json]")
	jsonOut := f.Bool("json", false, "print JSON")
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
	p, err := cl.Proposal(ctx, pos[0])
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, p)
	}
	fmt.Fprintf(c.Stdout, "proposal %s on %s by %s: %s (expires %s)\n", p.ID, p.App, agentName(p), p.State, when(p.ExpiresAt))
	if p.DiagnosisOmitted != "" {
		fmt.Fprintf(c.Stdout, "diagnosis: omitted (%s)\n", p.DiagnosisOmitted)
	} else {
		fmt.Fprintf(c.Stdout, "diagnosis:\n%s\n", p.Diagnosis)
	}
	for _, a := range p.Actions {
		fmt.Fprintf(c.Stdout, "  %d. [%s] %s  (%s)\n", a.Idx+1, a.Tag, a.Reason, a.State)
		if a.Why != "" {
			fmt.Fprintf(c.Stdout, "     why: %s\n", a.Why)
		}
		if a.Result != "" {
			fmt.Fprintf(c.Stdout, "     result: %s\n", a.Result)
		}
	}
	return nil
}

func (c *CLI) proposalApprove(ctx context.Context, args []string) error {
	f := c.newFlags("proposals approve", "proposals approve <id> [--only 1,3] [--code NNNNNN]")
	only := f.String("only", "", "approve only these actions (numbered from 1, comma-separated); the rest are rejected")
	code := f.String("code", "", "a code from your authenticator (needed without a recent one in the web UI)")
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
	var approve []int
	if *only != "" {
		for _, s := range strings.Split(*only, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || n < 1 {
				return fmt.Errorf("proposals approve: --only takes action numbers from 1, comma-separated (%q)", s)
			}
			approve = append(approve, n-1)
		}
	} else {
		p, err := cl.Proposal(ctx, pos[0])
		if err != nil {
			return err
		}
		for _, a := range p.Actions {
			if a.State == "waiting" {
				approve = append(approve, a.Idx)
			}
		}
		if len(approve) == 0 {
			return fmt.Errorf("proposals approve: proposal %s has no action waiting for a decision", pos[0])
		}
	}
	p, err := cl.DecideProposal(ctx, pos[0], api.DecideRequest{Approve: approve, Code: *code})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "proposal %s: %s\n", p.ID, p.State)
	for _, a := range p.Actions {
		fmt.Fprintf(c.Stdout, "  %d. %s: %s\n", a.Idx+1, a.State, a.Reason)
	}
	return nil
}

func (c *CLI) proposalReject(ctx context.Context, args []string) error {
	f := c.newFlags("proposals reject", "proposals reject <id>")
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
	p, err := cl.DecideProposal(ctx, pos[0], api.DecideRequest{Approve: []int{}})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "proposal %s: %s\n", p.ID, p.State)
	return nil
}

func (c *CLI) proposalWithdraw(ctx context.Context, args []string) error {
	f := c.newFlags("proposals withdraw", "proposals withdraw <id>")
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
	if err := cl.WithdrawProposal(ctx, pos[0]); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "withdrew proposal %s\n", pos[0])
	return nil
}
