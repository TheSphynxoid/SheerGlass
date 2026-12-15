package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const (
	ciRuleFlagsUsage = "--repo owner/name --ref refs/heads/main [--ref ...] --workflow .github/workflows/x.yml [--env production] " +
		"[--app a ...|--all-apps] [--mode images|spec] [--image-source prefix ...] [--event push ...] [--self-hosted] " +
		"[--max-per-hour 30] [--expires 2027-06-01] [--repo-id N --owner-id N] [--job-workflow-ref R] [--job-workflow-sha S] [--code C]"
	ciUsage = "ci rules list [--json] | ci rules show <name|id> [--json] | ci rules add <name> " + ciRuleFlagsUsage +
		" | ci rules set <name> <flags of add> | ci rules rm <name> [--code C] | ci rules workflow <name>"
)

// ci runs the ci commands: the organisation's CI trust rules.
func (c *CLI) ci(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "rules" {
		return usageErr{"usage: sheerglass " + ciUsage}
	}
	args = args[1:]
	if len(args) == 0 {
		return usageErr{"usage: sheerglass " + ciUsage}
	}
	var err error
	switch args[0] {
	case "list":
		err = c.ciRulesList(ctx, args[1:])
	case "show":
		err = c.ciRulesShow(ctx, args[1:])
	case "add":
		err = c.ciRulesWrite(ctx, "add", args[1:])
	case "set":
		err = c.ciRulesWrite(ctx, "set", args[1:])
	case "rm":
		err = c.ciRulesRm(ctx, args[1:])
	case "workflow":
		err = c.ciRulesWorkflow(ctx, args[1:])
	default:
		return usageErr{"usage: sheerglass " + ciUsage}
	}
	var ae *api.Error
	if errors.As(err, &ae) {
		return &ciErr{err: err}
	}
	return err
}

// ciRule is the rule named, by name or by id, among the organisation's.
func ciRule(ctx context.Context, cl *api.Client, ref string) (api.CIRuleView, error) {
	rules, err := cl.CIRules(ctx)
	if err != nil {
		return api.CIRuleView{}, err
	}
	for _, r := range rules {
		if r.Name == ref || r.ID == ref {
			return r, nil
		}
	}
	return api.CIRuleView{}, codedErr{api.CodeNotFound, fmt.Sprintf("no CI trust rule %q in this organisation (sheerglass ci rules list)", ref)}
}

// ciNoPublic is said where no CI deploy can be accepted (Ruling 17).
const ciNoPublic = "CI deploys need the public entry: with public.mode off, no CI deploy is accepted"

func (c *CLI) ciRulesList(ctx context.Context, args []string) error {
	f := c.newFlags("ci rules list", "ci rules list [--json]")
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
	rules, err := cl.CIRules(ctx)
	if err != nil {
		return err
	}
	if *jsonOut {
		if rules == nil {
			rules = []api.CIRuleView{}
		}
		return printJSON(c.Stdout, rules)
	}
	if len(rules) == 0 {
		fmt.Fprintln(c.Stdout, "no CI trust rules (sheerglass ci rules add)")
		return nil
	}
	t := newTable(c.Stdout)
	fmt.Fprintln(t, "NAME\tREPOSITORY\tREFS\tAPPS\tMODE\tPINNED\tSTATE\tLAST USED")
	for _, r := range rules {
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Name, r.Repository, strings.Join(r.Refs, ","), ruleApps(r),
			r.Mode, yesNo(r.Pinned), ruleState(r), when(r.LastUsedAt))
	}
	if err := t.Flush(); err != nil {
		return err
	}
	if rules[0].Audience == "" {
		fmt.Fprintln(c.Stdout, ciNoPublic)
	}
	return nil
}

func ruleApps(r api.CIRuleView) string {
	if r.AllApps {
		return "all"
	}
	return orDash(strings.Join(r.Apps, ","))
}

func ruleState(r api.CIRuleView) string {
	if r.Enabled {
		return "enabled"
	}
	if r.DisabledReason != "" {
		return "disabled (" + r.DisabledReason + ")"
	}
	return "disabled"
}

func (c *CLI) ciRulesShow(ctx context.Context, args []string) error {
	f := c.newFlags("ci rules show", "ci rules show <name|id> [--json]")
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
	r, err := ciRule(ctx, cl, pos[0])
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, r)
	}
	printRule(c.Stdout, r)
	return nil
}

// printRule writes r as "field: value" lines.
func printRule(w io.Writer, r api.CIRuleView) {
	t := newTable(w)
	line := func(k, v string) { fmt.Fprintf(t, "%s:\t%s\n", k, v) }
	line("name", r.Name)
	line("id", r.ID)
	line("version", strconv.FormatInt(r.Version, 10))
	if r.Pinned {
		line("repository", fmt.Sprintf("%s (pinned: repository id %s, owner id %s)", r.Repository, r.RepositoryID, r.OwnerID))
	} else {
		line("repository", r.Repository+" (not pinned: the first matching token pins its ids)")
	}
	line("refs", strings.Join(r.Refs, ", "))
	line("workflow", r.Workflow)
	line("environment", orDash(r.Environment))
	if r.JobWorkflowRef != "" {
		line("job workflow ref", r.JobWorkflowRef)
	}
	if r.JobWorkflowSHA != "" {
		line("job workflow sha", r.JobWorkflowSHA)
	}
	line("events", strings.Join(r.Events, ", "))
	runners := "GitHub-hosted only"
	if r.SelfHosted {
		runners = "GitHub-hosted and self-hosted"
	}
	line("runners", runners)
	line("apps", ruleApps(r))
	line("mode", r.Mode)
	sources := "the default (<registry>/<app>-<service>)"
	if len(r.ImageSources) > 0 {
		sources = "the default and " + strings.Join(r.ImageSources, ", ")
	}
	line("image sources", sources)
	line("max per hour", strconv.Itoa(r.MaxPerHour))
	line("expires", when(r.ExpiresAt))
	line("state", ruleState(r))
	line("created", fmt.Sprintf("%s by %s", when(r.CreatedAt), orDash(r.CreatedBy)))
	line("last used", when(r.LastUsedAt))
	if r.Audience == "" {
		line("audience", ciNoPublic)
	} else {
		line("audience", r.Audience)
	}
	t.Flush()
}

// ruleFlags are the flags of ci rules add and set.
type ruleFlags struct {
	repo, workflow, env, mode, repoID, ownerID, jobRef, jobSHA, expires, code *string
	refs, apps, sources, events                                               listFlags
	allApps, selfHosted                                                       *bool
	maxPerHour                                                                *int
}

func addRuleFlags(f *flags) *ruleFlags {
	r := &ruleFlags{}
	r.repo = f.String("repo", "", "the repository, owner/name")
	f.Var(&r.refs, "ref", "a ref the rule allows: refs/heads/<branch>, or refs/tags/<pattern> with at most one * (repeatable)")
	r.workflow = f.String("workflow", "", "the workflow file, .github/workflows/<name>.yml")
	r.env = f.String("env", "", "the GitHub environment the job must run in (needed with a tag ref)")
	f.Var(&r.apps, "app", "an app the rule may deploy (repeatable)")
	r.allApps = f.Bool("all-apps", false, "the rule may deploy every app of the organisation")
	r.mode = f.String("mode", "", "images (set images only; the default) or spec (may change the spec; risky changes wait for approval)")
	f.Var(&r.sources, "image-source", "an image prefix ending in / allowed beside the default, or * for any (repeatable)")
	f.Var(&r.events, "event", "an event the rule allows: push, workflow_dispatch or release (repeatable; default: all three)")
	r.selfHosted = f.Bool("self-hosted", false, "allow self-hosted runners too")
	r.maxPerHour = f.Int("max-per-hour", 0, "the most deploys an hour, 1 to 1000 (default 30)")
	r.expires = f.String("expires", "", "when the rule stops matching, as 2027-06-01 or an RFC 3339 time (set: never clears it)")
	r.repoID = f.String("repo-id", "", "the repository's id (with --owner-id; default: asked of GitHub for a public repository)")
	r.ownerID = f.String("owner-id", "", "the repository owner's id (with --repo-id)")
	r.jobRef = f.String("job-workflow-ref", "", "the reusable workflow the job must run, owner/repo/path@ref")
	r.jobSHA = f.String("job-workflow-sha", "", "the commit the reusable workflow must be at")
	r.code = f.String("code", "", "a current authenticator code (default: asked on the terminal)")
	return r
}

// parseExpires reads --expires: a date (midnight UTC) or an RFC 3339 time;
// "never" (or "") is no expiry.
func parseExpires(s string) (time.Time, error) {
	switch s {
	case "", "never":
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, usageErr{fmt.Sprintf("--expires %q: want a date such as 2027-06-01, an RFC 3339 time, or never", s)}
}

// apply lays the flags given over req.
func (r *ruleFlags) apply(req *api.CIRuleRequest, given map[string]bool) error {
	if given["app"] && given["all-apps"] {
		return usageErr{"give --app or --all-apps, not both"}
	}
	str := func(name string, dst *string, v *string) {
		if given[name] {
			*dst = *v
		}
	}
	str("repo", &req.Repository, r.repo)
	str("workflow", &req.Workflow, r.workflow)
	str("env", &req.Environment, r.env)
	str("mode", &req.Mode, r.mode)
	str("job-workflow-ref", &req.JobWorkflowRef, r.jobRef)
	str("job-workflow-sha", &req.JobWorkflowSHA, r.jobSHA)
	str("repo-id", &req.RepositoryID, r.repoID)
	str("owner-id", &req.OwnerID, r.ownerID)
	if given["ref"] {
		req.Refs = r.refs
	}
	if given["app"] {
		req.Apps, req.AllApps = r.apps, false
	}
	if given["all-apps"] {
		req.AllApps = *r.allApps
		if req.AllApps {
			req.Apps = nil
		}
	}
	if given["image-source"] {
		req.ImageSources = r.sources
	}
	if given["event"] {
		req.Events = r.events
	}
	if given["self-hosted"] {
		req.SelfHosted = *r.selfHosted
	}
	if given["max-per-hour"] {
		req.MaxPerHour = *r.maxPerHour
	}
	if given["expires"] {
		t, err := parseExpires(*r.expires)
		if err != nil {
			return err
		}
		req.ExpiresAt = t
	}
	return nil
}

// authCode is --code, or, on a terminal, a code asked for there.
func (c *CLI) authCode(code string) (string, error) {
	if code != "" {
		return code, nil
	}
	if _, ok := isTerminal(c.Stdin); !ok {
		return "", usageErr{"a CI trust rule's change needs a current authenticator code: pass --code (there is no terminal to ask on)"}
	}
	return c.prompter().secret("Authenticator code: ")
}

// ciRulesWrite runs ci rules add (a new rule from the flags) and set (the
// rule as it is, with the flags given laid over it). Either needs a
// current authenticator code.
func (c *CLI) ciRulesWrite(ctx context.Context, verb string, args []string) error {
	usage := "ci rules add <name> " + ciRuleFlagsUsage
	if verb == "set" {
		usage = "ci rules set <name|id> <flags of add: those given change>"
	}
	f := c.newFlags("ci rules "+verb, usage)
	rf := addRuleFlags(f)
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	given := map[string]bool{}
	f.Visit(func(fl *flag.Flag) { given[fl.Name] = true })
	if verb == "add" && (*rf.repo == "" || len(rf.refs) == 0 || *rf.workflow == "") {
		return usageErr{"ci rules add needs --repo, --ref and --workflow\nusage: sheerglass " + usage}
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	var req api.CIRuleRequest
	var current api.CIRuleView
	if verb == "add" {
		req.Name = pos[0]
	} else {
		if current, err = ciRule(ctx, cl, pos[0]); err != nil {
			return err
		}
		req = api.CIRuleRequest{Name: current.Name, Repository: current.Repository, Refs: current.Refs,
			Workflow: current.Workflow, Environment: current.Environment, JobWorkflowRef: current.JobWorkflowRef,
			JobWorkflowSHA: current.JobWorkflowSHA, Events: current.Events, SelfHosted: current.SelfHosted,
			AllApps: current.AllApps, Apps: current.Apps, Mode: current.Mode, ImageSources: current.ImageSources,
			MaxPerHour: current.MaxPerHour, ExpiresAt: current.ExpiresAt}
		if req.AllApps {
			req.Apps = nil
		}
	}
	if err := rf.apply(&req, given); err != nil {
		return err
	}
	if req.Code, err = c.authCode(*rf.code); err != nil {
		return err
	}
	var r api.CIRuleView
	if verb == "add" {
		r, err = cl.CreateCIRule(ctx, req)
	} else {
		r, err = cl.UpdateCIRule(ctx, current.ID, req)
	}
	if err != nil {
		return err
	}
	if verb == "add" {
		fmt.Fprintf(c.Stdout, "created CI trust rule %s (%s)\n", r.Name, r.ID)
	} else {
		fmt.Fprintf(c.Stdout, "updated CI trust rule %s (version %d)\n", r.Name, r.Version)
	}
	if r.Pinned {
		fmt.Fprintf(c.Stdout, "pinned to %s by its ids (repository %s, owner %s): a rename or a transfer keeps it\n", r.Repository, r.RepositoryID, r.OwnerID)
	} else {
		fmt.Fprintf(c.Stdout, "not pinned: %s's first matching token pins its ids\n", r.Repository)
	}
	if r.Audience == "" {
		fmt.Fprintln(c.Stdout, ciNoPublic)
	} else if verb == "add" {
		fmt.Fprintf(c.Stdout, "a workflow for it: sheerglass ci rules workflow %s\n", r.Name)
	}
	return nil
}

func (c *CLI) ciRulesRm(ctx context.Context, args []string) error {
	f := c.newFlags("ci rules rm", "ci rules rm <name|id> [--code C]")
	code := f.String("code", "", "a current authenticator code (default: asked on the terminal)")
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
	r, err := ciRule(ctx, cl, pos[0])
	if err != nil {
		return err
	}
	cd, err := c.authCode(*code)
	if err != nil {
		return err
	}
	if err := cl.DeleteCIRule(ctx, r.ID, cd); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "deleted CI trust rule %s\n", r.Name)
	return nil
}

func (c *CLI) ciRulesWorkflow(ctx context.Context, args []string) error {
	f := c.newFlags("ci rules workflow", "ci rules workflow <name|id>")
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
	r, err := ciRule(ctx, cl, pos[0])
	if err != nil {
		return err
	}
	text, err := cl.CIWorkflow(ctx, r.ID)
	if err != nil {
		return err
	}
	_, err = io.WriteString(c.Stdout, text)
	return err
}
