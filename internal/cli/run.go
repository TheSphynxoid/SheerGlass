package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
)

const (
	runUsage     = "run <app> <service> [--image ref | --build] [--env NAME=value]... [--secret NAME]... [--timeout 1h] [--detach] -- <command> [args...]"
	runJobUsage  = "run <app> --job <name> [--detach]"
	runsUsage    = "runs <app> [--job name] [--json]"
	runsShowUse  = "runs show <id> [--json]"
	runsLogsUse  = "runs logs <id> [-f]"
	runsStopUse  = "runs stop <id> [--yes]"
	defaultRunRT = 2 * time.Minute // how long a lost connection is retried
	defaultRunCl = 40 * time.Second
	outputWait   = 25 * time.Second // the server's longest long-poll
)

// Exit codes of `run` that the command itself does not set.
const (
	exitTimedOut    = 124
	exitInterrupted = 130
)

// listFlags collects a repeated string flag.
type listFlags []string

func (l *listFlags) String() string { return "" }

func (l *listFlags) Set(v string) error {
	if v == "" {
		return errors.New("want a name")
	}
	*l = append(*l, v)
	return nil
}

// run starts a command in a throwaway container of one of an app's
// services and, unless --detach, follows its output and exits with the
// command's exit code.
func (c *CLI) run(ctx context.Context, args []string) error {
	f := c.newFlags("run", runUsage)
	image := f.String("image", "", "image to run instead of the service's live one")
	build := f.Bool("build", false, "build the service from "+SpecFile+" and run that image (nothing is deployed)")
	dir := f.String("dir", ".", "with --build: directory holding "+SpecFile)
	var rawEnv listFlags // validated below: a flag error would quote the value
	f.Var(&rawEnv, "env", "NAME=value: an env var for this run only (repeatable; shows in shell history and ps, use --secret for sensitive values)")
	var secrets listFlags
	f.Var(&secrets, "secret", "NAME: add one of the app's secrets (repeatable)")
	timeout := f.String("timeout", "", "stop the run after this long (default 1h, at most 24h)")
	detach := f.Bool("detach", false, "print the run id and leave it running")
	job := f.String("job", "", "run a defined job now")
	pos, command, dashed, err := f.parseRun(args)
	if err != nil {
		return err
	}
	if *job != "" {
		if len(pos) != 1 || dashed || len(rawEnv) > 0 || len(secrets) > 0 || *timeout != "" || *image != "" || *build {
			return fmt.Errorf("usage: sheerglass %s (a job's service, command, env, secrets and timeout come from its spec)", runJobUsage)
		}
		cl, err := c.client(f)
		if err != nil {
			return err
		}
		return c.startAndFollow(ctx, pos[0], *detach, func(ctx context.Context, cl *api.Client) (api.RunInfo, error) {
			return cl.RunJob(ctx, pos[0], *job)
		}, cl)
	}
	if len(pos) != 2 || !dashed || len(command) == 0 {
		return f.usageError()
	}
	env := map[string]string{}
	for _, kv := range rawEnv {
		name, val, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			return errors.New("--env needs NAME=value")
		}
		env[name] = val
	}
	if *build && *image != "" {
		return errors.New("--build and --image cannot be used together")
	}
	app, service := pos[0], pos[1]
	var d time.Duration
	if *timeout != "" {
		if d, err = time.ParseDuration(*timeout); err != nil || d <= 0 {
			return fmt.Errorf("--timeout %q: want a duration like 30m or 2h", *timeout)
		}
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	if *build {
		if *image, err = c.buildForRun(ctx, cl, *dir, app, service); err != nil {
			return err
		}
	}
	req := api.RunRequest{Service: service, Image: *image, Command: command, Secrets: secrets, Timeout: *timeout}
	if len(env) > 0 {
		req.Env = env
	}
	return c.startAndFollow(ctx, app, *detach, func(ctx context.Context, cl *api.Client) (api.RunInfo, error) {
		return cl.StartRun(ctx, app, req)
	}, cl)
}

// startAndFollow starts a run of app with start, which sends its request
// through the client it is given, and, unless detach, follows it. A start
// that timed out or lost the connection may still have queued the run, so
// it says where to look; one held for approval and not sent again ran
// nothing, which it says.
func (c *CLI) startAndFollow(ctx context.Context, app string, detach bool, start func(context.Context, *api.Client) (api.RunInfo, error), cl *api.Client) error {
	// Each request has a limit, and Ctrl-C cannot cancel one: once the run
	// exists its id must be shown. A wait for a person's approval between
	// two has no limit but the hold's, and Ctrl-C ends it.
	sc := *cl
	sc.Each = func(ctx context.Context) (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.WithoutCancel(ctx), c.runCall())
	}
	info, err := start(ctx, &sc)
	if err != nil {
		switch {
		case errors.Is(err, api.ErrHeldNotSent):
			fmt.Fprintln(c.Stderr, "nothing ran: the request was held for approval and not sent again; run the command again to ask anew")
		case !refused(err):
			fmt.Fprintf(c.Stderr, "the run may have been queued: sheerglass runs %s\n", app)
		}
		return err
	}
	if detach {
		fmt.Fprintf(c.Stdout, "run %s started\nfollow it: sheerglass runs logs %s -f\n", info.ID, info.ID)
		return nil
	}
	return c.followRun(ctx, cl, info.ID)
}

// parseRun is f.parse for `run`: it also returns the command after "--"
// apart from the positionals before it, and whether a "--" was given. A
// "--" that is the value of a flag (--env --) is not the separator.
func (f *flags) parseRun(args []string) (pos, command []string, dashed bool, err error) {
	f.args = args
	for {
		if err := f.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fmt.Fprintf(f.out, "usage: sheerglass %s\n\nflags:\n", f.usage)
				f.SetOutput(f.out)
				f.PrintDefaults()
				return nil, nil, false, errHelpShown
			}
			return nil, nil, false, errFlag{err}
		}
		rest := f.Args()
		n := len(args) - len(rest)
		if n > 0 && args[n-1] == "--" && !f.takesValue(args, n-1) {
			return pos, rest, true, nil
		}
		if len(rest) == 0 {
			return pos, nil, false, nil
		}
		pos, args = append(pos, rest[0]), rest[1:]
	}
}

// takesValue reports whether args[i] was consumed as the value of the
// flag before it.
func (f *flags) takesValue(args []string, i int) bool {
	if i == 0 || !strings.HasPrefix(args[i-1], "-") || strings.Contains(args[i-1], "=") {
		return false
	}
	fl := f.Lookup(strings.TrimLeft(args[i-1], "-"))
	if fl == nil {
		return false
	}
	b, ok := fl.Value.(interface{ IsBoolFlag() bool })
	return !(ok && b.IsBoolFlag())
}

func (c *CLI) runCall() time.Duration {
	if c.RunCall > 0 {
		return c.RunCall
	}
	return defaultRunCl
}

func (c *CLI) runRetry() time.Duration {
	if c.RunRetry > 0 {
		return c.RunRetry
	}
	return defaultRunRT
}

// getRun reads a run with each call bounded and a lost connection retried
// for the retry window.
func (c *CLI) getRun(ctx context.Context, cl *api.Client, id string) (api.RunInfo, error) {
	every := c.PollInterval
	if every <= 0 {
		every = DefaultPollInterval
	}
	began := time.Now()
	for {
		cctx, cancel := context.WithTimeout(ctx, c.runCall())
		info, err := cl.Run(cctx, id)
		cancel()
		if err == nil {
			return info, nil
		}
		if refused(err) {
			return info, err
		}
		if time.Since(began) > c.runRetry() {
			return info, err
		}
		time.Sleep(every)
	}
}

// refused reports whether err is the server's definite answer to a request
// (a 4xx other than 408 or 429), not a timeout, a lost connection or a
// server failure that may have done the work anyway.
func refused(err error) bool {
	var ae *api.Error
	return errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 &&
		ae.Status != http.StatusRequestTimeout && ae.Status != http.StatusTooManyRequests
}

// buildForRun builds service from the spec in dir, pushes it to the
// server's registry and returns repo@digest. It deploys nothing.
func (c *CLI) buildForRun(ctx context.Context, cl *api.Client, dir, app, service string) (string, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(filepath.Join(root, SpecFile))
	if err != nil {
		return "", err
	}
	a, err := spec.Parse(raw)
	if err != nil {
		return "", err
	}
	if a.Name != app {
		return "", fmt.Errorf("%s in %s is for app %q, not %q", SpecFile, root, a.Name, app)
	}
	s, ok := a.Services[service]
	if !ok {
		return "", fmt.Errorf("the spec has no service %q", service)
	}
	if s.Build == nil {
		return "", fmt.Errorf("service %q has no build in the spec; use --image or run its live image", service)
	}
	sha, dirty, err := c.gitState(ctx, root)
	if err != nil {
		return "", fmt.Errorf("%w; pass --image instead of --build", err)
	}
	info, err := cl.Info(ctx)
	if err != nil {
		return "", err
	}
	if info.Registry == "" {
		return "", errors.New("the server has no registry to push builds to: sheerglass settings set registry=<registry>, or Settings › General")
	}
	repo := info.Registry + "/" + app + "-" + service
	digest, err := c.build(ctx, root, repo+":"+(gitVersion{sha, dirty}).tag(), *s.Build)
	if err != nil {
		return "", fmt.Errorf("build %s: %w", service, err)
	}
	return repo + "@" + digest, nil
}

// followRun follows run id from its start and turns how it ended into the
// command's result. Ctrl-C (ctx done) asks whether to stop the run on a
// terminal, and leaves it running otherwise; either way the CLI detaches.
func (c *CLI) followRun(ctx context.Context, cl *api.Client, id string) error {
	base := context.WithoutCancel(ctx)
	end, err := c.followOutput(base, ctx.Done(), cl, id)
	if err != nil {
		return err
	}
	switch end {
	case followInterrupted:
		if stdinIsTerminal(c.Stdin) {
			// A second Ctrl-C at the prompt is "no": it detaches at once
			// instead of being swallowed while the prompt waits.
			intr, release := promptInterrupt()
			fmt.Fprint(c.Stderr, "stop the run? [y/N] ")
			answer := make(chan string, 1)
			go func() {
				line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
				answer <- line
			}()
			var line string
			select {
			case line = <-answer:
			case <-intr:
				fmt.Fprintln(c.Stderr)
			}
			release()
			if a := strings.ToLower(strings.TrimSpace(line)); a == "y" || a == "yes" {
				sctx, cancel := context.WithTimeout(base, c.runCall())
				err := cl.StopRun(sctx, id)
				cancel()
				if err == nil {
					fmt.Fprintf(c.Stderr, "stopping run %s\n", id)
					return ExitError{exitInterrupted}
				}
				fmt.Fprintf(c.Stderr, "could not stop the run: %v\n", err)
			}
		}
		fmt.Fprintf(c.Stderr, "the run goes on: sheerglass runs logs %s -f\n", id)
		return ExitError{exitInterrupted}
	case followLost:
		fmt.Fprintf(c.Stderr, "lost the connection to the server; the run goes on: sheerglass runs logs %s -f\n", id)
		return ExitError{1}
	}
	info, err := c.getRun(base, cl, id)
	if err != nil {
		return err
	}
	return c.runResult(info)
}

// promptInterrupt catches Ctrl-C while `run` asks whether to stop the run:
// the channel gets a value on Ctrl-C, and release stops catching it. A
// variable so tests can inject the interrupt.
var promptInterrupt = func() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	return ch, func() { signal.Stop(ch) }
}

// runResult is the exit of a finished run: the command's own exit code, 124
// for a timeout, 130 for a stop and 1 for a run that never started.
func (c *CLI) runResult(info api.RunInfo) error {
	switch info.State {
	case "succeeded":
		return nil
	case "timed_out":
		fmt.Fprintf(c.Stderr, "run %s timed out\n", info.ID)
		return ExitError{exitTimedOut}
	case "stopped":
		fmt.Fprintf(c.Stderr, "run %s was stopped\n", info.ID)
		return ExitError{exitInterrupted}
	}
	msg := "run " + info.ID + " " + info.State
	if info.Error != "" {
		msg += ": " + info.Error
	}
	fmt.Fprintln(c.Stderr, msg)
	if info.State == "failed" && info.ExitCode != nil && *info.ExitCode > 0 && *info.ExitCode < 256 {
		return ExitError{*info.ExitCode}
	}
	return ExitError{1}
}

type followEnd int

const (
	followDone followEnd = iota
	followInterrupted
	followLost
)

// followOutput writes run id's output to stdout from the first kept byte
// until the run finishes (followDone), intr closes (followInterrupted) or
// the server has been unreachable for RunRetry (followLost). Each long-poll
// has its own timeout, so a hung connection counts as a lost one. A
// refusal from the server (4xx) is returned.
func (c *CLI) followOutput(ctx context.Context, intr <-chan struct{}, cl *api.Client, id string) (followEnd, error) {
	retry, call, every := c.runRetry(), c.runCall(), c.PollInterval
	if every <= 0 {
		every = DefaultPollInterval
	}
	interrupted := func() bool {
		select {
		case <-intr:
			return true
		default:
			return false
		}
	}
	pause := func(d time.Duration) bool { // false: interrupted
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-intr:
			return false
		case <-t.C:
			return true
		}
	}
	var off int64
	lastOK := time.Now()
	for {
		if interrupted() {
			return followInterrupted, nil
		}
		began := time.Now()
		cctx, cancel := context.WithTimeout(ctx, call)
		stop := make(chan struct{})
		go func() {
			select {
			case <-intr:
				cancel()
			case <-stop:
			}
		}()
		out, err := cl.RunOutput(cctx, id, off, outputWait)
		close(stop)
		cancel()
		if err != nil {
			if interrupted() {
				return followInterrupted, nil
			}
			var ae *api.Error
			if errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 &&
				ae.Status != http.StatusRequestTimeout && ae.Status != http.StatusTooManyRequests {
				return 0, err
			}
			if time.Since(lastOK) > retry {
				return followLost, nil
			}
			if !pause(every) {
				return followInterrupted, nil
			}
			continue
		}
		lastOK = time.Now()
		if out.Start > off {
			fmt.Fprintln(c.Stdout, "[earlier output not kept]")
		}
		if len(out.Data) > 0 {
			if _, err := c.Stdout.Write(out.Data); err != nil {
				return 0, err
			}
		}
		off = max(off, out.Start+int64(len(out.Data)))
		if out.Done {
			return followDone, nil
		}
		if interrupted() { // after printing what the poll brought
			return followInterrupted, nil
		}
		if len(out.Data) == 0 && time.Since(began) < every && !pause(every-time.Since(began)) {
			return followInterrupted, nil
		}
	}
}

// runs dispatches `runs` and its subcommands.
func (c *CLI) runs(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "show":
			return c.runsShow(ctx, args[1:])
		case "logs":
			return c.runsLogs(ctx, args[1:])
		case "stop":
			return c.runsStop(ctx, args[1:])
		}
	}
	return c.runsList(ctx, args)
}

func (c *CLI) runsList(ctx context.Context, args []string) error {
	f := c.newFlags("runs", runsUsage)
	job := f.String("job", "", "only this job's runs")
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
	runs, err := cl.Runs(ctx, pos[0], *job)
	if err != nil {
		return err
	}
	if *jsonOut {
		if runs == nil {
			runs = []api.RunInfo{}
		}
		return printJSON(c.Stdout, runs)
	}
	if len(runs) == 0 {
		fmt.Fprintln(c.Stdout, "no runs")
		return nil
	}
	tw := newTable(c.Stdout)
	fmt.Fprintln(tw, "ID\tSTATE\tEXIT\tSERVICE\tJOB\tTRIGGER\tSTARTED\tDURATION")
	for _, r := range runs {
		exit, started, dur := "-", "-", "-"
		if r.ExitCode != nil {
			exit = fmt.Sprint(*r.ExitCode)
		}
		if r.StartedAt != nil {
			started = when(*r.StartedAt)
			end := time.Now()
			if r.FinishedAt != nil {
				end = *r.FinishedAt
			}
			dur = end.Sub(*r.StartedAt).Round(time.Second).String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.State, exit, r.Service, orDash(r.Job), r.Trigger, started, dur)
	}
	return tw.Flush()
}

func (c *CLI) runsShow(ctx context.Context, args []string) error {
	f := c.newFlags("runs show", runsShowUse)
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
	r, err := cl.Run(ctx, pos[0])
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(c.Stdout, r)
	}
	// Every text from the server is shown escaped (termLine): a command, an
	// actor or an error can hold what a terminal acts on.
	w := c.Stdout
	fmt.Fprintf(w, "run:      %s\napp:      %s\nservice:  %s\n", termLine(r.ID), termLine(r.App), termLine(r.Service))
	if r.Job != "" {
		fmt.Fprintf(w, "job:      %s\n", termLine(r.Job))
	}
	fmt.Fprintf(w, "trigger:  %s (%s)\nstate:    %s\n", termLine(r.Trigger), termLine(orDash(r.Actor)), termLine(r.State))
	if r.ExitCode != nil {
		fmt.Fprintf(w, "exit:     %d\n", *r.ExitCode)
	}
	if r.Error != "" {
		fmt.Fprintf(w, "error:    %s\n", termLine(r.Error))
	}
	if r.Query {
		fp := "(needs secrets.read)"
		if r.QueryFingerprint != "" {
			fp = r.QueryFingerprint
		}
		fmt.Fprintf(w, "query:    SQL fingerprint %s\n", termLine(fp))
	}
	fmt.Fprintf(w, "image:    %s\ncommand:  %s\n", termLine(r.Image), termLine(strings.Join(r.Command, " ")))
	fmt.Fprintf(w, "env:      %s\nsecrets:  %s\n", termLine(orDash(strings.Join(r.EnvNames, ", "))), termLine(orDash(strings.Join(r.SecretNames, ", "))))
	for _, t := range []struct {
		name string
		at   *time.Time
	}{{"created", r.CreatedAt}, {"started", r.StartedAt}, {"finished", r.FinishedAt}} {
		if t.at != nil {
			fmt.Fprintf(w, "%-9s %s\n", t.name+":", when(*t.at))
		}
	}
	fmt.Fprintf(w, "output:   %s\n", humanBytes(r.OutputLen))
	return nil
}

func (c *CLI) runsLogs(ctx context.Context, args []string) error {
	f := c.newFlags("runs logs", runsLogsUse)
	follow := f.Bool("f", false, "follow the output until the run ends")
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
	id := pos[0]
	if !*follow {
		out, err := cl.RunOutput(ctx, id, 0, 0)
		if err != nil {
			return err
		}
		if out.Start > 0 {
			fmt.Fprintln(c.Stdout, "[earlier output not kept]")
		}
		_, err = c.Stdout.Write(out.Data)
		return err
	}
	end, err := c.followOutput(context.WithoutCancel(ctx), ctx.Done(), cl, id)
	switch {
	case err != nil:
		return err
	case end == followLost:
		return fmt.Errorf("lost the connection to the server; the run goes on: sheerglass runs logs %s -f", id)
	}
	return nil
}

func (c *CLI) runsStop(ctx context.Context, args []string) error {
	f := c.newFlags("runs stop", runsStopUse)
	yes := f.Bool("yes", false, "do not ask for confirmation")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return f.usageError()
	}
	if !*yes {
		if !stdinIsTerminal(c.Stdin) {
			return errors.New("nothing stopped: pass --yes to stop the run")
		}
		fmt.Fprintf(c.Stdout, "Stop run %s? [y/N] ", pos[0])
		line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return errors.New("run not stopped")
		}
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, c.runCall())
	defer cancel()
	if err := cl.StopRun(sctx, pos[0]); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "stopping run %s\n", pos[0])
	return nil
}
