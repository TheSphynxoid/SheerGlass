package cli

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

const (
	// defaultUpgradeTimeout bounds how long `upgrade` follows the box.
	defaultUpgradeTimeout = 30 * time.Minute
	// defaultUpgradeRetry is how long in a row the box may be unreachable
	// (it restarts during an upgrade) before `upgrade` gives up following.
	defaultUpgradeRetry = 2 * time.Minute
	// defaultUpgradeCall bounds one poll, so a connection held open while
	// the server restarts falls into the quiet retry.
	defaultUpgradeCall = 15 * time.Second
	// defaultUpgradeStall is how long the box may leave a request unstarted
	// (still pending, or taken but with no status) before the CLI stops
	// waiting.
	defaultUpgradeStall = 3 * time.Minute
)

var updateWarnRe = regexp.MustCompile(`^SheerGlass (\S+) is available \(running (\S+)\)$`)

func parseUpdateWarning(msg string) (version, running string, ok bool) {
	m := updateWarnRe.FindStringSubmatch(msg)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// upgradeRequest asks the box to install a signed release and, unless
// noWait, follows the upgrade to its end.
func (c *CLI) upgradeRequest(ctx context.Context, f *flags, to string, yes, noWait bool) error {
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	info, err := cl.Update(ctx)
	if err != nil {
		return err
	}
	if info.Elsewhere {
		// Nothing can be asked for from here: say where, and what is known
		// of the running version's security.
		where := "Updates are managed in the default organisation, which this account is not a member of."
		if info.ManagedIn != "" {
			where = fmt.Sprintf("Updates are managed in the default organisation, %s: run sheerglass org use %s, then sheerglass upgrade.", info.ManagedIn, info.ManagedIn)
		}
		fmt.Fprintln(c.Stdout, where)
		c.printSecurity(info)
		if to != "" {
			return errors.New("not upgraded: " + where)
		}
		return nil
	}
	c.printLastUpgrade(info.Last)
	if info.AutoPatchPaused != "" {
		fmt.Fprintln(c.Stdout, oneLineCell(info.AutoPatchPaused))
	}
	target := to
	named := ""
	if target == "" {
		named = c.printSecurity(info)
		if info.Latest == "" || semver.Compare(info.Latest, info.Running) <= 0 {
			if info.Security != nil && len(info.Security.Fixes) > 0 && info.Security.Fixes[0].NotYours {
				return nil // the server tells this organisation no release
			}
			if info.Security != nil && info.Security.CheckFailed {
				fmt.Fprintln(c.Stdout, "no newer release is known, but there may be one: see above")
				return nil
			}
			fmt.Fprintln(c.Stdout, "no newer release is known; the box checks every 6 hours, or now with sheerglass upgrade --check")
			return nil
		}
		target = info.Latest
		if s := info.Security; s != nil && len(s.Fixes) > 0 &&
			!slices.ContainsFunc(s.Fixes, func(f api.SecurityFix) bool { return f.InstallVersion == target }) {
			fmt.Fprintf(c.Stdout, "Without --to, this command installs the newest release: %s.\n", target)
		}
	}
	fmt.Fprintf(c.Stdout, "%s -> %s\n", orDash(info.Running), target)
	if to == "" && info.LatestPatch != "" && info.LatestPatch != target && info.LatestPatch != named {
		fmt.Fprintf(c.Stdout, "%s is the newest patch of the running %s; to install that instead: sheerglass upgrade --to %s\n",
			info.LatestPatch, semver.MajorMinor(info.Running), info.LatestPatch)
	}
	if !yes {
		if ok, err := c.askYes("Upgrade?", "pass --yes to upgrade without being asked"); err != nil {
			return err
		} else if !ok {
			return errors.New("not upgraded")
		}
	}
	var prevAt time.Time
	if info.Last != nil {
		prevAt = info.Last.At
	}
	if err := cl.RequestUpdate(ctx, target); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "asked the box to install %s\n", target)
	if noWait {
		return nil
	}
	if err := c.followUpgrade(ctx, cl, target, prevAt); err != nil {
		return err
	}
	c.offerSelfUpdate(ctx, f, target, yes)
	return nil
}

// printSecurity says whether the running version has a known security
// problem, what fixes it, and why the answer can't be relied on, if so. It
// returns the patch it named with its command, "" for none. An older server
// sends nothing of it.
func (c *CLI) printSecurity(info *api.UpdateInfo) (named string) {
	s := info.Security
	if s == nil {
		return ""
	}
	say := func(indent, text string) { fmt.Fprintln(c.Stdout, indent+oneLineCell(text)) }
	for _, f := range s.Fixes {
		say("", "This server has a known security problem ("+f.Severity+"): "+f.Title)
		next := f.Next(info.Running)
		if f.InstallVersion != "" && !f.ByHand {
			named = f.InstallVersion
			if info.Latest != f.InstallVersion && !f.Automatic && !f.NotYours {
				next = f.WithoutNewMinor()
			}
		}
		if f.PatchVersion != "" && !f.NotYours {
			named = f.PatchVersion
		}
		say("  ", "It allows: "+f.Allows)
		say("  ", "What to do: "+f.Do)
		say("  ", next)
		if f.AdvisoryURL != "" {
			say("  ", "Advisory: "+f.AdvisoryURL)
		}
		say("  ", "Id: "+f.ID)
	}
	if d := s.Doubt(); d != "" {
		say("", d)
	}
	for _, a := range s.Agents {
		say("", a.Message)
	}
	return named
}

// printLastUpgrade shows the last upgrade request's status, if there is one.
func (c *CLI) printLastUpgrade(l *upgrade.Status) {
	if l == nil {
		return
	}
	fmt.Fprintf(c.Stdout, "last upgrade request: %s, %s -> %s, %s", l.State, orDash(l.From), orDash(l.To), l.At.Format(time.RFC3339))
	if l.Message != "" {
		fmt.Fprintf(c.Stdout, ": %s", l.Message)
	}
	if l.Backup != "" {
		fmt.Fprintf(c.Stdout, " (backup: %s)", l.Backup)
	}
	fmt.Fprintln(c.Stdout)
}

// sayStartEvery is how often following an upgrade says how far the start is.
const sayStartEvery = 10 * time.Second

// followUpgrade polls the box until the upgrade to target ends.
func (c *CLI) followUpgrade(ctx context.Context, cl *api.Client, target string, prevAt time.Time) error {
	timeout, retry := c.UpgradeTimeout, c.UpgradeRetry
	if timeout <= 0 {
		timeout = defaultUpgradeTimeout
	}
	if retry <= 0 {
		retry = defaultUpgradeRetry
	}
	call, stall := c.UpgradeCall, c.UpgradeStall
	if call <= 0 {
		call = defaultUpgradeCall
	}
	if stall <= 0 {
		stall = defaultUpgradeStall
	}
	var lastState, lastMsg string
	var downSince, said time.Time
	var final *upgrade.Status
	asked := time.Now()
	err := c.await(ctx, timeout, func() error {
		return fmt.Errorf("stopped following after %s; the upgrade to %s may still be running: run sheerglass upgrade to see its last status, or journalctl -u sheerglass-update on the box", timeout, target)
	}, func(ctx context.Context) (bool, error) {
		pctx, cancel := context.WithTimeout(ctx, call)
		defer cancel()
		info, err := cl.Update(pctx)
		if err != nil {
			var ae *api.Error
			if errors.As(err, &ae) && ae.Status < 500 {
				return false, err
			}
			if ctx.Err() != nil {
				return false, err
			}
			if ae != nil && ae.Code == "starting" {
				// The new server answers, and brings its database up to date.
				downSince = time.Time{}
				if ae.Message != lastMsg && time.Since(said) >= sayStartEvery {
					lastMsg, said = ae.Message, time.Now()
					fmt.Fprintln(c.Stdout, ae.Message)
				}
				return false, nil
			}
			if downSince.IsZero() {
				downSince = time.Now()
			}
			if time.Since(downSince) > retry {
				return false, fmt.Errorf("the box has not answered for %s (%v); the upgrade may still be running: run sheerglass upgrade again to see its last status, or journalctl -u sheerglass-update on the box", retry, err)
			}
			return false, nil
		}
		downSince = time.Time{}
		s := info.Last
		// This request's status: not the one before the request (whose date
		// may lie in the future, if the box's clock was wrong), for this target, or a refusal (failed, no target) of a request the
		// root side could not even read.
		mine := s != nil && !s.At.Equal(prevAt) && (s.To == target || (s.To == "" && s.State == upgrade.StateFailed))
		if !mine {
			pending := info.Pending != nil && info.Pending.Version == target
			if pending && lastState == "" {
				// The request waits for the root side: say so once.
				lastState = upgrade.StateRequested
				fmt.Fprintln(c.Stdout, upgrade.StateRequested)
			}
			if time.Since(asked) > stall {
				if info.Pending != nil {
					return false, fmt.Errorf("the box has not picked up the request within %s: its update units have likely stopped "+
						"(systemd's start limit, after repeated failures). On the box, run `%s`; journalctl -u sheerglass-update says what failed",
						stall, api.UpdateResetCommand)
				}
				return false, fmt.Errorf("the box took the request but did not start it within %s, or could not record that. A full disk does that: look at df -h /var/lib/sheerglass-update on the box. journalctl -u sheerglass-update there says what failed", stall)
			}
			return false, nil
		}
		terminalBad := s.State == upgrade.StateFailed || s.State == upgrade.StateRolledBack
		if !terminalBad && (s.State != lastState || s.Message != lastMsg) {
			lastState, lastMsg = s.State, s.Message
			if s.Message != "" {
				fmt.Fprintf(c.Stdout, "%s: %s\n", s.State, s.Message)
			} else {
				fmt.Fprintln(c.Stdout, s.State)
			}
		}
		switch s.State {
		case upgrade.StateCompleted, upgrade.StateFailed, upgrade.StateRolledBack:
			final = s
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return err
	}
	switch final.State {
	case upgrade.StateCompleted:
		fmt.Fprintf(c.Stdout, "the box runs %s\n", target)
		return nil
	}
	// The failure is printed once, here.
	msg := fmt.Sprintf("the upgrade to %s %s", target, strings.ReplaceAll(final.State, "_", " "))
	if final.Message != "" {
		msg += ": " + final.Message
	}
	if final.Backup != "" {
		msg += " (backup: " + final.Backup + ")"
	}
	return errors.New(msg)
}
