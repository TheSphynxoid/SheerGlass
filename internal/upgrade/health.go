package upgrade

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/startup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/units"
)

// DefaultMaxPause is Options.MaxPause when it isn't given.
const DefaultMaxPause = 2 * time.Minute

const (
	// maxStart is the longest a start may take, however it goes on.
	maxStart = 30 * time.Minute
	// sayEvery is how often a wait says how far the start is.
	sayEvery = 15 * time.Second
	// maxStarts is how often a server may begin its work: one that is killed
	// finishes by itself, and one that dies each time never does.
	maxStarts = 3
)

// say logs a sentence and tells whoever waits for the upgrade.
func (u *Upgrader) say(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	u.logf("%s", msg)
	if u.Progress != nil {
		u.Progress(msg)
	}
}

// healthy waits for the server's health check and version, then checks it
// still runs after Settle (a crash loop answers once, then dies).
func (u *Upgrader) healthy(ctx context.Context) error {
	err := u.waitForServer(ctx, func() error {
		v, err := u.Check.Server(ctx)
		if err != nil {
			return err
		}
		if want := u.Opts.Version; want != "" && want != "dev" && v != want {
			return fmt.Errorf("the server reports version %q, not %q", v, want)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("health check: %w", err)
	}
	if err := u.sleep(ctx, u.Opts.Settle); err != nil {
		return err
	}
	if !u.Systemd.IsActive(ctx, units.Server) {
		return errors.New("health check: sheerglassd stopped running after it answered")
	}
	return nil
}

// readProgress is how far the server's start is, as it says in its state
// folder; the zero Progress when that can't be read.
func (u *Upgrader) readProgress() startup.Progress {
	p, err := startup.Read(filepath.Dir(u.Paths.StateDB))
	if err != nil {
		return startup.Progress{}
	}
	return p
}

// phaseOrder is the order of a start's phases.
var phaseOrder = []string{startup.Migrating, startup.Checking, startup.Scrubbing, startup.Ready}

// waitForServer waits until check passes. A server that brings its database up
// to date answers only afterwards, so the wait goes on for as long as its
// progress file changes, up to maxStart: HealthTimeout counts from the last
// change, and from when the server is ready. Only a change counts, never a date
// in the file, as the clock may have been set. The file is the server's user's
// word, so all it can do is make the wait longer, within that limit, or end it.
func (u *Upgrader) waitForServer(ctx context.Context, check func() error) error {
	before := u.lastStart
	began := u.Now()
	limit := max(maxStart, 2*u.Opts.MaxPause)
	deadline := began.Add(u.Opts.HealthTimeout)
	last, starts, ready, said := before, 1, false, time.Time{}
	for {
		if p := u.readProgress(); p != last && p != before && p.Phase != "" {
			now := u.Now()
			if was, is := slices.Index(phaseOrder, last.Phase), slices.Index(phaseOrder, p.Phase); last != before &&
				p.Phase != startup.Ready && (is < was || is == was && p.Done < last.Done) {
				if starts++; starts > maxStarts {
					return fmt.Errorf("the server began its work on the database %d times and did not get through it", starts)
				}
				u.logf("server: its work on the database was stopped, and begins again")
			}
			switch {
			case p.Phase == startup.Failed:
				return errors.New("the server could not start; its log says why: journalctl -u " + units.Server)
			case p.Phase != startup.Ready:
				deadline = now.Add(u.Opts.HealthTimeout)
				if p.Phase != last.Phase || now.Sub(said) >= sayEvery {
					said = now
					u.say("%s", startText(p))
				}
			case !ready:
				ready = true
				deadline = now.Add(u.Opts.HealthTimeout)
			}
			last = p
		}
		err := check()
		if err == nil {
			return nil
		}
		now := u.Now()
		if now.Sub(began) >= limit {
			return fmt.Errorf("the server is not ready after %s: %w", limit, err)
		}
		if !now.Before(deadline) {
			if !ready && last != before {
				return fmt.Errorf("the server's start has not gone on for %s: %w", u.Opts.HealthTimeout, err)
			}
			return err
		}
		if serr := u.sleep(ctx, u.Opts.Poll); serr != nil {
			return err
		}
	}
}

// startText says how far a start is.
func startText(p startup.Progress) string {
	what := map[string]string{
		startup.Migrating: "encrypting its database",
		startup.Checking:  "checking its encrypted database",
		startup.Scrubbing: "removing old plain text from its database",
	}[p.Phase]
	if p.Total > 0 {
		what += fmt.Sprintf(", %d of %d", p.Done, p.Total)
	}
	return "The control plane is " + what + ". Apps keep running."
}

// checkScrubbed warns when a healthy new server still has old plain text in
// its database. That is no reason to go back.
func (u *Upgrader) checkScrubbed(ctx context.Context, m *manifest) {
	if !u.migrates {
		return
	}
	err := safefile.PlainFile(u.Paths.StateDB)
	pending := false
	if err == nil {
		pending, err = store.ScrubPending(ctx, u.Paths.StateDB)
	}
	if err != nil {
		u.warn(m, fmt.Sprintf("whether the old plain text is gone from the database can't be told: %v", err))
	} else if pending {
		u.warn(m, "old plain text of before v0.20.0 is still in the state folder: journalctl -u "+units.Server+" says why, "+
			"and the next starts try again (see \"The first start of v0.20.0 takes longer\" in docs/install.md)")
	}
}
