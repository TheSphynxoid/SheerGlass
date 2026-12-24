package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/startup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// errStateInUse is lockState's refusal while another process has the folder.
var errStateInUse = errors.New("another sheerglassd is using the state folder")

// upgradeLockHeld reports whether an upgrade, a rollback or an automatic
// patch update runs (it holds upgrade.LockFile while it restarts the server
// and waits for its health check); one that can't be told counts as running.
// Tests replace it.
var upgradeLockHeld = func() bool { return upgrade.ReadLock(upgrade.LockFile).UpgradeRuns() }

// updateStart reports whether a start of version, of the state folder dir, is
// an update's: an upgrade, rollback or patch update runs (held), or the
// version that started last, as the progress file in dir says, is another one
// (or can't be told). The update waits for such a start with a health check,
// and counted only the first scrub in its pause.
func updateStart(dir, version string, held func() bool) bool {
	if held() {
		return true
	}
	last, err := startup.Read(dir)
	return err != nil || last.Version != version
}

// scrubAtStart removes the old plain text from st's file once, after the
// upgrade that encrypted it. The server serves whether or not that works: the
// values in use are encrypted.
//
// At an update's start (f.updateStart) the scrub is made only when that very
// start encrypted the database (st.EncryptedNow): the scrub of the upgrade to
// v0.20.0 is that upgrade's, and counted in its pause. One that an earlier
// start put off, was stopped in, or failed is left: the update's pause and its
// health check don't allow for it. The next ordinary start makes it;
// meanwhile the daily encryption.scrub_pending says so, and
// `sheerglassd scrub` does it by hand. While a scrub runs, its phase is reported, and the
// progress file is written again every few seconds (startup.Reporter), which
// is what a health check that waits reads.
//
// Copies of the database that were left in stateDir go at every start.
func scrubAtStart(ctx context.Context, f *stateFiles, st *store.Store, report func(phase string, done, total int64), logw io.Writer) {
	if ctx.Err() != nil {
		return
	}
	copies := func() error { return f.removeCopies(logw) }
	state, err := st.ScrubState(ctx)
	if err != nil {
		fmt.Fprintf(logw, "sheerglassd: ERROR: %v\n", err)
		return
	}
	if !state.Pending {
		if err := copies(); err != nil {
			fmt.Fprintf(logw, "sheerglassd: ERROR: copies of the state database may be left beside it: %v\n", err)
		}
		return
	}
	if state.DoneAt.IsZero() && f.updateStart && !st.EncryptedNow() {
		fmt.Fprintf(logw, "sheerglassd: the state database still holds plain text of before v0.20.0; this start is an update's, "+
			"so the next start that is not one removes it (or stop the server and run `sudo -u sheerglass sheerglassd scrub`)\n")
		if err := copies(); err != nil {
			fmt.Fprintf(logw, "sheerglassd: ERROR: copies of the state database may be left beside it: %v\n", err)
		}
		return
	}
	if state.DoneAt.IsZero() {
		report(startup.Scrubbing, 0, 0)
	}
	began := time.Now()
	const how = "stop sheerglassd and sheerglassd.socket and run `sudo -u sheerglass sheerglassd scrub`"
	switch err := st.Scrub(ctx, false, copies); {
	case err == nil:
		if took := time.Since(began); took > time.Second {
			fmt.Fprintf(logw, "sheerglassd: removed the plain text of before v0.20.0 from the database, in %s\n", took.Round(time.Second))
		}
	case ctx.Err() != nil: // told to stop
	case errors.As(err, new(*store.NoSpaceError)):
		fmt.Fprintf(logw, "sheerglassd: ERROR: the state database still holds plain text of before v0.20.0, and the server starts all the same: %v. "+
			"Once there is room, the next start removes it\n", err)
	case errors.Is(err, store.ErrCopiesLeft):
		fmt.Fprintf(logw, "sheerglassd: ERROR: the state database holds no plain text of before v0.20.0 any more, but old copies of it may: %v\n", err)
	case errors.Is(err, store.ErrScrubPutOff):
		fmt.Fprintf(logw, "sheerglassd: ERROR: the state database still holds plain text of before v0.20.0: %v; or %s\n", err, how)
	default:
		fmt.Fprintf(logw, "sheerglassd: ERROR: the plain text of before v0.20.0 could not be removed from the state database, and the server starts all the same: %v. "+
			"The next start tries again; or %s\n", err, how)
	}
}

// removeCopies removes old copies of the database from the state folder, and
// names in the log each that goes and each with such a name that stays.
func (f *stateFiles) removeCopies(logw io.Writer) error {
	if !f.locked {
		return errors.New("whether another server uses the folder can't be told, so none was looked for")
	}
	did, err := removeCopies(f.cfg.StateDir, time.Now())
	for _, name := range did.gone {
		fmt.Fprintf(logw, "sheerglassd: removed %s, a copy of the state database that a stopped backup or restore had left\n", filepath.Join(f.cfg.StateDir, name))
	}
	for _, d := range did.doubt {
		fmt.Fprintf(logw, "sheerglassd: WARNING: %s\n", d)
	}
	return err
}

// runScrub is `sheerglassd scrub`: what a start does by itself, for a database
// where it failed. Run it as the user sheerglassd runs as.
func runScrub(args []string, out io.Writer) (err error) {
	fs := flag.NewFlagSet("scrub", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("scrub: unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		return fmt.Errorf("scrub: %w", err)
	}
	// Before the database is opened: that alone makes files beside it.
	done, err := stateAccess(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("scrub: %w", err)
	}
	defer func() { err = errors.Join(err, done()) }() // after the lock and the database are closed
	release, err := lockState(cfg.StateDir)
	if errors.Is(err, errStateInUse) {
		return errors.New("scrub: the server is running: stop it and its socket first (sudo systemctl stop sheerglassd.socket sheerglassd); nothing was changed")
	}
	if err != nil {
		return fmt.Errorf("scrub: %w", err)
	}
	defer release()
	_, st, _, err := openState(*cfgPath)
	if err != nil {
		return fmt.Errorf("scrub: %w", err)
	}
	defer st.Close()
	ctx := context.Background()
	fi, err := os.Stat(filepath.Join(cfg.StateDir, stateDB))
	if err != nil {
		return fmt.Errorf("scrub: %w", err)
	}
	fmt.Fprintf(out, "Writing the state database anew (%d MB). Leave the server stopped until this is done, %s.\n", fi.Size()/1e6, scrubTime(fi.Size()))
	began := time.Now()
	if err := st.Scrub(ctx, true, func() error {
		did, err := removeCopies(cfg.StateDir, time.Now())
		for _, name := range did.gone {
			fmt.Fprintf(out, "Removed %s, a copy that a stopped backup or restore had left.\n", filepath.Join(cfg.StateDir, name))
		}
		for _, d := range did.doubt {
			fmt.Fprintf(out, "%s.\n", d)
		}
		return err
	}); errors.Is(err, store.ErrCopiesLeft) {
		return fmt.Errorf("the state database itself is clean, but not everything is: %w. Remove them as root, and run this again", err)
	} else if err != nil {
		return err
	}
	fmt.Fprintf(out, "Done in %s: the state database holds no plain text of before v0.20.0 any more, and its folder no copy that SheerGlass left. Start the server: sudo systemctl start sheerglassd.socket sheerglassd\n",
		time.Since(began).Round(time.Second))
	return nil
}

// scrubTime is about how long a scrub of size bytes takes: 25 MB/s is what a
// slow disk does.
func scrubTime(size int64) string {
	s := size / 25e6
	if s < 5 {
		return "a few seconds"
	}
	return fmt.Sprintf("up to about %s", (time.Duration(s) * time.Second).Round(5*time.Second))
}
