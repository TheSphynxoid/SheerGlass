package upgrade

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Rehearsal is what trying the new release's migrations on a copy told.
type Rehearsal struct {
	Pause    time.Duration // about how long the control plane will be away
	DBBytes  int64         // the database with its WAL
	InMemory bool          // the copy was in memory, not on a disk
}

// prepareDB looks at everything about the database that could stop the upgrade
// later, and makes the working folder. Nothing on the box has changed, and
// nothing is stopped, when it refuses.
func (u *Upgrader) prepareDB(ctx context.Context) error {
	if err := u.refuseUnfinishedRotation(); err != nil {
		return err
	}
	var err error
	if u.master, err = LoadMasterKey(u.Paths.MasterKey); err != nil {
		return fmt.Errorf("refused: without the master key the database's backup can't be encrypted: %w; nothing was changed", err)
	}
	if err := regularFile(u.Paths.StateDB); err != nil {
		return fmt.Errorf("refused: %w; nothing was changed", err)
	}
	size, err := store.DatabaseSize(u.Paths.StateDB)
	if err != nil {
		return fmt.Errorf("refused: %w; nothing was changed", err)
	}
	// The folder comes before anything opens the database: SQLite asks only
	// once where its temporary files go. So whether there will be a rehearsal,
	// which needs more room, isn't known yet.
	need, reserve := store.SpaceFor(store.SpaceToEncrypt, size)
	small := u.openWork(size+need, reserve)
	var full *store.NoSpaceError
	if errors.As(small, &full) {
		if err := u.openWork(2*size, 0); err != nil {
			return u.noSpace(err)
		}
	} else if small != nil {
		return fmt.Errorf("refused: the working folder: %w; nothing was changed", small)
	}
	if err := u.schemaGuard(ctx); err != nil {
		return err
	}
	if err := safefile.PlainFile(u.Paths.StateDB); err != nil {
		return fmt.Errorf("refused: the database: %w; nothing was changed", err)
	}
	if err := store.CheckKey(ctx, u.Paths.StateDB, u.DBOptions(u.master)); errors.Is(err, store.ErrWrongMasterKey) {
		return fmt.Errorf("refused: %s is not the key of the database %s, so the new release could not read it. "+
			"Nothing was changed; put the right master key there and upgrade again", u.Paths.MasterKey, u.Paths.StateDB)
	} else if err != nil {
		return fmt.Errorf("refused: %w; nothing was changed", err)
	}
	have, err := store.SchemaVersion(ctx, u.Paths.StateDB)
	if err != nil {
		return err
	}
	latest, err := store.LatestMigration()
	if err != nil {
		return err
	}
	u.migrates = have < latest
	if err := u.checkSpace(size, u.migrates && !store.Encrypted(have)); err != nil {
		return u.noSpace(err)
	}
	if !u.migrates {
		return nil
	}
	if small != nil {
		return u.noSpace(small)
	}
	if u.rehearsal, err = u.rehearse(ctx); err != nil {
		return err
	}
	u.step("rehearsed")
	u.say("The control plane (its API, web UI and CLI) will pause for about %s, its restart included. Apps keep running and serving.", seconds(u.rehearsal.Pause))
	return nil
}

// noSpace is err, a lack of space, as the refusal of an upgrade.
func (u *Upgrader) noSpace(err error) error {
	return fmt.Errorf("refused: %w. Nothing was changed. Free some space there (older upgrade backups are in %s) and upgrade again", err, u.Paths.Backups)
}

func seconds(d time.Duration) string {
	return fmt.Sprintf("%d s", max(1, int64((d+time.Second-1)/time.Second)))
}

// checkSpace wants the space for everything the upgrade writes: the migration
// beside the database, and the backup in its folder. On one disk both must fit
// at once. The server asks for its part again when it starts.
func (u *Upgrader) checkSpace(size int64, encrypts bool) error {
	backup := size
	for _, name := range []string{ServerBin, AgentBin} {
		if fi, err := os.Stat(filepath.Join(u.Paths.Bin, name)); err == nil {
			backup += 2 * fi.Size() // the old one in the backup, the new one in its release folder
		}
	}
	if !u.workInMemory {
		backup += size // the plain copy that the encrypted one is made of
	}
	state := filepath.Dir(u.Paths.StateDB)
	var need, reserve int64
	if encrypts {
		need, reserve = store.SpaceFor(store.SpaceToEncrypt, size)
	}
	one := u.sameDisk(state, u.Paths.Backups)
	if one {
		need += backup
	}
	if free, ok := u.diskFree(state); ok && free < need+reserve {
		return &store.NoSpaceError{Dir: state, Need: need, Reserve: reserve, Free: free}
	}
	if free, ok := u.diskFree(u.Paths.Backups); ok && !one && free < backup {
		return &store.NoSpaceError{Dir: u.Paths.Backups, Need: backup, Free: free}
	}
	return nil
}

// rehearse does on a copy of the database what the new server will do to the
// real one, and tells from it how long that takes. It gives up as soon as it
// has taken too long.
func (u *Upgrader) rehearse(ctx context.Context) (Rehearsal, error) {
	r := Rehearsal{InMemory: u.workInMemory}
	var err error
	if r.DBBytes, err = store.DatabaseSize(u.Paths.StateDB); err != nil {
		return r, err
	}
	u.logf("trying the new release's database migration on a copy")
	dir := filepath.Join(u.work, "rehearsal")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return r, fmt.Errorf("refused: the rehearsal: %w; nothing was changed", err)
	}
	defer safefile.EraseAll(dir) // overwritten first: it may be on the disk
	mctx, done := u.watchMemory(ctx)
	took, err := u.tryMigration(mctx, filepath.Join(dir, plainDB))
	if err = done(err); ctx.Err() != nil {
		return r, fmt.Errorf("stopped; nothing was changed: %w", ctx.Err())
	}
	if errors.Is(err, errTooSlow) {
		return r, u.tooLong("more than", pauseOf(2*took))
	}
	if err != nil {
		return r, fmt.Errorf("refused: the new release can't bring a copy of the database up to date: %w. Nothing was changed, and the running release goes on", err)
	}
	perSecond, err := u.writeSpeed(filepath.Dir(u.Paths.StateDB), r.DBBytes)
	if err != nil {
		return r, fmt.Errorf("refused: writing to the database's disk: %w; nothing was changed", err)
	}
	r.Pause = pauseOf(2*took + time.Duration(3*float64(r.DBBytes)/perSecond*float64(time.Second)))
	if r.Pause > u.Opts.MaxPause {
		return r, u.tooLong("about", r.Pause)
	}
	return r, nil
}

// restartPause is what a restart of the control plane takes beyond its work on
// the database: the old server stops, the new one starts, checks its keys and
// its audit log, and answers. Measured with real binaries at 5 to 10 s
// (Task 23), on a box with a small database.
const restartPause = 5 * time.Second

// pauseOf is the control plane's whole pause for work, the rehearsed migration
// and rewrite: on the live database, beside a server that stops and one that
// starts, they took about twice what the rehearsal on a copy did (Task 23).
func pauseOf(work time.Duration) time.Duration { return restartPause + 2*work }

// tooLong is the refusal of a pause over the limit.
func (u *Upgrader) tooLong(about string, d time.Duration) error {
	allow := int64((d*3/2 + time.Minute - 1) / time.Minute)
	return fmt.Errorf("refused: the control plane would pause for %s %s while its database is brought up to date, and at most %s is allowed. "+
		"Nothing was changed. Apps keep running during the pause; to allow it: sheerglass upgrade --ssh <user@host> --max-pause %dm",
		about, seconds(d), seconds(u.Opts.MaxPause), max(allow, 3))
}

var errTooSlow = errors.New("the migration takes too long")

// tryMigration copies the database to path and does there what a start does. It
// returns how long that took, without the copying.
func (u *Upgrader) tryMigration(ctx context.Context, path string) (time.Duration, error) {
	if err := u.snapshot(ctx, path); err != nil {
		return 0, err
	}
	u.step("rehearsal copied")
	began := u.Now()
	tctx, cancel := context.WithTimeoutCause(ctx, u.Opts.MaxPause/2, errTooSlow)
	defer cancel()
	result := func(err error) (time.Duration, error) {
		if err != nil && errors.Is(context.Cause(tctx), errTooSlow) {
			err = errTooSlow
		}
		return u.Now().Sub(began), err
	}
	st, err := store.OpenContext(tctx, path, u.DBOptions(u.master))
	if err != nil {
		return result(err)
	}
	defer st.Close()
	return result(st.Scrub(tctx, false, nil))
}

// snapshot writes a consistent copy of the live database to path.
func (u *Upgrader) snapshot(ctx context.Context, path string) error {
	if err := regularFile(u.Paths.StateDB); err != nil {
		return err
	}
	err := store.Snapshot(ctx, u.Paths.StateDB, path)
	// A read-only open as root can create a root-owned -shm file.
	if cerr := chownLike(u.Paths.StateDB, u.Paths.StateDB+"-wal", u.Paths.StateDB+"-shm"); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("copy the database: %w", err)
	}
	return nil
}

// writeSpeed measures how many bytes a second dir's disk takes, with size
// bytes, but 4 MB at least and 64 MB at most.
func writeSpeed(dir string, size int64) (perSecond float64, err error) {
	f, err := os.CreateTemp(dir, ".sheerglass-speed-")
	if err != nil {
		return 0, err
	}
	// Away at once, so that nothing stays if this is killed. Windows (in
	// tests) does it only once the file is closed.
	gone := os.Remove(f.Name()) == nil
	defer func() {
		f.Close()
		if !gone {
			os.Remove(f.Name())
		}
	}()
	buf := make([]byte, 1<<20)
	if _, err := rand.Read(buf); err != nil {
		return 0, err
	}
	n := min(max(size>>20, 4), 64)
	began := time.Now()
	for range n {
		if _, err := f.Write(buf); err != nil {
			return 0, err
		}
	}
	if err := f.Sync(); err != nil {
		return 0, err
	}
	return float64(n<<20) / max(time.Since(began).Seconds(), 1e-6), nil
}

// ScrubPause is about how long the control plane pauses while the database of
// dbBytes, in the folder dir, is written anew by `sheerglassd scrub`, its
// restart included: measured as the upgrade measures it, from how fast dir's
// disk takes what is written (VACUUM writes the database and its WAL), with
// the same margin. Apps don't pause.
func ScrubPause(dir string, dbBytes int64) (time.Duration, error) {
	perSecond, err := writeSpeed(dir, dbBytes)
	if err != nil {
		return 0, err
	}
	return pauseOf(time.Duration(3 * float64(dbBytes) / perSecond * float64(time.Second))), nil
}
