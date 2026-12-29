package upgrade

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The plain copy of the database that a rehearsal works on, and the one that
// the encrypted backup is made of, are in a folder of their own, with SQLite's
// temporary files. It is in memory (a ramfs, which is never swapped out) when
// there is enough of it, so that no disk block ever holds them. Both names are
// fixed, and every upgrade and rollback first removes what a killed one left.
const diskWorkDir = ".sheerglass-work" // in Paths.Backups

// workAsideRe is the name of a working folder that could not be removed, set
// aside so that it keeps no upgrade from making its own (openWork); the next
// run removes it (clean).
var workAsideRe = regexp.MustCompile(`^\.sheerglass-work\.aside-\d{8}T\d{6}Z$`)

// newBackupRe is the name of a backup that isn't whole yet.
var newBackupRe = regexp.MustCompile(`^\.new-\d{8}T\d{6}Z(-\d{4})?$`)

// memoryKept is the memory that stays for everything else on the box, beyond
// what SpaceFor keeps free of a disk.
const memoryKept = 256 << 20

// openWork makes the working folder for need bytes. With a reserve, as much
// must stay free beside them for the others on the box.
func (u *Upgrader) openWork(need, reserve int64) (err error) {
	if u.Paths.WorkMount != "" {
		if free, ok := u.memFree(); ok && free >= need+reserve+memoryKept {
			if err = mountRAM(u.Paths.WorkMount); err == nil {
				u.work, u.workInMemory = u.Paths.WorkMount, true
				return u.useWork()
			}
			u.logf("warning: no working folder in memory: %v", err)
		}
	}
	if err := os.MkdirAll(u.Paths.Backups, 0o700); err != nil {
		return err
	}
	if free, ok := u.diskFree(u.Paths.Backups); ok && free < need+reserve {
		return &store.NoSpaceError{Dir: u.Paths.Backups, Need: need, Reserve: reserve, Free: free}
	}
	dir := filepath.Join(u.Paths.Backups, diskWorkDir)
	if err := os.Mkdir(dir, 0o700); errors.Is(err, os.ErrExist) {
		// What a run left that clean could not remove: it keeps no upgrade
		// from going on. Removed now, or set aside for the next run.
		if err := u.clearLeftWork(dir); err != nil {
			return err
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	u.work, u.workInMemory = dir, false
	u.logf("not enough free memory for a copy of the database: its plain copy, and SQLite's temporary files, are written to the disk in %s. "+
		"They are overwritten with zeros and removed when the upgrade ends, and by the next run of sheerglassd as root if it is killed; "+
		"on an SSD or a copy-on-write file system the old blocks may stay all the same", dir)
	return u.useWork()
}

func (u *Upgrader) useWork() error {
	if u.SetTempDir == nil || u.keepTempDir {
		return nil
	}
	if err := u.SetTempDir(u.work); err != nil {
		return errors.Join(err, u.closeWork())
	}
	return nil
}

// clearLeftWork removes dir, a working folder left there, or sets it aside
// under a name the next run's clean removes, with a warning either way.
func (u *Upgrader) clearLeftWork(dir string) error {
	err := safefile.EraseAll(dir)
	if _, serr := os.Lstat(dir); errors.Is(serr, os.ErrNotExist) {
		if err != nil {
			u.logf("warning: removed %s, which an earlier run left: %v", dir, err)
		}
		return nil
	}
	aside := dir + ".aside-" + u.Now().UTC().Format("20060102T150405Z")
	if rerr := os.Rename(dir, aside); rerr != nil {
		return fmt.Errorf("%s, which an earlier run left, can be neither removed (%v) nor set aside: %w", dir, err, rerr)
	}
	u.logf("warning: %s, which an earlier run left, could not be removed (%v): it is set aside as %s, and the next upgrade removes it", dir, err, aside)
	return nil
}

// leaveWork is closeWork for this run's folder; it may be called again. With
// m, what could not be overwritten or removed is a warning of the upgrade's
// (its status says it), else a line of its log.
func (u *Upgrader) leaveWork(m *manifest) {
	u.closeWatch()
	if u.work == "" {
		return
	}
	if err := u.closeWork(); err != nil {
		msg := fmt.Sprintf("removing the working folder, which held a plain copy of the database: %v", err)
		if errors.Is(err, safefile.ErrNotOverwritten) {
			msg = fmt.Sprintf("the working folder's plain copy of the database was removed without all of it being overwritten first, "+
				"so its blocks may still hold it until the disk reuses them: %v", err)
		}
		if m != nil {
			u.warn(m, msg)
		} else {
			u.logf("warning: %s", msg)
		}
	}
}

// closeWork removes the working folder, of this run or of one that was killed.
func (u *Upgrader) closeWork() error {
	u.work = ""
	var errs []error
	if u.Paths.WorkMount != "" {
		errs = append(errs, unmountRAM(u.Paths.WorkMount))
	}
	// Overwritten, not only unlinked: it holds a plain copy of the database.
	return errors.Join(append(errs, safefile.EraseAll(filepath.Join(u.Paths.Backups, diskWorkDir)))...)
}

// watchMemory is ctx that ends when the box runs out of memory while the
// working folder takes it. done ends the watch, and returns err or what
// happened.
func (u *Upgrader) watchMemory(ctx context.Context) (_ context.Context, done func(error) error) {
	if !u.workInMemory {
		return ctx, func(err error) error { return err }
	}
	ctx, cancel := context.WithCancelCause(ctx)
	low := errors.New("the free memory ran low")
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if free, ok := u.memFree(); ok && free < memoryKept/2 {
					cancel(low)
					return
				}
			}
		}
	}()
	return ctx, func(err error) error {
		cause := context.Cause(ctx)
		cancel(nil)
		<-ended
		if err != nil && errors.Is(cause, low) {
			return low
		}
		return err
	}
}

// clean removes what an upgrade or a rollback that was killed left: its working
// folder, its unfinished backup, and a copy beside the database. The caller
// holds the upgrade lock, so nobody is using them.
func (u *Upgrader) clean() error {
	errs := []error{u.closeWork()}
	ents, err := os.ReadDir(u.Paths.Backups)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	for _, e := range ents {
		if e.IsDir() && (newBackupRe.MatchString(e.Name()) || workAsideRe.MatchString(e.Name())) {
			errs = append(errs, safefile.EraseAll(filepath.Join(u.Paths.Backups, e.Name())))
		}
		if e.IsDir() && backupDirRe.MatchString(e.Name()) {
			errs = append(errs, removeNext(filepath.Join(u.Paths.Backups, e.Name())))
		}
	}
	if u.Paths.StateDB != "" {
		errs = append(errs, u.cleanState())
	}
	return errors.Join(errs...)
}

// cleanState removes a killed rollback's copies from the state folder, which is
// the server's user's: no link is followed.
func (u *Upgrader) cleanState() error {
	dir, db := filepath.Split(u.Paths.StateDB)
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil // a node without a server
	} else if err != nil {
		return err
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	errs := []error{err}
	for _, name := range names {
		if form, _ := IsRestoreCopy(name, db, u.Now()); !form {
			continue
		}
		p := filepath.Join(dir, name)
		fi, err := root.Lstat(name)
		if err != nil {
			continue
		}
		if _, ours := IsRestoreCopy(name, db, fi.ModTime()); !ours || !fi.Mode().IsRegular() {
			u.logf("warning: %s", LeftAlone(p, WhyNotOurs))
			continue
		}
		if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
			continue
		}
		u.logf("removed %s, a copy of the database that a stopped rollback had left", p)
	}
	return errors.Join(errs...)
}

// RemoveLeftoverWork removes the working folder that a killed upgrade or
// rollback left, with the plain copy of the database that it may hold, unless
// an upgrade holds lockFile now. Every sheerglassd that runs as root does it,
// so that the copy doesn't stay when nobody upgrades again. It returns what it
// removed.
func RemoveLeftoverWork(lockFile, backups, mount string) (removed []string, err error) {
	release, err := TryLock(lockFile)
	if errors.Is(err, ErrLocked) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer release()
	left := []string{filepath.Join(backups, diskWorkDir)}
	if ents, err := os.ReadDir(backups); err == nil {
		for _, e := range ents {
			if e.IsDir() && workAsideRe.MatchString(e.Name()) {
				left = append(left, filepath.Join(backups, e.Name()))
			}
		}
	}
	for _, disk := range left {
		if !fileExists(disk) {
			continue
		}
		// Removed even when not all of it could be overwritten first.
		err := safefile.EraseAll(disk)
		if fileExists(disk) {
			return removed, err
		}
		removed = append(removed, disk)
	}
	if _, err := os.Lstat(mount); err == nil {
		if err := unmountRAM(mount); err != nil {
			return removed, err
		}
		removed = append(removed, mount)
	}
	return removed, nil
}

// removeNext removes from a backup the copy of its database that freshenDB, or
// the encryption of an older backup, was writing when it was killed: the backup
// has its own one whole.
func removeNext(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range ents {
		if n := e.Name(); strings.HasPrefix(n, "."+encryptedDB+".next") || strings.HasPrefix(n, ".."+encryptedDB+".next") ||
			strings.HasPrefix(n, "."+encryptedDB+".new-") {
			errs = append(errs, os.Remove(filepath.Join(dir, e.Name())))
		}
	}
	return errors.Join(errs...)
}
