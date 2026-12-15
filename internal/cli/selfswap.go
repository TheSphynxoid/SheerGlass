package cli

import (
	"context"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// sheerglassPath is the main package of this tool, as its builds record it.
const sheerglassPath = "github.com/TheSphynxoid/sheerglass/cmd/sheerglass"

// asideSuffix ends the name that Windows keeps the replaced program under
// until the next start. No release file and no command has such a name.
const asideSuffix = "-self-update-old"

// asidePath is where the program prog is set aside: always the same name.
func asidePath(prog string) string {
	base, ext := splitExe(prog)
	return base + asideSuffix + ext
}

// besideAside is the program that aside was set aside for.
func besideAside(aside string) (prog string, ok bool) {
	base, ext := splitExe(aside)
	base, ok = strings.CutSuffix(base, asideSuffix)
	return base + ext, ok
}

func splitExe(path string) (base, ext string) {
	if n := len(path) - len(".exe"); n > 0 && strings.EqualFold(path[n:], ".exe") {
		return path[:n], path[n:]
	}
	return path, ""
}

// The tries of one step of the swap while another program holds a file, and
// the time between two: a virus scanner reads a new program first.
var selfSwapTries = 15

const selfSwapWait = 200 * time.Millisecond

// swapOps are the file operations of swapAside; tests make them fail.
type swapOps struct {
	link    func(from, to string) error // a second name; fails if to exists
	move    func(from, to string) error // fails if to exists
	replace func(from, to string) error // in one step, over what is there
	remove  func(string) error
	busy    func(error) bool // another program may let go of it soon
	wait    func()
}

// try runs step again while a file it needs is busy.
func (o swapOps) try(step func() error) error {
	for n := 1; ; n++ {
		err := step()
		if err == nil || n >= selfSwapTries || !o.busy(err) {
			return err
		}
		o.wait()
	}
}

// strandedError: the program is only under its set-aside name.
type strandedError struct {
	aside string
	err   error
}

func (e *strandedError) Error() string { return e.err.Error() }
func (e *strandedError) Unwrap() error { return e.err }

// swapAside puts next in the place of prog, which may be running: Windows
// neither writes to nor removes the file of a running program, but lets it be
// renamed. prog's file gets the second name aside, which must be free. Then
// next takes the name prog in one step, so that at every moment a whole
// program is there.
//
// Where a disk can't give a file two names (FAT, some network drives), prog
// is renamed to aside first, and next to prog after it. Between the two no
// program has its name, so nothing waits there: next must have shown before
// that nobody holds it, and a failure of the second rename is undone at
// once. A kill between the two leaves only aside, which puts itself back
// when it is started (tidySelf).
func swapAside(o swapOps, next, prog, aside string) error {
	if o.link(prog, aside) == nil {
		err := o.try(func() error { return o.replace(next, prog) })
		if err == nil {
			return nil
		}
		// prog was there all along. Free the name for the other way.
		if rerr := o.remove(aside); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			return err
		}
	}
	ready := next + ".ready"
	if err := o.try(func() error { return o.move(next, ready) }); err != nil {
		return err
	}
	if err := o.try(func() error { return o.move(prog, aside) }); err != nil {
		return err
	}
	err := o.move(ready, prog)
	if err == nil {
		return nil
	}
	if back := o.try(func() error { return o.move(aside, prog) }); back != nil {
		return &strandedError{aside, err}
	}
	return err
}

// isOwnProgram reports whether the file is a build of this tool, as the Go
// build information in it says.
func (c *CLI) isOwnProgram(path string) bool {
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		return false
	}
	bi, err := buildinfo.ReadFile(path)
	want := c.self.mainPath
	if want == "" {
		want = sheerglassPath
	}
	return err == nil && bi.Path == want
}

// tidySelf runs at each start on Windows: it removes the program that the
// last update set aside, or puts it back if it is the only one left. It says
// nothing, and touches no file but a sheerglass under that exact name.
func (c *CLI) tidySelf() {
	prog, err := c.program()
	if err != nil {
		return
	}
	if home, ok := besideAside(prog); ok {
		if _, err := os.Lstat(home); errors.Is(err, fs.ErrNotExist) && c.isOwnProgram(prog) {
			_ = realSwap.move(prog, home)
		}
		return
	}
	aside := asidePath(prog)
	if _, err := os.Lstat(aside); err != nil {
		return
	}
	// prog is there, or c.program would have failed: aside isn't the only one.
	if c.isOwnProgram(aside) {
		_ = os.Remove(aside) // refused while the old program runs: next time
	}
}

// program is this program's own file, with every link on the way resolved.
func (c *CLI) program() (string, error) {
	get := c.self.executable
	if get == nil {
		get = os.Executable
	}
	path, err := get()
	if err == nil {
		path, err = filepath.EvalSymlinks(path)
	}
	if err == nil {
		path, err = filepath.Abs(path)
	}
	if err != nil {
		return "", errors.New("can't find the file this sheerglass runs from")
	}
	return path, nil
}

// clearAside frees the set-aside name before an update. It returns why it
// could not, in words for the person.
func (c *CLI) clearAside(aside string) error {
	if _, err := os.Lstat(aside); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if !c.isOwnProgram(aside) {
		return errInTheWay(aside)
	}
	if err := os.Remove(aside); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("an older sheerglass is still running on this computer (%s). Close it, then try again", aside)
	}
	return nil
}

func errInTheWay(path string) error {
	return fmt.Errorf("%s is in the way, and it isn't sheerglass's. Move it or give it another name, then try again", path)
}

// The folder an update works in, next to the program: on the same disk, so
// that the finished file only needs a new name.
const (
	stageName  = ".sheerglass-update"
	stageLock  = "lock"
	stageFiles = "files"
	stageMark  = "sheerglass self-update\n" // what the lock file says: the folder is ours
)

var errUpdateRunning = errors.New("another sheerglass self-update is running. Wait until it ends, then try again")

// stage is a running update's folder. The operating system holds the lock on
// its lock file, and drops it when the process ends, however it ends.
type stage struct {
	dir, files string
	lock       *os.File
}

// openStage makes the folder, or takes over the one a killed update left.
func openStage(ctx context.Context, clk sleeper, folder string) (*stage, error) {
	dir := filepath.Join(folder, stageName)
	for n := 1; ; n++ {
		st, err := takeStage(dir)
		switch {
		case err == nil:
			return st, nil
		case errors.Is(err, errUpdateRunning), errors.Is(err, errForeignStage):
			if errors.Is(err, errForeignStage) {
				err = errInTheWay(dir)
			}
			return nil, err
		case n >= 10:
			return nil, err
		}
		// Another update was just removing the folder.
		if err := clk.Sleep(ctx, 50*time.Millisecond); err != nil {
			return nil, err
		}
	}
}

type sleeper interface {
	Sleep(context.Context, time.Duration) error
}

var errForeignStage = errors.New("not the folder of a self-update")

func takeStage(dir string) (*stage, error) {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() || !ownedByMe(fi) {
		return nil, errForeignStage
	}
	path := filepath.Join(dir, stageLock)
	// The mark is written before anything else is put in the folder, so
	// what holds more than an empty lock file without it is not ours.
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(es) > 0 {
		b, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) && slices.ContainsFunc(es, func(e fs.DirEntry) bool { return e.Name() == stageLock }) {
			return nil, err // just removed: look again
		}
		if ours := err == nil && (string(b) == stageMark || len(b) == 0 && len(es) == 1); !ours {
			return nil, errForeignStage
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*stage, error) {
		f.Close()
		return nil, err
	}
	if ok, err := tryLock(f); err != nil {
		return fail(fmt.Errorf("lock %s: %w", path, err))
	} else if !ok {
		return fail(errUpdateRunning)
	}
	// The lock counts only while the file is the one in the folder.
	mine, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if there, err := os.Stat(path); err != nil || !os.SameFile(mine, there) {
		return fail(errors.New("the working folder was removed meanwhile"))
	}
	if _, err := f.WriteAt([]byte(stageMark), 0); err != nil {
		return fail(err)
	}
	st := &stage{dir: dir, files: filepath.Join(dir, stageFiles), lock: f}
	err = os.RemoveAll(st.files) // a killed update's
	if err == nil {
		err = os.Mkdir(st.files, 0o700)
	}
	if err != nil {
		st.close()
		return nil, err
	}
	return st, nil
}

// close removes the folder and gives the lock back. What can't be removed is
// cleared by the next update.
func (st *stage) close() {
	if os.RemoveAll(st.files) != nil {
		st.lock.Close() // the lock file stays: it says that the folder is ours
		return
	}
	lock := filepath.Join(st.dir, stageLock)
	if runtime.GOOS == "windows" {
		// An open file can't be removed. If another update takes the lock
		// in between, its open file stays.
		st.lock.Close()
		_ = os.Remove(lock)
		_ = os.Remove(st.dir)
		return
	}
	_ = os.Remove(lock)
	_ = os.Remove(st.dir) // stays if another update already works in it
	st.lock.Close()
}
