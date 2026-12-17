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
	// oneStep: prog's disk replaces a running program in one step once its
	// file has a second name. Then nothing else is tried.
	oneStep func(prog string) bool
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
// Where a disk can't do that (FAT, some network drives, an old Windows), prog
// is renamed to aside first, and next to prog after it. Between the two no
// program has its name, so nothing waits there: next must have shown before
// that nobody holds it, and a failure of the second rename is undone at
// once. A kill between the two leaves only aside, which puts itself back
// when it is started (tidySelf).
func swapAside(o swapOps, next, prog, aside string) error {
	if o.link(prog, aside) == nil {
		again := false
		err := o.try(func() error {
			if again { // something may have removed the second name meanwhile
				if err := o.link(prog, aside); err != nil && !errors.Is(err, fs.ErrExist) {
					return err
				}
			}
			again = true
			return o.replace(next, prog)
		})
		if err == nil {
			return nil
		}
		// prog was there all along. Free the second name.
		if rerr := o.remove(aside); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) || o.oneStep(prog) {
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
// nothing, and touches no file but a sheerglass under that exact name. It
// holds the lock of an update meanwhile, and does nothing while an update
// has it: that one still needs the file.
func (c *CLI) tidySelf() {
	prog, err := c.program()
	if err != nil {
		return
	}
	aside := asidePath(prog)
	home, isAside := besideAside(prog)
	if isAside {
		if _, err := os.Lstat(home); !errors.Is(err, fs.ErrNotExist) {
			return
		}
	} else if _, err := os.Lstat(aside); err != nil {
		return // nearly every start ends here
	}
	st, err := takeStage(filepath.Join(filepath.Dir(prog), stageName))
	if err != nil {
		return
	}
	defer st.close()
	switch {
	case isAside:
		if c.isOwnProgram(prog) {
			_ = realSwap.move(prog, home) // fails if home is back
		}
	// prog is there, or c.program would have failed: aside isn't the only one.
	case c.isOwnProgram(aside):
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

// obstacle is why an update can't go ahead: a reason for --json and a text.
type obstacle struct{ reason, text string }

func (o *obstacle) Error() string { return o.text }

// asideObstacle tells why the set-aside name can't be freed, nil if it can.
// It changes nothing.
func (c *CLI) asideObstacle(aside string) *obstacle {
	if _, err := os.Lstat(aside); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	switch {
	case !c.isOwnProgram(aside):
		return inTheWay(aside)
	case isRunning(aside):
		return &obstacle{"still_running", fmt.Sprintf("an older sheerglass is still running on this computer (%s). Close it, then try again", aside)}
	case mayRemove(aside) != nil:
		return &obstacle{"no_permission", fmt.Sprintf("the last update left %s, and you have no right to remove it. Have it removed, then try again", aside)}
	}
	return nil
}

// clearAside frees the set-aside name before an update.
func (c *CLI) clearAside(aside string) error {
	if _, err := os.Lstat(aside); err == nil && !c.isOwnProgram(aside) {
		return inTheWay(aside)
	}
	if err := os.Remove(aside); err != nil && !errors.Is(err, fs.ErrNotExist) {
		if o := c.asideObstacle(aside); o != nil {
			return o
		}
		return fmt.Errorf("the program that the last update set aside can't be removed: %w", err)
	}
	return nil
}

func inTheWay(path string) *obstacle {
	return &obstacle{"in_the_way", path + " is in the way, and it isn't sheerglass's. Move it or give it another name, then try again"}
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
		var o *obstacle
		if err == nil || errors.As(err, &o) || n >= 10 {
			return st, err
		}
		// Another update was just removing the folder, or a start of
		// sheerglass has the lock for a moment (tidySelf).
		if err := clk.Sleep(ctx, 50*time.Millisecond); err != nil {
			return nil, err
		}
	}
}

type sleeper interface {
	Sleep(context.Context, time.Duration) error
}

// lookStage checks the folder that is there: an *obstacle if it is not the
// folder of an update of this user, with rights for this user only. Somebody
// else could have made it, to change the new program after it was checked.
// It changes nothing.
func lookStage(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return inTheWay(dir)
	}
	if mine, err := stageIsMine(dir, fi); err != nil {
		return err
	} else if !mine {
		return &obstacle{"in_the_way", dir + " is in the way: it belongs to another user, others may write to it, or an update with other rights " +
			"(sudo, as administrator) was cut off. If no update is running, remove that folder, then try again"}
	}
	// The mark is written before anything else is put in the folder, so
	// what holds more than an empty lock file without it is not ours.
	es, err := os.ReadDir(dir)
	if err != nil || len(es) == 0 {
		return err
	}
	b, err := os.ReadFile(filepath.Join(dir, stageLock))
	if errors.Is(err, fs.ErrNotExist) && slices.ContainsFunc(es, func(e fs.DirEntry) bool { return e.Name() == stageLock }) {
		return err // just removed: look again
	}
	if ours := err == nil && (string(b) == stageMark || len(b) == 0 && len(es) == 1); !ours {
		return inTheWay(dir)
	}
	return nil
}

// dropAccessList removes macOS's list of other people's rights from the
// folder that run works in. Nearly no folder has one, and then nothing has to
// work but one of the two tools. A list that can't be removed is an error.
func dropAccessList(run func(name string, args ...string) (string, error)) error {
	// -e adds a line for each entry of the list to the folder's own line.
	if out, err := run("/bin/ls", "-lde", "."); err == nil && strings.Count(strings.TrimSpace(out), "\n") == 0 && strings.TrimSpace(out) != "" {
		return nil
	}
	if _, err := run("/bin/chmod", "-N", "."); err != nil {
		return fmt.Errorf("other people may have rights on the new file, and /bin/chmod can't take them away: %w", err)
	}
	return nil
}

func takeStage(dir string) (*stage, error) {
	if err := makePrivate(dir); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	if err := lookStage(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, stageLock)
	if err := closeToOthers(dir); err != nil {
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
