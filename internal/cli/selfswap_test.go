package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// killed ends a swap at a step, as a kill or a power cut would.
type killed struct{}

var errDisk = errors.New("the disk says no")

// asideOps are the real file operations, with before called ahead of each:
// an error is that step's failure, a panic a kill.
func asideOps(before func(step string) error) swapOps {
	o := realSwap
	wrap := func(name string, f func(a, b string) error) func(a, b string) error {
		return func(a, b string) error {
			if err := before(name); err != nil {
				return err
			}
			return f(a, b)
		}
	}
	o.link, o.move, o.replace = wrap("link", o.link), wrap("move", o.move), wrap("replace", o.replace)
	o.busy = func(error) bool { return false }
	o.wait = func() {}
	o.oneStep = func(string) bool { return false }
	return o
}

// nextProg puts the new program next to the fixture's.
func (s *selfFixture) nextProg(t *testing.T) string {
	t.Helper()
	next := filepath.Join(s.folder, "next.exe")
	if err := os.WriteFile(next, selfprog(t, "v1.3.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	return next
}

// Whatever step of the Windows swap fails or is cut off, a working program
// is under its name. The one exception: the disk can't give a file two
// names, and a kill hits the moment between the two renames. Then starting
// the set-aside copy puts it back.
func TestSwapAsideFailsSafe(t *testing.T) {
	for _, tc := range []struct {
		name   string
		links  bool // the disk can give a file two names
		failAt int  // the step that fails or is killed (the refused link isn't one); 0: none
		kill   bool
		runs   string // "": only the set-aside copy is left
		failed bool
	}{
		{name: "links", links: true, runs: "v1.3.0"},
		{name: "links, killed before the first step", links: true, failAt: 1, kill: true, runs: "v1.2.0"},
		{name: "links, killed before the replace", links: true, failAt: 2, kill: true, runs: "v1.2.0"},
		{name: "links, the replace is refused", links: true, failAt: 2, runs: "v1.3.0"},
		{name: "no links", runs: "v1.3.0"},
		{name: "no links, the new file is held", failAt: 1, failed: true, runs: "v1.2.0"},
		{name: "no links, the first rename fails", failAt: 2, failed: true, runs: "v1.2.0"},
		{name: "no links, the second rename fails", failAt: 3, failed: true, runs: "v1.2.0"},
		{name: "no links, killed before the first rename", failAt: 2, kill: true, runs: "v1.2.0"},
		{name: "no links, killed between the renames", failAt: 3, kill: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSelf(t, "v1.2.0")
			next := s.nextProg(t)
			n := 0
			o := asideOps(func(step string) error {
				if step == "link" && !tc.links {
					return errors.ErrUnsupported
				}
				if n++; n != tc.failAt {
					return nil
				}
				if tc.kill {
					panic(killed{})
				}
				return errDisk
			})
			var err error
			func() {
				defer func() {
					if r := recover(); r != nil && r != (killed{}) {
						panic(r)
					}
				}()
				err = swapAside(o, next, s.prog, asidePath(s.prog))
			}()
			if (err != nil) != tc.failed {
				t.Errorf("err = %v", err)
			}
			if tc.runs != "" {
				if got := s.runs(t); got != tc.runs {
					t.Errorf("the program is %s, want %s", got, tc.runs)
				}
				return
			}
			if _, err := os.Lstat(s.prog); err == nil {
				t.Fatal("the test killed nothing")
			}
			s.cli.tidySelf() // it must not remove the only copy
			s.cli.self.executable = func() (string, error) { return asidePath(s.prog), nil }
			s.cli.tidySelf()
			if got := s.runs(t); got != "v1.2.0" {
				t.Errorf("the program is %s", got)
			}
		})
	}
}

// Where the disk can do it in one step, a refusal is the end of it: the two
// renames, with their moment without a program, are not tried.
func TestSwapAsideOnlyInOneStep(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	o := asideOps(func(step string) error {
		switch step {
		case "move":
			t.Error("renamed the program away")
		case "replace":
			return errDisk
		}
		return nil
	})
	o.oneStep = func(string) bool { return true }
	if err := swapAside(o, s.nextProg(t), s.prog, asidePath(s.prog)); !errors.Is(err, errDisk) || s.runs(t) != "v1.2.0" {
		t.Errorf("err = %v", err)
	}
	s.wantOnly(t, "next.exe")
}

// When even the way back fails, the error says where the program is.
func TestSwapAsideSaysWhereTheProgramIs(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	moves := 0
	o := asideOps(func(step string) error {
		if step == "link" {
			return errors.ErrUnsupported
		}
		if moves++; moves > 2 {
			return errDisk
		}
		return nil
	})
	var lost *strandedError
	if err := swapAside(o, s.nextProg(t), s.prog, asidePath(s.prog)); !errors.As(err, &lost) || lost.aside != asidePath(s.prog) {
		t.Errorf("err = %v", err)
	}
}

// While no program has its name, nothing waits: the failed rename is undone
// at once, however busy the file is.
func TestSwapAsideNeverWaitsWithoutAProgram(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	moves := 0
	o := asideOps(func(step string) error {
		if step == "link" {
			return errors.ErrUnsupported
		}
		if moves++; moves == 3 {
			return errDisk
		}
		return nil
	})
	o.busy = func(error) bool { return true }
	o.wait = func() {
		if _, err := os.Lstat(s.prog); err != nil {
			t.Error("waited while no program was there")
		}
	}
	if err := swapAside(o, s.nextProg(t), s.prog, asidePath(s.prog)); !errors.Is(err, errDisk) || s.runs(t) != "v1.2.0" {
		t.Errorf("err = %v", err)
	}
}

// A file that a virus scanner holds for a moment is tried again, and not
// for ever.
func TestSwapAsideTriesAgain(t *testing.T) {
	for fails, want := range map[int]string{3: "v1.3.0", 1 << 30: "v1.2.0"} {
		s := newSelf(t, "v1.2.0")
		waits := 0
		o := asideOps(func(step string) error {
			if step != "link" && fails > 0 {
				fails--
				return errDisk
			}
			return nil
		})
		o.busy = func(err error) bool { return errors.Is(err, errDisk) }
		o.wait = func() { waits++ }
		err := swapAside(o, s.nextProg(t), s.prog, asidePath(s.prog))
		if got := s.runs(t); got != want || (err == nil) != (want == "v1.3.0") || waits == 0 {
			t.Errorf("after %d waits: %v; the program is %s, want %s", waits, err, got, want)
		}
	}
}

// On macOS a folder may carry a list of other people's rights. Most don't,
// and their owners can update whatever one of the two tools does.
func TestDropAccessList(t *testing.T) {
	const plain, list = "drwx------  2 me staff 64 Dec 16 09:00 .\n", "drwx------+ 2 me staff 64 Dec 16 09:00 .\n 0: group:everyone inherited allow write\n"
	for _, tc := range []struct {
		name          string
		ls            string // "": it can't be run
		chmod, failed bool   // chmod works; the folder is refused
	}{
		{"no list", plain, true, false},
		{"no list, no chmod", plain, false, false},
		{"a list", list, true, false},
		{"a list, no chmod", list, false, true},
		{"no ls", "", true, false},
		{"neither", "", false, true},
	} {
		removed := false
		err := dropAccessList(func(name string, args ...string) (string, error) {
			switch name {
			case "/bin/ls":
				if tc.ls != "" {
					return tc.ls, nil
				}
			case "/bin/chmod":
				if tc.chmod {
					removed = true
					return "", nil
				}
			}
			return "", os.ErrNotExist
		})
		if (err != nil) != tc.failed || tc.ls != plain && !tc.failed && !removed {
			t.Errorf("%s: %v, removed %v", tc.name, err, removed)
		}
	}
}

// Only a sheerglass under the exact name is ever removed.
func TestTidySelfRemovesOnlyItsOwn(t *testing.T) {
	for _, tc := range []struct {
		name   string
		suffix string
		file   []byte
		other  bool // the tool is another program than the file
		gone   bool
	}{
		{name: "the old program", file: selfprog(t, "v1.1.0"), gone: true},
		{name: "somebody's file", file: []byte("mine")},
		{name: "another Go program", file: selfprog(t, "v1.1.0"), other: true},
		{name: "another name", suffix: ".bak", file: selfprog(t, "v1.1.0")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSelf(t, "v1.2.0")
			if tc.other {
				s.cli.self.mainPath = "example.net/other"
			}
			path := asidePath(s.prog) + tc.suffix
			if err := os.WriteFile(path, tc.file, 0o644); err != nil {
				t.Fatal(err)
			}
			s.cli.tidySelf()
			if _, err := os.Lstat(path); (err != nil) != tc.gone {
				t.Errorf("stat: %v, want gone %v", err, tc.gone)
			}
			if s.stdout.Len()+s.stderr.Len() != 0 {
				t.Errorf("said %s%s", s.stdout, s.stderr)
			}
		})
	}
}

// A start of sheerglass during an update leaves the set-aside file alone:
// without it, Windows refuses to replace the program in one step.
func TestTidySelfWaitsForTheUpdate(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	aside := asidePath(s.prog)
	if err := os.WriteFile(aside, selfprog(t, "v1.1.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := openStage(t.Context(), clock.Real, s.folder)
	if err != nil {
		t.Fatal(err)
	}
	s.cli.tidySelf()
	if _, err := os.Lstat(aside); err != nil {
		t.Error("removed while an update runs")
	}
	// The set-aside one, started between the two renames, stays too.
	moved := s.prog + ".moved"
	if err := os.Rename(s.prog, moved); err != nil {
		t.Fatal(err)
	}
	s.cli.self.executable = func() (string, error) { return aside, nil }
	s.cli.tidySelf()
	if _, err := os.Lstat(aside); err != nil {
		t.Error("took its name back while an update runs")
	}
	if err := os.Rename(moved, s.prog); err != nil {
		t.Fatal(err)
	}
	s.cli.self.executable = func() (string, error) { return s.prog, nil }
	st.close()
	s.cli.tidySelf()
	if _, err := os.Lstat(aside); err == nil {
		t.Error("still there after the update")
	}
	s.wantOnly(t)
}

// If something removes the second name between the two steps, it is given
// again, and the program never loses its own.
func TestSwapAsideGivesTheNameAgain(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	aside := asidePath(s.prog)
	replaces := 0
	o := asideOps(func(step string) error {
		switch step {
		case "move":
			t.Error("the two renames on a disk that can do it in one step")
		case "replace":
			if replaces++; replaces < 3 {
				if err := os.Remove(aside); err != nil {
					t.Errorf("try %d: no second name: %v", replaces, err)
				}
				return errDisk
			}
		}
		return nil
	})
	o.busy = func(err error) bool { return errors.Is(err, errDisk) }
	if err := swapAside(o, s.nextProg(t), s.prog, aside); err != nil || s.runs(t) != "v1.3.0" {
		t.Errorf("err = %v; the program is %s", err, s.runs(t))
	}
	if _, err := os.Lstat(aside); err != nil {
		t.Errorf("the old program is gone: %v", err)
	}
}
