package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// readOnly takes the right to write in folder away until the test ends.
func readOnly(t *testing.T, folder string) {
	t.Helper()
	who, err := exec.Command("whoami").Output()
	if err != nil {
		t.Fatal(err)
	}
	user := strings.TrimSpace(string(who))
	icacls := func(args ...string) {
		if out, err := exec.Command("icacls", append([]string{folder}, args...)...).CombinedOutput(); err != nil {
			t.Errorf("icacls %v: %v %s", args, err, out)
		}
	}
	t.Cleanup(func() { icacls("/remove:d", user) })
	icacls("/deny", user+":(WD,AD,DC)")
}

// Somebody's file under the set-aside name stops the update.
func TestSelfUpdateLeavesAForeignSetAsideFile(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	aside := asidePath(s.prog)
	if err := os.WriteFile(aside, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := s.run("self-update", "--yes"); code == 0 || !strings.Contains(s.stderr.String(), aside) || !strings.Contains(s.stderr.String(), "in the way") {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
	if b, err := os.ReadFile(aside); err != nil || string(b) != "mine" {
		t.Errorf("the file is %q, %v", b, err)
	}
	if got := s.runs(t); got != "v1.2.0" {
		t.Errorf("the program is %s", got)
	}
}

// A scanner that keeps the program open all along: the update gives up and
// nothing changes.
func TestSelfUpdateWhileAFileIsHeld(t *testing.T) {
	defer func(n int) { selfSwapTries = n }(selfSwapTries)
	selfSwapTries = 2
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	f, err := os.Open(s.prog) // nobody may delete or rename it meanwhile
	if err != nil {
		t.Fatal(err)
	}
	if code := s.run("self-update", "--yes"); code == 0 || !strings.Contains(s.stderr.String(), "Nothing was changed") {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
	f.Close()
	if got := s.runs(t); got != "v1.2.0" {
		t.Errorf("the program is %s", got)
	}
	if code := s.run("self-update", "--yes"); code != 0 {
		t.Errorf("once it is free: exit %d: %s", code, s.stderr)
	}
}

// rights is the list of rights on a file or folder, in Windows's own text.
func rights(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	_, aces, _ := strings.Cut(sd.String(), "(")
	return "(" + aces
}

func grant(t *testing.T, path, who string) {
	t.Helper()
	if out, err := exec.Command("icacls", path, "/grant", who).CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
}

// Somebody who may make files in the program's folder could make the working
// folder first, with rights for themselves, and change the download after it
// was checked. Such a folder is not used.
func TestSelfUpdateRefusesAPlantedFolder(t *testing.T) {
	for name, mkdir := range map[string]func(string) error{
		"made in the usual way": func(p string) error { return os.Mkdir(p, 0o700) },
		"made as ours":          makePrivate,
	} {
		t.Run(name, func(t *testing.T) {
			s := newSelf(t, "v1.2.0")
			s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
			dir := filepath.Join(s.folder, stageName)
			if err := mkdir(dir); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, stageLock), []byte(stageMark), 0o600); err != nil {
				t.Fatal(err)
			}
			grant(t, dir, "*S-1-1-0:(OI)(CI)F") // everyone
			if code := s.run("self-update", "--yes"); code == 0 || !strings.Contains(s.stderr.String(), dir) {
				t.Errorf("exit %d: %s", code, s.stderr)
			}
			if got := s.runs(t); got != "v1.2.0" {
				t.Errorf("the program is %s", got)
			}
		})
	}
}

// In a folder that gives everyone rights on new files, the download is
// private all along, and the new program has the old one's rights, no more.
func TestSelfUpdateKeepsRights(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	plain := rights(t, s.prog)
	grant(t, s.prog, "*S-1-5-32-546:(R)") // guests may read this one
	if plain == rights(t, s.prog) {
		t.Fatal("the grant did nothing")
	}
	grant(t, s.folder, "*S-1-1-0:(OI)(CI)(IO)F")
	want := rights(t, s.prog) // what the folder gives counts for the old one too
	const everyone = ";;;WD)"
	looked := false
	s.rel.onGet = func(name string) error {
		if name == selfAsset() {
			looked = true
			for _, p := range []string{filepath.Join(s.folder, stageName), filepath.Join(s.folder, stageName, stageFiles)} {
				if r := rights(t, p); strings.Contains(r, everyone) {
					t.Errorf("%s is open to everyone: %s", p, r)
				}
			}
			es, _ := os.ReadDir(filepath.Join(s.folder, stageName, stageFiles))
			for _, e := range es {
				if r := rights(t, filepath.Join(s.folder, stageName, stageFiles, e.Name())); strings.Contains(r, everyone) {
					t.Errorf("%s is open to everyone: %s", e.Name(), r)
				}
			}
			if len(es) == 0 {
				t.Error("no file to look at")
			}
		}
		return nil
	}
	if code := s.run("self-update", "--yes"); code != 0 || !looked {
		t.Fatalf("exit %d: %s", code, s.stderr)
	}
	if got := rights(t, s.prog); got != want {
		t.Errorf("rights %s, want the old program's %s", got, want)
	}
	if got := s.runs(t); got != "v1.3.0" {
		t.Errorf("the program is %s", got)
	}
}

// --check knows what the real run would stop at.
func TestSelfUpdateCheckSeesWhatIsInTheWay(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		put          func(*testing.T, *selfFixture)
	}{
		{"somebody's file", "in_the_way", func(t *testing.T, s *selfFixture) {
			if err := os.WriteFile(asidePath(s.prog), []byte("mine"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"the old one runs", "still_running", func(t *testing.T, s *selfFixture) {
			if err := os.WriteFile(asidePath(s.prog), selfprog(t, "v1.1.0"), 0o700); err != nil {
				t.Fatal(err)
			}
			hold(t, asidePath(s.prog))
		}},
		{"no right to remove it", "no_permission", func(t *testing.T, s *selfFixture) {
			aside := asidePath(s.prog)
			if err := os.WriteFile(aside, selfprog(t, "v1.1.0"), 0o700); err != nil {
				t.Fatal(err)
			}
			who, err := exec.Command("whoami").Output()
			if err != nil {
				t.Fatal(err)
			}
			user := strings.TrimSpace(string(who))
			for p, right := range map[string]string{s.folder: "(DC)", aside: "(DE)"} {
				if out, err := exec.Command("icacls", p, "/deny", user+":"+right).CombinedOutput(); err != nil {
					t.Fatalf("icacls: %v %s", err, out)
				}
				t.Cleanup(func() { _ = exec.Command("icacls", p, "/remove:d", user).Run() })
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSelf(t, "v1.2.0")
			s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
			tc.put(t, s)
			if code := s.run("self-update", "--check", "--json"); code != 0 || !strings.Contains(s.stdout.String(), `"reason": "`+tc.reason+`"`) {
				t.Errorf("exit %d: %s%s", code, s.stdout, s.stderr)
			}
			if code := s.run("self-update", "--yes"); code == 0 || strings.Contains(s.stderr.String(), "still running") != (tc.reason == "still_running") {
				t.Errorf("exit %d: %s", code, s.stderr)
			}
			if got := s.runs(t); got != "v1.2.0" {
				t.Errorf("the program is %s", got)
			}
		})
	}
}

// A program that its user may only read and start is replaced in one step
// too, keeps its rights, and can be updated once more.
func TestSelfUpdateOfAProgramOnlyToRun(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	s.rel.publish("v1.4.0", selfprog(t, "v1.4.0"))
	who, err := exec.Command("whoami").Output()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("icacls", s.prog, "/inheritance:r", "/grant:r", strings.TrimSpace(string(who))+":(RX)").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	want := rights(t, s.prog)
	move := realSwap.move
	defer func() { realSwap.move = move }()
	realSwap.move = func(from, to string) error {
		t.Errorf("renamed %s", from)
		return move(from, to)
	}
	end := hold(t, s.prog)
	for _, v := range []string{"v1.3.0", "v1.4.0"} {
		if code := s.run("self-update", "--yes", "--to", v); code != 0 {
			t.Fatalf("exit %d: %s", code, s.stderr)
		}
		if got := s.runs(t); got != v {
			t.Errorf("the program is %s, want %s", got, v)
		}
		if got := rights(t, s.prog); got != want {
			t.Errorf("rights %s, want %s", got, want)
		}
		s.cli.Version = v
		if v == "v1.3.0" {
			s.stdout.Reset()
			if code := s.run("self-update", "--check"); code != 0 || !strings.Contains(s.stdout.String(), "still running") {
				t.Errorf("--check while the old one runs: exit %d: %s", code, s.stdout)
			}
			end()
		}
	}
	s.run("version")
	s.wantOnly(t)

	// A failure gives the old list back.
	replace := realSwap.replace
	defer func() { realSwap.replace = replace }()
	realSwap.replace = func(string, string) error { return errDisk }
	if code := s.run("self-update", "--yes", "--to", "v1.3.0"); code == 0 || rights(t, s.prog) != want {
		t.Errorf("after a failure: exit %d, rights %s, want %s", code, rights(t, s.prog), want)
	}
	realSwap.replace = replace

	// With the read-only mark as well.
	if err := exec.Command("icacls", s.prog, "/reset").Run(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.prog, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("icacls", s.prog, "/reset").Run()
		_ = os.Chmod(s.prog, 0o755)
	})
	only := func(who string) {
		if out, err := exec.Command("icacls", s.prog, "/inheritance:r", "/grant:r", who+":(RX)").CombinedOutput(); err != nil {
			t.Fatalf("icacls: %v %s", err, out)
		}
	}
	only(strings.TrimSpace(string(who)))
	// The list the program has now. /inheritance:r keeps the entries a file
	// has of its own, and /reset takes them away, so the first list may hold
	// entries this one doesn't: on GitHub's Windows runners it does.
	want = rights(t, s.prog)
	if code := s.run("self-update", "--yes", "--to", "v1.3.0"); code != 0 {
		t.Errorf("read-only: exit %d: %s", code, s.stderr)
	}
	if fi, err := os.Stat(s.prog); err != nil || fi.Mode().Perm()&0o200 != 0 || rights(t, s.prog) != want || s.runs(t) != "v1.3.0" {
		t.Errorf("read-only: %v, %v, rights %s, want %s, %s", fi.Mode(), err, rights(t, s.prog), want, s.runs(t))
	}
	s.cli.Version = "v1.3.0"

	// Where the owner may not change the list either, --check says so.
	if err := exec.Command("icacls", s.prog, "/reset").Run(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.prog, 0o755); err != nil {
		t.Fatal(err)
	}
	only("*S-1-3-4") // what the owner may do
	s.stdout.Reset()
	if code := s.run("self-update", "--check", "--json"); code != 0 || !strings.Contains(s.stdout.String(), "no_permission") {
		t.Errorf("--check: exit %d: %s", code, s.stdout)
	}
}

// In a deep folder the working folder's paths pass 260 characters, where
// the program's own doesn't.
func TestSelfUpdateInADeepFolder(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	folder := filepath.Join(s.folder, strings.Repeat("a", 240-len(s.folder)))
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(folder, "s.exe")
	if err := os.Rename(s.prog, prog); err != nil {
		t.Fatal(err)
	}
	s.prog, s.folder = prog, folder
	if code := s.run("self-update", "--yes"); code != 0 {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
	if got := s.runs(t); got != "v1.3.0" {
		t.Errorf("the program is %s", got)
	}
}
