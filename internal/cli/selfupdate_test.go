package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

func TestSelfUpdateInstallsTheNewest(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	for _, v := range []string{"v1.2.0", "v1.10.0", "v1.3.0"} {
		s.rel.publish(v, selfprog(t, v))
	}
	const mode = fs.FileMode(0o750)
	if err := os.Chmod(s.prog, mode); err != nil {
		t.Fatal(err)
	}
	if code := s.run("self-update", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s%s", code, s.stdout, s.stderr)
	}
	if got := s.runs(t); got != "v1.10.0" {
		t.Errorf("the program is %s, want v1.10.0", got)
	}
	fi, err := os.Stat(s.prog)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != mode {
		t.Errorf("mode %v, want %v", fi.Mode(), mode)
	}
	if !strings.Contains(s.stdout.String(), "v1.2.0 -> v1.10.0") || !strings.Contains(s.stdout.String(), "sheerglass is now v1.10.0") {
		t.Errorf("output: %s", s.stdout)
	}
	s.wantOnly(t, s.aside()...)
	// Nothing about the person goes to the release server, and the server
	// in use isn't asked: no token is read or sent.
	for _, a := range s.rel.sentAuth {
		if a != "" {
			t.Errorf("sent %q to the release server", a)
		}
	}
	if got := s.sent(); len(got) != 0 {
		t.Errorf("asked the server %v", got)
	}
	// The next start removes what the update set aside.
	if code := s.run("version"); code != 0 {
		t.Fatal(code)
	}
	s.wantOnly(t)
}

// The program that runs is the one replaced: on Windows its file can't be
// written or removed meanwhile.
func TestSelfUpdateWhileTheProgramRuns(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	s.rel.publish("v1.4.0", selfprog(t, "v1.4.0"))
	end := hold(t, s.prog)
	if code := s.run("self-update", "--yes", "--to", "v1.3.0"); code != 0 {
		t.Fatalf("exit %d: %s%s", code, s.stdout, s.stderr)
	}
	if got := s.runs(t); got != "v1.3.0" {
		t.Errorf("the program is %s", got)
	}
	s.cli.Version = "v1.3.0"
	if runtime.GOOS == "windows" {
		// The old one still runs: it stays, quietly, and the next update
		// says why it can't go on.
		if code := s.run("version"); code != 0 || s.stderr.Len() != 0 {
			t.Errorf("exit %d: %s", code, s.stderr)
		}
		s.wantOnly(t, s.aside()...)
		if code := s.run("self-update", "--yes"); code == 0 || !strings.Contains(s.stderr.String(), "still running") {
			t.Errorf("exit %d: %s", code, s.stderr)
		}
		if got := s.runs(t); got != "v1.3.0" {
			t.Errorf("the program is %s", got)
		}
	}
	end()
	if code := s.run("self-update", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, s.stderr)
	}
	if got := s.runs(t); got != "v1.4.0" {
		t.Errorf("the program is %s", got)
	}
}

func TestSelfUpdateThroughALink(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	link := filepath.Join(t.TempDir(), filepath.Base(s.prog))
	if err := os.Symlink(s.prog, link); err != nil {
		t.Skip("no right to make links here: ", err)
	}
	s.cli.self.executable = func() (string, error) { return link, nil }
	if code := s.run("self-update", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, s.stderr)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("the link is gone: %v", err)
	}
	if got := s.runs(t); got != "v1.3.0" {
		t.Errorf("the program is %s", got)
	}
}

func TestSelfUpdateAsksFirst(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		terminal     bool
		args         []string
		code         int
		runs, says   string
	}{
		{"yes", "y\n", true, nil, 0, "v1.3.0", "Update? [y/N]"},
		{"no", "n\n", true, nil, 1, "v1.2.0", "not updated"},
		{"nothing", "", true, nil, 1, "v1.2.0", "not updated"},
		{"no terminal", "y\n", false, nil, 1, "v1.2.0", "--yes"},
		{"json", "y\n", true, []string{"--json"}, exitUsage, "v1.2.0", "--yes or --check"},
		{"older, yes", "y\n", true, []string{"--to", "v1.1.0"}, 0, "v1.1.0", "v1.1.0 is older than v1.2.0. Install the older one? [y/N]"},
		{"older, no", "n\n", true, []string{"--to", "v1.1.0"}, 1, "v1.2.0", "v1.1.0 is older than v1.2.0. Install the older one? [y/N]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSelf(t, "v1.2.0")
			s.rel.publish("v1.1.0", selfprog(t, "v1.1.0"))
			s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
			interactive(t, tc.terminal)
			s.cli.Stdin = strings.NewReader(tc.answer)
			if code := s.run(append([]string{"self-update"}, tc.args...)...); code != tc.code {
				t.Errorf("exit %d, want %d", code, tc.code)
			}
			if all := s.stdout.String() + s.stderr.String(); !strings.Contains(all, tc.says) {
				t.Errorf("output lacks %q: %s", tc.says, all)
			}
			if got := s.runs(t); got != tc.runs {
				t.Errorf("the program is %s, want %s", got, tc.runs)
			}
		})
	}
}

// What stops an update, what --check says of it, and that neither changes
// anything.
func TestSelfUpdateRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		set    func(*testing.T, *selfFixture)
		args   []string
		action string // of --check
		reason string
		says   []string
	}{
		{name: "the newest already", action: "none", says: []string{"v1.2.0 is the newest release"},
			set: func(t *testing.T, s *selfFixture) { s.rel.publish("v1.2.0", nil) }},
		{name: "only older releases", action: "none", says: []string{"newer than the newest release (v1.1.0)"},
			set: func(t *testing.T, s *selfFixture) { s.rel.publish("v1.1.0", selfprog(t, "v1.1.0")) }},
		{name: "the running one by name", action: "none", args: []string{"--to", "v1.2.0"}, says: []string{"already v1.2.0"},
			set: func(t *testing.T, s *selfFixture) { s.rel.publish("v1.2.0", nil) }},
		{name: "a version nobody published", args: []string{"--to", "v7.0.0"}, action: "refused", reason: "not_published", says: []string{"v7.0.0 is not a published release"},
			set: func(t *testing.T, s *selfFixture) { s.rel.publish("v1.2.0", nil) }},
		{name: "no file for this computer", action: "refused", reason: "no_file", says: []string{"v1.3.0 has no file for this computer", runtime.GOOS + "-" + runtime.GOARCH},
			set: func(t *testing.T, s *selfFixture) {
				s.rel.publishAs("v1.3.0", "v1.3.0", "sheerglass-plan9-386", []byte("x"))
			}},
		{name: "a development build", action: "refused", reason: "development_build", says: []string{"development build", "--to"},
			set: func(t *testing.T, s *selfFixture) {
				s.cli.Version = ""
				s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSelf(t, "v1.2.0")
			tc.set(t, s)
			if code := s.run(append([]string{"self-update", "--check", "--json"}, tc.args...)...); code != 0 {
				t.Fatalf("--check: exit %d: %s", code, s.stderr)
			}
			var got selfUpdateResult
			if err := json.Unmarshal(s.stdout.Bytes(), &got); err != nil {
				t.Fatalf("%v: %s", err, s.stdout)
			}
			if got.Action != tc.action || got.Reason != tc.reason {
				t.Errorf("--check = %+v, want action %q, reason %q", got, tc.action, tc.reason)
			}
			s.stdout.Reset()
			code := s.run(append([]string{"self-update", "--yes"}, tc.args...)...)
			if want := tc.action == "refused"; (code != 0) != want {
				t.Errorf("exit %d", code)
			}
			for _, w := range tc.says {
				if all := s.stdout.String() + s.stderr.String(); !strings.Contains(got.Message, w) || !strings.Contains(all, w) {
					t.Errorf("no %q in %q or in %s", w, got.Message, all)
				}
			}
			s.wantUntouched(t, "v1.2.0")
		})
	}
}

func TestSelfUpdateCheckChangesNothing(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	before, err := os.Stat(s.folder)
	if err != nil {
		t.Fatal(err)
	}
	if code := s.run("self-update", "--check"); code != 0 || !strings.Contains(s.stdout.String(), "v1.2.0 -> v1.3.0") || !strings.Contains(s.stdout.String(), "Nothing was changed") {
		t.Fatalf("exit %d: %s%s", code, s.stdout, s.stderr)
	}
	s.stdout.Reset()
	if code := s.run("self-update", "--check", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, s.stderr)
	}
	var got selfUpdateResult
	if err := json.Unmarshal(s.stdout.Bytes(), &got); err != nil || got.Action != "update" || got.Running != "v1.2.0" || got.Target != "v1.3.0" || got.Older {
		t.Errorf("--check --json = %+v, %v", got, err)
	}
	if after, err := os.Stat(s.folder); err != nil || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("the folder was written to: %v", err)
	}
	s.wantUntouched(t, "v1.2.0")
	// --yes with --json: one object on stdout.
	s.stdout.Reset()
	if code := s.run("self-update", "--yes", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, s.stderr)
	}
	if err := json.Unmarshal(s.stdout.Bytes(), &got); err != nil || got.Action != "updated" {
		t.Errorf("--yes --json = %+v, %v: %s", got, err, s.stdout)
	}
	if got := s.runs(t); got != "v1.3.0" {
		t.Errorf("the program is %s", got)
	}
}

func TestSelfUpdateReplacesADevelopmentBuildOnlyByName(t *testing.T) {
	s := newSelf(t, "dev")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	if code := s.run("self-update", "--yes", "--to", "v1.3.0"); code != 0 {
		t.Fatalf("exit %d: %s", code, s.stderr)
	}
	if got := s.runs(t); got != "v1.3.0" {
		t.Errorf("the program is %s", got)
	}
}

// Nothing but a whole, signed file of the asked version that runs here is
// put in place.
func TestSelfUpdateInstallsNothingDoubtful(t *testing.T) {
	good := func(t *testing.T, s *selfFixture) { s.rel.publish("v1.3.0", selfprog(t, "v1.3.0")) }
	for _, tc := range []struct {
		name string
		set  func(*testing.T, *selfFixture)
	}{
		{"another root key", func(t *testing.T, s *selfFixture) {
			good(t, s)
			s.cli.self.releases = newFakeReleases(t).source()
			s.cli.self.releases.APIURL = s.rel.url
		}},
		{"a changed file", func(t *testing.T, s *selfFixture) {
			good(t, s)
			s.rel.files["v1.3.0"][selfAsset()] = selfprog(t, "v1.4.0")
		}},
		{"an older signed release under a newer tag", func(t *testing.T, s *selfFixture) {
			s.rel.publishAs("v1.3.0", "v1.1.0", selfAsset(), selfprog(t, "v1.1.0"))
		}},
		{"signed, but another version inside", func(t *testing.T, s *selfFixture) {
			s.rel.publish("v1.3.0", selfprog(t, "v1.1.0"))
		}},
		{"signed, but it doesn't run here", func(t *testing.T, s *selfFixture) {
			s.rel.publish("v1.3.0", []byte("not a program"))
		}},
		{"a download cut short", func(t *testing.T, s *selfFixture) {
			good(t, s)
			s.rel.short = selfAsset()
		}},
		{"a file the server can't give", func(t *testing.T, s *selfFixture) {
			good(t, s)
			s.rel.onGet = func(name string) error {
				if name == selfAsset() {
					return errors.New("gone")
				}
				return nil
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSelf(t, "v1.2.0")
			tc.set(t, s)
			if code := s.run("self-update", "--yes"); code == 0 {
				t.Errorf("exit 0: %s", s.stdout)
			}
			if !strings.Contains(s.stderr.String(), "Nothing was changed") {
				t.Errorf("stderr: %s", s.stderr)
			}
			s.wantUntouched(t, "v1.2.0")
		})
	}
}

// Ctrl-C during the download leaves nothing, and is called what it is.
func TestSelfUpdateInterrupted(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.rel.onGet = func(name string) error {
		if name == selfAsset() {
			cancel()
		}
		return nil
	}
	if code := s.cli.Run(ctx, []string{"self-update", "--yes"}); code == 0 || !strings.Contains(s.stderr.String(), "sheerglass was not updated: you stopped it. Nothing was changed") {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
	s.wantUntouched(t, "v1.2.0")
}

// The same while the new program is tried, whatever the program then says.
func TestSelfUpdateInterruptedInTheTrial(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "hang"))
	fake := clock.NewFake(s.clk.now)
	s.cli.clk = fake
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	downloaded := make(chan uint64, 1)
	s.rel.onGet = func(name string) error {
		if name == selfAsset() {
			downloaded <- fake.Mark()
		}
		return nil
	}
	done := make(chan int, 1)
	go func() { done <- s.cli.Run(ctx, []string{"self-update", "--yes"}) }()
	fake.BlockUntilNew(<-downloaded, 1) // the trial's limit
	cancel()
	if code := <-done; code == 0 || !strings.Contains(s.stderr.String(), "you stopped it") {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
	s.wantUntouched(t, "v1.2.0")
}

// Two at once: the second ends with a clear message, and the first is not
// disturbed.
func TestSelfUpdateTwoAtOnce(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	var second bytes.Buffer
	var secondCode int
	var once sync.Once
	s.rel.onGet = func(string) error {
		once.Do(func() {
			other := &CLI{Stdin: strings.NewReader(""), Stdout: &second, Stderr: &second, ConfigPath: s.cli.ConfigPath,
				Version: "v1.2.0", self: s.cli.self}
			secondCode = other.Run(context.Background(), []string{"self-update", "--yes"})
		})
		return nil
	}
	if code := s.run("self-update", "--yes"); code != 0 {
		t.Errorf("the first: exit %d: %s", code, s.stderr)
	}
	if secondCode == 0 || !strings.Contains(second.String(), "another sheerglass self-update is running") {
		t.Errorf("the second: exit %d: %s", secondCode, &second)
	}
	if got := s.runs(t); got != "v1.3.0" {
		t.Errorf("the program is %s", got)
	}
	s.wantOnly(t, s.aside()...)
}

// An update that was killed while it held the lock blocks nothing, and what
// it left is cleared.
func TestSelfUpdateAfterAKilledOne(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHoldsTheStage$")
	cmd.Env = append(os.Environ(), "SELF_UPDATE_HOLD="+s.folder)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	if b, err := io.ReadAll(io.LimitReader(out, 4)); err != nil || string(b) != "held" {
		t.Fatalf("the helper said %q, %v", b, err)
	}
	if code := s.run("self-update", "--yes"); code == 0 || !strings.Contains(s.stderr.String(), "another sheerglass self-update is running") {
		t.Errorf("while it runs: exit %d: %s", code, s.stderr)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if _, err := os.Stat(filepath.Join(s.folder, stageName, stageFiles, "half")); err != nil {
		t.Fatalf("the killed update left nothing to clear: %v", err)
	}
	if code := s.run("self-update", "--yes"); code != 0 {
		t.Fatalf("after it was killed: exit %d: %s", code, s.stderr)
	}
	if got := s.runs(t); got != "v1.3.0" {
		t.Errorf("the program is %s", got)
	}
	s.wantOnly(t, s.aside()...)
}

// TestHelperHoldsTheStage is the killed update of
// TestSelfUpdateAfterAKilledOne.
func TestHelperHoldsTheStage(t *testing.T) {
	folder := os.Getenv("SELF_UPDATE_HOLD")
	if folder == "" {
		t.Skip("only as another test's helper")
	}
	st, err := openStage(context.Background(), clock.Real, folder)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.files, "half"), []byte("half a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	fmt.Print("held")
	_, _ = io.Copy(io.Discard, neverEnds{})
}

type neverEnds struct{}

func (neverEnds) Read([]byte) (int, error) { <-clock.Real.After(1 << 62); return 0, io.EOF }

// A scanner that holds the download when an update ends: what is left stays
// recognisable, and the next update clears it.
func TestStageThatCantBeRemovedIsTakenOver(t *testing.T) {
	folder := t.TempDir()
	st, err := openStage(t.Context(), clock.Real, folder)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(st.files, "held")) // Windows can't remove it now
	if err != nil {
		t.Fatal(err)
	}
	st.close()
	f.Close()
	if st, err = openStage(t.Context(), clock.Real, folder); err != nil {
		t.Fatalf("the next update: %v", err)
	}
	st.close()
	if es, err := os.ReadDir(folder); err != nil || len(es) != 0 {
		t.Errorf("left %v, %v", es, err)
	}
}

// What has the name of the working folder but isn't its, stays.
func TestSelfUpdateLeavesAForeignFolder(t *testing.T) {
	inFolder := func(name, text string) func(string) error {
		return func(p string) error {
			if err := os.Mkdir(p, 0o755); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(p, name), []byte(text), 0o600)
		}
	}
	for name, put := range map[string]func(string) error{
		"a file":                     func(p string) error { return os.WriteFile(p, []byte("mine"), 0o600) },
		"a folder with a file":       inFolder("mine", "mine"),
		"a folder with another lock": inFolder(stageLock, "mine"),
	} {
		t.Run(name, func(t *testing.T) {
			s := newSelf(t, "v1.2.0")
			s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
			if err := put(filepath.Join(s.folder, stageName)); err != nil {
				t.Fatal(err)
			}
			if code := s.run("self-update", "--check", "--json"); code != 0 || !strings.Contains(s.stdout.String(), "in_the_way") {
				t.Errorf("--check: exit %d: %s", code, s.stdout)
			}
			if code := s.run("self-update", "--yes"); code == 0 || !strings.Contains(s.stderr.String(), "in the way") {
				t.Errorf("exit %d: %s", code, s.stderr)
			}
			found := false
			_ = filepath.WalkDir(filepath.Join(s.folder, stageName), func(p string, d fs.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					b, _ := os.ReadFile(p)
					found = found || string(b) == "mine"
				}
				return nil
			})
			if !found {
				t.Error("the person's file is gone")
			}
			if got := s.runs(t); got != "v1.2.0" {
				t.Errorf("the program is %s", got)
			}
		})
	}
	// One that a killed update had only begun is no obstacle.
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	if err := makePrivate(filepath.Join(s.folder, stageName)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.folder, stageName, stageLock), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := s.run("self-update", "--yes"); code != 0 {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
}

// A program that nobody may write to can be replaced all the same, and stays
// that way.
func TestSelfUpdateReplacesAReadOnlyProgram(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	if err := os.Chmod(s.prog, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(s.prog, 0o755) })
	if code := s.run("self-update", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, s.stderr)
	}
	if fi, err := os.Stat(s.prog); err != nil || fi.Mode().Perm()&0o222 != 0 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
	if got := s.runs(t); got != "v1.3.0" {
		t.Errorf("the program is %s", got)
	}
}

// Another update was faster: what is on the disk now counts, not the version
// of the process that asks.
func TestSelfUpdateLooksAtTheProgramOnTheDisk(t *testing.T) {
	for _, tc := range []struct{ disk, runs, says string }{
		{"v1.4.0", "v1.4.0", "is v1.4.0 now, no longer v1.2.0"},
		{"v1.3.0", "v1.3.0", ""},
	} {
		s := newSelf(t, "v1.2.0")
		s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
		if err := os.WriteFile(s.prog, selfprog(t, tc.disk), 0o755); err != nil {
			t.Fatal(err)
		}
		downloaded := false
		s.rel.onGet = func(string) error { downloaded = true; return nil }
		code := s.run("self-update", "--yes")
		if (code == 0) != (tc.says == "") || !strings.Contains(s.stderr.String(), tc.says) || downloaded {
			t.Errorf("%s on the disk: exit %d, downloaded %v: %s", tc.disk, code, downloaded, s.stderr)
		}
		if got := s.runs(t); got != tc.runs {
			t.Errorf("the program is %s, want %s", got, tc.runs)
		}
		s.wantOnly(t)
	}
}

// Going back to a release that does not know the key says so first.
func TestSelfUpdateWarnsOfTheKey(t *testing.T) {
	for _, tc := range []struct {
		to, config string
		want       bool
	}{{"v0.18.0", "self_update: auto", true}, {"v0.18.0", "", false}, {"v0.19.1", "self_update: auto", false}} {
		s := newSelf(t, "v0.20.0")
		s.rel.publish(tc.to, selfprog(t, tc.to))
		s.config(t, tc.config)
		if code := s.run("self-update", "--check", "--to", tc.to); code != 0 || strings.Contains(s.stdout.String(), "Remove the line self_update") != tc.want {
			t.Errorf("%+v: exit %d: %s%s", tc, code, s.stdout, s.stderr)
		}
	}
}

// Scoop leaves two files next to each program, wherever its folder is.
func TestScoopByWhatItLeaves(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	for i, name := range []string{"manifest.json", "install.json"} {
		if err := os.WriteFile(filepath.Join(s.folder, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		s.stdout.Reset()
		if code := s.run("self-update", "--check"); code != 0 || strings.Contains(s.stdout.String(), "scoop update sheerglass") != (i == 1) {
			t.Errorf("with %s: exit %d: %s", name, code, s.stdout)
		}
	}
	if !strings.Contains(s.stdout.String(), "If you put it there yourself") {
		t.Errorf("no way on for somebody's own copy: %s", s.stdout)
	}
}

func TestSelfUpdateNoRightToWrite(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	readOnly(t, s.folder)
	for _, how := range []string{"--yes", "--check"} {
		s.stdout.Reset()
		s.stderr.Reset()
		code := s.run("self-update", how)
		if want := how == "--yes"; (code != 0) != want {
			t.Errorf("%s: exit %d", how, code)
		}
		all := s.stdout.String() + s.stderr.String()
		for _, w := range []string{s.folder, "releases/tag/v1.3.0", selfAsset(), "folder of your own"} {
			if !strings.Contains(all, w) {
				t.Errorf("%s: no %q in %s", how, w, all)
			}
		}
	}
	if got := s.runs(t); got != "v1.2.0" {
		t.Errorf("the program is %s", got)
	}
}

func TestManagedBy(t *testing.T) {
	env := map[string]string{"SCOOP": `D:\tools`, "ChocolateyInstall": `E:\choco\`}
	for path, want := range map[string]string{
		"C:/Users/é t/AppData/Local/Microsoft/WinGet/Packages/Acme.SheerGlass_Microsoft.Winget.Source_8wekyb3d8bbwe/sheerglass.exe": "winget upgrade --id Acme.SheerGlass --exact",
		"C:/Program Files/WinGet/Packages/Acme.SheerGlass__DefaultSource/sheerglass.exe":                                            "winget upgrade --id Acme.SheerGlass --exact",
		"C:/Users/t/AppData/Local/Microsoft/WinGet/Links/sheerglass.exe":                                                            "winget upgrade sheerglass",
		"C:/Users/t/scoop/apps/sheerglass/current/sheerglass.exe":                                                                   "scoop update sheerglass",
		"C:/Users/t/Scoop/shims/sheerglass.exe":                                                                                     "scoop update sheerglass",
		"C:/ProgramData/scoop/apps/sheerglass/1.2.0/sheerglass.exe":                                                                 "scoop update --global sheerglass",
		"D:/tools/apps/sheerglass/1.2.0/sheerglass.exe":                                                                             "scoop update sheerglass",
		"C:/ProgramData/chocolatey/lib/sheerglass/tools/sheerglass.exe":                                                             "choco upgrade sheerglass",
		"C:/ProgramData/Chocolatey/bin/sheerglass.exe":                                                                              "choco upgrade sheerglass",
		"E:/choco/lib/sheerglass/tools/sheerglass.exe":                                                                              "choco upgrade sheerglass",
		"/opt/homebrew/Cellar/sheerglass/1.2.0/bin/sheerglass":                                                                      "brew upgrade sheerglass",
		"/home/linuxbrew/.linuxbrew/Cellar/sheerglass/1.2.0/bin/sheerglass":                                                         "brew upgrade sheerglass",
		"/opt/homebrew/Caskroom/sheerglass/1.2.0/sheerglass":                                                                        "brew upgrade --cask sheerglass",
		"/opt/homebrew/Cellar/a;rm -x/1/bin/sheerglass":                                                                             "brew upgrade sheerglass",
		"/usr/local/bin/sheerglass":                                                                                                 "",
		"/opt/homebrew/bin/sheerglass":                                                                                              "",
		"C:/Users/t/bin/sheerglass.exe":                                                                                             "",
		"C:/Users/t/scoopers/sheerglass.exe":                                                                                        "",
		"C:/work/apps/sheerglass/sheerglass.exe":                                                                                    "",
	} {
		paths := []string{path}
		if !strings.HasPrefix(path, "/") {
			paths = append(paths, strings.ReplaceAll(path, "/", `\`))
		}
		for _, p := range paths {
			if _, got := managedBy(p, func(k string) string { return env[k] }); got != want {
				t.Errorf("managedBy(%s) = %q, want %q", p, got, want)
			}
		}
	}
}

// A package manager's copy, found through a link, is left to it: nothing is
// asked and nothing changes.
func TestSelfUpdateLeavesAPackageManagersCopy(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	bin := filepath.Join(s.folder, "Cellar", "sheerglass", "1.2.0", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(bin, filepath.Base(s.prog))
	if err := os.Rename(s.prog, moved); err != nil {
		t.Fatal(err)
	}
	s.prog = moved
	if link := filepath.Join(t.TempDir(), "sheerglass"); os.Symlink(s.prog, link) == nil {
		s.cli.self.executable = func() (string, error) { return link, nil }
	}
	if code := s.run("self-update", "--yes"); code == 0 || !strings.Contains(s.stderr.String(), "brew upgrade sheerglass") {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
	if code := s.run("self-update", "--check"); code != 0 || !strings.Contains(s.stdout.String(), "brew upgrade sheerglass") {
		t.Errorf("--check: exit %d: %s", code, s.stdout)
	}
	if got := s.runs(t); got != "v1.2.0" || s.rel.asked() != 0 {
		t.Errorf("the program is %s; %d requests", got, s.rel.asked())
	}
}

func TestSelfUpdateUsage(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	for _, args := range [][]string{{"extra"}, {"--to", "latest"}, {"--to", "1.2.3"}, {"--check", "--yes"}, {"--force"}} {
		if code := s.run(append([]string{"self-update"}, args...)...); code != exitUsage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if s.rel.asked() != 0 {
		t.Error("asked the release server")
	}
}
