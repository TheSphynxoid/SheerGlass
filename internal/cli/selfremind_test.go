package cli

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// stderrTerminal makes the CLI's stderr pass for a terminal, or not.
func stderrTerminal(t *testing.T, on bool) {
	t.Helper()
	old := stderrIsTerminal
	t.Cleanup(func() { stderrIsTerminal = old })
	stderrIsTerminal = func(io.Writer) bool { return on }
}

// serves makes the fixture's server answer `apps`, as version.
func (s *selfFixture) serves(version *string) {
	s.mux.HandleFunc("GET /v1/apps", func(w http.ResponseWriter, r *http.Request) {
		if *version != "" {
			w.Header().Set(api.ServerVersionHeader, *version)
		}
		writeJSON(w, []api.AppSummary{})
	})
}

func (s *selfFixture) config(t *testing.T, line string) {
	t.Helper()
	f, err := os.OpenFile(s.cli.ConfigPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(line + "\n"); err != nil {
		t.Fatal(err)
	}
}

const reminder = "sheerglass v1.2.0 is older than your server (v1.3.0). To update it: sheerglass self-update\n"

func TestReminder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cli     string // default v1.2.0
		server  string
		pipe    bool // stderr is no terminal
		args    []string
		config  string
		set     func(*testing.T, *selfFixture)
		want    string
		code    int
		changes bool // the command fails: stderr holds its own error too
	}{
		{name: "older than the server", server: "v1.3.0", want: reminder},
		{name: "said to be reminded", server: "v1.3.0", config: "self_update: remind", want: reminder},
		{name: "JSON", server: "v1.3.0", args: []string{"apps", "--json"}},
		{name: "no terminal", server: "v1.3.0", pipe: true},
		{name: "turned off", server: "v1.3.0", config: "self_update: off"},
		{name: "an older server that says nothing"},
		{name: "the same version", server: "v1.2.0"},
		{name: "newer than the server", server: "v1.1.9"},
		{name: "a development build", cli: "dev", server: "v1.3.0"},
		{name: "a server's development build", server: "dev"},
		{name: "no release version", server: "v1.3.0-run.this"},
		{name: "a command that is refused", server: "v1.3.0", args: []string{"app", "nosuch"}, code: exitNotFound, changes: true},
		{name: "a command that fails after an answer", server: "v1.3.0", args: []string{"audit", "--verify"}, code: exitOther, changes: true},
		{name: "a package manager's copy", server: "v1.3.0", want: strings.Replace(reminder, "sheerglass self-update", "scoop update sheerglass", 1),
			set: func(t *testing.T, s *selfFixture) {
				dir := filepath.Join(s.folder, "scoop", "apps", "sheerglass", "current")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				moved := filepath.Join(dir, filepath.Base(s.prog))
				if err := os.Rename(s.prog, moved); err != nil {
					t.Fatal(err)
				}
				s.prog = moved
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.cli == "" {
				tc.cli = "v1.2.0"
			}
			s := newSelf(t, tc.cli)
			s.serves(&tc.server)
			s.mux.HandleFunc("GET /v1/apps/nosuch", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(api.ServerVersionHeader, tc.server)
				http.Error(w, `{"error":"no app","code":"not_found"}`, http.StatusNotFound)
			})
			s.mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(api.ServerVersionHeader, tc.server)
				writeJSON(w, api.AuditResponse{})
			})
			s.mux.HandleFunc("GET /v1/audit/verify", func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, api.AuditVerifyResponse{FirstBad: 3})
			})
			stderrTerminal(t, !tc.pipe)
			if tc.config != "" {
				s.config(t, tc.config)
			}
			if tc.set != nil {
				tc.set(t, s)
			}
			if tc.args == nil {
				tc.args = []string{"apps"}
			}
			if code := s.run(tc.args...); code != tc.code {
				t.Fatalf("exit %d: %s", code, s.stderr)
			}
			if got := s.stderr.String(); got != tc.want && !tc.changes || strings.Contains(got, "older than your server") != (tc.want != "") {
				t.Errorf("stderr %q, want %q", got, tc.want)
			}
			if strings.Contains(s.stdout.String(), "older") {
				t.Errorf("stdout: %s", s.stdout)
			}
			if s.rel.asked() != 0 {
				t.Error("a reminder asked the release server")
			}
		})
	}
}

// Once a day, whatever the commands between; one that could not show it
// doesn't use it up.
func TestReminderOnceADay(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	server := "v1.3.0"
	s.serves(&server)
	start := s.clk.now
	for _, step := range []struct {
		at       time.Duration
		terminal bool
		want     bool
	}{
		{0, false, false},
		{0, true, true},
		{time.Minute, true, false},
		{24*time.Hour - time.Second, true, false},
		{24 * time.Hour, true, true},
		{25 * time.Hour, true, false},
		{-48 * time.Hour, true, true}, // the clock was put right
	} {
		stderrTerminal(t, step.terminal)
		s.clk.now = start.Add(step.at)
		s.stderr.Reset()
		if code := s.run("apps"); code != 0 {
			t.Fatal(code)
		}
		if got := s.stderr.Len() > 0; got != step.want {
			t.Errorf("at %s: reminded %v, want %v", step.at, got, step.want)
		}
	}
	// Where the day can't be noted, it would come with every command.
	stderrTerminal(t, true)
	s.clk.now = start.Add(100 * time.Hour)
	s.stderr.Reset()
	state := filepath.Join(filepath.Dir(s.cli.ConfigPath), selfStateName)
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(state, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := s.run("apps"); code != 0 || s.stderr.Len() != 0 {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
}

// What is kept between two commands names the server's address and version,
// and no credential.
func TestSelfStateHoldsNoCredential(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	server := "v1.3.0"
	s.serves(&server)
	withUser := strings.Replace(s.url, "http://", "http://me:hunter2@", 1)
	_ = s.run("apps", "--server", withUser) // whether it works or not
	s.cli.noteServer(withUser, server)
	s.cli.afterCommand(t.Context())
	b, err := os.ReadFile(filepath.Join(filepath.Dir(s.cli.ConfigPath), selfStateName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "v1.3.0") || strings.Contains(string(b), "hunter2") || strings.Contains(string(b), ownerToken) {
		t.Errorf("the file holds %s", b)
	}
}

func TestSelfUpdateSetting(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	server := "v1.3.0"
	s.serves(&server)
	s.config(t, "self_update: yes please")
	if code := s.run("apps"); code == 0 || !strings.Contains(s.stderr.String(), "self_update: want remind, auto or off") {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
}

// auto goes to the server's version, not to the newest, after a command that
// worked, and leaves that command's output and exit code alone. It follows
// the reminder's rules: a script, a pipe or --json never waits for it.
func TestAutoUpdatesToTheServersVersion(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	server := "v1.3.0"
	s.serves(&server)
	s.config(t, "self_update: auto")
	for _, v := range []string{"v1.2.0", "v1.3.0", "v1.4.0"} {
		s.rel.publish(v, selfprog(t, v))
	}
	for _, tc := range []struct {
		terminal bool
		args     []string
	}{{false, []string{"apps"}}, {true, []string{"apps", "--json"}}, {true, []string{"app", "nosuch"}}} {
		stderrTerminal(t, tc.terminal)
		s.stderr.Reset()
		code := s.run(tc.args...)
		if got := s.runs(t); got != "v1.2.0" || s.rel.asked() != 0 || code == 0 && s.stderr.Len() != 0 {
			t.Errorf("%+v: the program is %s; %d requests for releases; stderr %s", tc, got, s.rel.asked(), s.stderr)
		}
	}
	stderrTerminal(t, true)
	s.stdout.Reset()
	s.stderr.Reset()
	if code := s.run("apps"); code != 0 {
		t.Fatalf("exit %d: %s", code, s.stderr)
	}
	if got := s.runs(t); got != "v1.3.0" {
		t.Errorf("the program is %s, want v1.3.0", got)
	}
	for _, w := range []string{"Your command is done", "Ctrl-C", "sheerglass is now v1.3.0"} {
		if !strings.Contains(s.stderr.String(), w) {
			t.Errorf("stderr lacks %q: %s", w, s.stderr)
		}
	}
	if strings.Contains(s.stdout.String(), "v1.3.0") {
		t.Errorf("stdout: %s", s.stdout)
	}
}

// A long command ends after the person updated in another window: auto and
// the reminder leave the newer program alone.
func TestAutoNeverGoesBack(t *testing.T) {
	for _, mode := range []string{"auto", "remind"} {
		s := newSelf(t, "v1.2.0")
		server := "v1.3.0"
		s.serves(&server)
		s.config(t, "self_update: "+mode)
		stderrTerminal(t, true)
		s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
		if err := os.WriteFile(s.prog, selfprog(t, "v1.4.0"), 0o755); err != nil {
			t.Fatal(err)
		}
		if code := s.run("apps"); code != 0 || s.stderr.Len() != 0 {
			t.Errorf("%s: exit %d: %s", mode, code, s.stderr)
		}
		if got := s.runs(t); got != "v1.4.0" {
			t.Errorf("%s: the program is %s", mode, got)
		}
	}
}

// An update that fails changes no exit code, and is not tried again with
// every command.
func TestAutoFailsQuietly(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	server := "v1.3.0"
	s.serves(&server)
	s.config(t, "self_update: auto")
	stderrTerminal(t, true)
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	s.rel.onGet = func(string) error { return errors.New("down") }
	if code := s.run("apps"); code != 0 || !strings.Contains(s.stderr.String(), "Nothing was changed") {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
	s.wantUntouched(t, "v1.2.0")
	asked := s.rel.asked()
	s.stderr.Reset()
	if code := s.run("apps"); code != 0 || s.rel.asked() != asked || s.stderr.Len() != 0 {
		t.Errorf("the same day: exit %d, %d more requests: %s", code, s.rel.asked()-asked, s.stderr)
	}
	s.rel.onGet = nil
	s.clk.now = s.clk.now.Add(24 * time.Hour)
	if code := s.run("apps"); code != 0 || s.runs(t) != "v1.3.0" {
		t.Errorf("the next day: exit %d: %s", code, s.stderr)
	}
}

// A release server that answers nothing holds up no command for long.
func TestAutoGivesUp(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	server := "v1.3.0"
	s.serves(&server)
	s.config(t, "self_update: auto")
	stderrTerminal(t, true)
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	entered, hang := make(chan struct{}, 1), make(chan struct{})
	s.rel.onGet = func(string) error { entered <- struct{}{}; <-hang; return nil }
	defer close(hang)
	fake := clock.NewFake(s.clk.now)
	s.cli.clk = fake
	done := make(chan int, 1)
	go func() { done <- s.run("apps") }()
	<-entered
	fake.Advance(autoIdle)
	if code := <-done; code != 0 || !strings.Contains(s.stderr.String(), "the release server does not answer") {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
	if autoIdle > 15*time.Second {
		t.Errorf("waits %s for nothing", autoIdle)
	}
	s.wantUntouched(t, "v1.2.0")
}

// A program on the disk that hangs holds up one command, and not for long.
func TestReminderDoesNotHang(t *testing.T) {
	for _, mode := range []string{"remind", "auto"} {
		s := newSelf(t, "v1.2.0")
		server := "v1.3.0"
		s.serves(&server)
		s.config(t, "self_update: "+mode)
		stderrTerminal(t, true)
		if err := os.WriteFile(s.prog, selfprog(t, "hang"), 0o755); err != nil {
			t.Fatal(err)
		}
		fake := clock.NewFake(s.clk.now)
		s.cli.clk = fake
		ends := func(what string) {
			done := make(chan int, 1)
			go func() { done <- s.run("apps") }()
			if what == "the first command" {
				fake.BlockUntil(1)
				fake.Advance(10 * time.Second)
			}
			testwait.For(t, "the end of "+what, func() bool {
				select {
				case code := <-done:
					return code == 0
				default:
					return false
				}
			})
		}
		ends("the first command")
		ends("the next command")
		if s.stderr.Len() != 0 {
			t.Errorf("%s: %s", mode, s.stderr)
		}
	}
}

// What arrives slowly is not cut off; what stops is.
func TestIdleTransport(t *testing.T) {
	next := make(chan struct{})
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for {
			_, _ = w.Write([]byte("x"))
			w.(http.Flusher).Flush()
			select {
			case <-next:
			case <-r.Context().Done():
				return
			}
		}
	}))
	defer hs.Close()
	fake := clock.NewFake(time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC))
	c := http.Client{Transport: &idleTransport{fake, time.Second}}
	resp, err := c.Get(hs.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b := make([]byte, 1)
	for i := range 5 {
		if _, err := io.ReadFull(resp.Body, b); err != nil {
			t.Fatalf("after %d pieces: %v", i, err)
		}
		fake.Advance(900 * time.Millisecond)
		next <- struct{}{}
	}
	if _, err := io.ReadFull(resp.Body, b); err != nil {
		t.Fatal(err)
	}
	fake.Advance(time.Second)
	if _, err := resp.Body.Read(b); !errors.Is(err, errIdle) {
		t.Errorf("err = %v, want errIdle", err)
	}
}

// self-update says when it goes beyond the server in use, from what the last
// command heard: it reads no token and asks the server nothing.
func TestSelfUpdateNamesANewerThanTheServer(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	server := "v1.3.0"
	s.serves(&server)
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	s.rel.publish("v1.4.0", selfprog(t, "v1.4.0"))
	if code := s.run("apps"); code != 0 {
		t.Fatal(code)
	}
	if err := os.Remove(s.tokenFile); err != nil {
		t.Fatal(err)
	}
	sent := len(s.sent())
	const note = "v1.4.0 is newer than your server (v1.3.0 when last seen)"
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{nil, true},
		{[]string{"--to", "v1.3.0"}, false},
		{[]string{"--server", "https://other.example.net"}, false},
	} {
		s.stdout.Reset()
		if code := s.run(append([]string{"self-update", "--check"}, tc.args...)...); code != 0 || strings.Contains(s.stdout.String(), note) != tc.want {
			t.Errorf("%v: exit %d: %s%s", tc.args, code, s.stdout, s.stderr)
		}
	}
	if got := len(s.sent()); got != sent {
		t.Errorf("asked the server %v", s.sent()[sent:])
	}
}

// After the server's upgrade, `upgrade` offers to update this program to the
// same version.
func TestUpgradeOffersTheCLIToo(t *testing.T) {
	const asks = "Update sheerglass on this computer too"
	for _, tc := range []struct {
		name     string
		answers  string
		args     []string
		config   string
		cli      string
		fail     bool // the release can't be had
		terminal bool
		asked    bool
		runs     string
		says     string
	}{
		{name: "yes", answers: "y\ny\n", terminal: true, asked: true, runs: "v0.5.0", says: "sheerglass is now v0.5.0"},
		{name: "no", answers: "y\nn\n", terminal: true, asked: true, runs: "v0.4.0"},
		{name: "yes, but it fails", answers: "y\ny\n", terminal: true, asked: true, fail: true, runs: "v0.4.0", says: "sheerglass was not updated"},
		{name: "without questions", args: []string{"--yes"}, terminal: true, runs: "v0.4.0", says: "To update it: sheerglass self-update"},
		{name: "in a script", args: []string{"--yes"}, runs: "v0.4.0"},
		{name: "turned off", answers: "y\n", config: "self_update: off", terminal: true, runs: "v0.4.0"},
		{name: "auto", answers: "y\n", config: "self_update: auto", terminal: true, runs: "v0.5.0", says: "sheerglass is now v0.5.0"},
		{name: "already as new", answers: "y\n", cli: "v0.5.0", terminal: true, runs: "v0.5.0"},
		{name: "not waited for", answers: "y\n", args: []string{"--no-wait"}, terminal: true, runs: "v0.4.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.cli == "" {
				tc.cli = "v0.4.0"
			}
			s := newSelf(t, tc.cli)
			s.rel.publish("v0.5.0", selfprog(t, "v0.5.0"))
			s.rel.publish("v0.6.0", selfprog(t, "v0.6.0"))
			if tc.fail {
				s.rel.onGet = func(string) error { return errors.New("down") }
			}
			box := &fakeBox{infos: []api.UpdateInfo{info(nil), info(st("completed", "done", 5))}}
			box.install(s.harness)
			interactive(t, tc.terminal)
			stderrTerminal(t, tc.terminal)
			s.cli.Stdin = strings.NewReader(tc.answers)
			if tc.config != "" {
				s.config(t, tc.config)
			}
			if code := s.run(append([]string{"upgrade"}, tc.args...)...); code != 0 {
				t.Errorf("exit %d: %s", code, s.stderr)
			}
			all := s.stdout.String() + s.stderr.String()
			if got := strings.Contains(all, asks); got != tc.asked {
				t.Errorf("asked %v, want %v: %s", got, tc.asked, all)
			}
			if !strings.Contains(all, tc.says) || tc.says == "" && s.stderr.Len() != 0 {
				t.Errorf("output lacks %q: %s", tc.says, all)
			}
			if got := s.runs(t); got != tc.runs {
				t.Errorf("the program is %s, want %s", got, tc.runs)
			}
		})
	}
}
