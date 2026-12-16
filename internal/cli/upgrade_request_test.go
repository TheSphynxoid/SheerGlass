package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// fakeBox serves GET/POST /v1/update from a script: each GET returns the
// next info (the last repeats).
type fakeBox struct {
	mu       sync.Mutex
	infos    []api.UpdateInfo
	gets     int
	posted   []string
	refuse   int // status of a POST refusal, 0 = accept
	refusal  string
	failGets int // GETs after the POST that answer 502
	holdGets int // GETs after the POST that block until the client gives up
}

func (b *fakeBox) install(h *harness) {
	h.mux.HandleFunc("/v1/update", func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			var req api.UpdateRequest
			_ = json.Unmarshal(body, &req)
			if b.refuse != 0 {
				w.WriteHeader(b.refuse)
				writeJSON(w, map[string]string{"error": b.refusal})
				return
			}
			b.posted = append(b.posted, req.Version)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if len(b.posted) > 0 && b.holdGets > 0 {
			b.holdGets--
			b.mu.Unlock()
			<-r.Context().Done()
			b.mu.Lock()
			return
		}
		if len(b.posted) > 0 && b.failGets > 0 {
			b.failGets--
			http.Error(w, `{"error":"restarting"}`, http.StatusBadGateway)
			return
		}
		i := min(b.gets, len(b.infos)-1)
		if len(b.posted) > 0 {
			b.gets++ // the script advances only once the request is in
		}
		writeJSON(w, b.infos[i])
	})
}

var t0 = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

func st(state, msg string, min int) *upgrade.Status {
	return &upgrade.Status{State: state, To: "v0.5.0", From: "v0.4.0", Message: msg, At: t0.Add(time.Duration(min) * time.Minute)}
}

func info(last *upgrade.Status) api.UpdateInfo {
	return api.UpdateInfo{Running: "v0.4.0", Latest: "v0.5.0", Last: last}
}

func interactive(t *testing.T, on bool) {
	t.Helper()
	old := stdinIsTerminal
	t.Cleanup(func() { stdinIsTerminal = old })
	stdinIsTerminal = func(io.Reader) bool { return on }
}

func TestUpgradeAsksTheBoxAndFollowsEachStateOnce(t *testing.T) {
	h := newHarness(t)
	box := &fakeBox{infos: []api.UpdateInfo{
		info(st("failed", "old attempt", -60)), // before the request
		info(st("failed", "old attempt", -60)),
		info(st("requested", "", 1)),
		info(st("requested", "", 1)),
		info(st("fetching", "downloading", 2)),
		info(st("verified", "", 3)),
		info(st("upgrading", "sheerglassd", 4)),
		info(st("upgrading", "sheerglassd", 4)),
		info(st("completed", "done", 5)),
	}}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s %s", code, h.stdout, h.stderr)
	}
	if len(box.posted) != 1 || box.posted[0] != "v0.5.0" {
		t.Fatalf("posted %v", box.posted)
	}
	out := h.stdout.String()
	for _, want := range []string{"v0.4.0 -> v0.5.0", "requested", "fetching: downloading", "verified", "upgrading: sheerglassd", "completed: done"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "upgrading: sheerglassd") != 1 || strings.Count(out, "old attempt") != 1 {
		t.Errorf("states repeated or an old status shown:\n%s", out)
	}
}

// With a newer minor out, the newest patch of the running one is named too,
// and installed when --to names it.
func TestUpgradeNamesTheNewestPatch(t *testing.T) {
	const hint = "sheerglass upgrade --to v0.4.5"
	for _, tc := range []struct {
		patch  string
		args   []string
		posted string
		hint   bool
	}{
		{"v0.4.5", nil, "v0.5.0", true},
		{"v0.4.5", []string{"--to", "v0.4.5"}, "v0.4.5", false},
		{"", nil, "v0.5.0", false},       // none, or an older server
		{"v0.5.0", nil, "v0.5.0", false}, // the newest release is the patch
	} {
		h := newHarness(t)
		box := &fakeBox{infos: []api.UpdateInfo{{Running: "v0.4.0", Latest: "v0.5.0", LatestPatch: tc.patch}}}
		box.install(h)
		if code := h.run(append([]string{"upgrade", "--yes", "--no-wait"}, tc.args...)...); code != 0 {
			t.Fatalf("exit %d: %s %s", code, h.stdout, h.stderr)
		}
		if len(box.posted) != 1 || box.posted[0] != tc.posted {
			t.Errorf("patch %q %v: posted %v, want %s", tc.patch, tc.args, box.posted, tc.posted)
		}
		if got := strings.Contains(h.stdout.String(), hint); got != tc.hint {
			t.Errorf("patch %q %v: hint %v, want %v:\n%s", tc.patch, tc.args, got, tc.hint, h.stdout)
		}
	}
}

func TestUpgradeConfirmPrompt(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{{"y\n", true}, {"YES\n", true}, {"n\n", false}, {"", false}} {
		h := newHarness(t)
		interactive(t, true)
		box := &fakeBox{infos: []api.UpdateInfo{info(nil), info(st("completed", "", 1))}}
		box.install(h)
		h.cli.Stdin = strings.NewReader(tc.in)
		code := h.run("upgrade")
		if (code == 0) != tc.want || (len(box.posted) == 1) != tc.want {
			t.Errorf("input %q: exit %d, posted %v", tc.in, code, box.posted)
		}
	}
}

func TestUpgradeWithoutYesNeedsATerminal(t *testing.T) {
	h := newHarness(t)
	interactive(t, false)
	box := &fakeBox{infos: []api.UpdateInfo{info(nil)}}
	box.install(h)
	if code := h.run("upgrade"); code == 0 || !strings.Contains(h.stderr.String(), "--yes") || len(box.posted) != 0 {
		t.Fatalf("exit %d, stderr %s, posted %v", code, h.stderr, box.posted)
	}
}

func TestUpgradeNoNewerRelease(t *testing.T) {
	h := newHarness(t)
	last := st("rolled_back", "agent failed", 5)
	last.Backup = "/root/sheerglass-backups/X"
	box := &fakeBox{infos: []api.UpdateInfo{{Running: "v0.4.0", Latest: "v0.4.0", Last: last}}}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code != 0 || !strings.Contains(h.stdout.String(), "no newer release is known") || len(box.posted) != 0 {
		t.Fatalf("exit %d: %s %s", code, h.stdout, h.stderr)
	}
	for _, want := range []string{"rolled_back", "v0.4.0 -> v0.5.0", "2026-12-04T10:05:00Z", "agent failed", "/root/sheerglass-backups/X"} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("last status lacks %q:\n%s", want, h.stdout)
		}
	}
}

func TestUpgradeShowsTheLastStatusBeforeAsking(t *testing.T) {
	h := newHarness(t)
	last := st("failed", "download failed", -30)
	last.Backup = "/root/sheerglass-backups/Y"
	box := &fakeBox{infos: []api.UpdateInfo{info(last), info(st("completed", "", 5))}}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	i, j := strings.Index(out, "download failed"), strings.Index(out, "asked the box")
	if i < 0 || j < i || !strings.Contains(out, "/root/sheerglass-backups/Y") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestUpgradeARefusedRequestNeverPolls(t *testing.T) {
	h := newHarness(t)
	box := &fakeBox{infos: []api.UpdateInfo{info(nil)}, refuse: 409, refusal: "an upgrade is already running"}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code == 0 || !strings.Contains(h.stderr.String(), "already running") || box.gets != 0 {
		t.Fatalf("exit %d gets %d: %s", code, box.gets, h.stderr)
	}
}

func TestUpgradeAnUnreadableRequestFailsWithoutATarget(t *testing.T) {
	h := newHarness(t)
	refused := &upgrade.Status{State: "failed", Message: "request refused: not a version", At: t0.Add(time.Minute)}
	box := &fakeBox{infos: []api.UpdateInfo{info(st("failed", "old", -60)), info(refused)}}
	box.install(h)
	h.cli.UpgradeTimeout = testwait.Ceiling
	if code := h.run("upgrade", "--yes"); code == 0 || !strings.Contains(h.stderr.String(), "request refused") {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

func TestUpgradeStopsWhenTheBoxNeverStartsTheRequest(t *testing.T) {
	h := newHarness(t)
	h.cli.UpgradeStall = 30 * time.Millisecond
	h.cli.UpgradeTimeout = testwait.Ceiling
	box := &fakeBox{infos: []api.UpdateInfo{info(st("failed", "old", -60))}}
	box.install(h)
	code := h.run("upgrade", "--yes")
	if e := h.stderr.String(); code == 0 || !strings.Contains(e, "did not start it") || !strings.Contains(e, "journalctl -u sheerglass-update") {
		t.Fatalf("exit %d: %s", code, e)
	}
}

// The attempt before was cut off while the box's clock was ahead.
func TestUpgradeFollowsAfterAStatusFromTheFuture(t *testing.T) {
	h := newHarness(t)
	h.cli.UpgradeTimeout = testwait.Ceiling
	cut := st("failed", "interrupted", 30*24*60)
	box := &fakeBox{infos: []api.UpdateInfo{info(cut), info(cut), info(st("fetching", "", 2)), info(st("failed", "no such release", 5))}}
	box.install(h)
	code := h.run("upgrade", "--yes")
	if e := h.stderr.String(); code == 0 || !strings.Contains(e, "no such release") || strings.Contains(e, "interrupted") {
		t.Fatalf("exit %d: %s", code, e)
	}
}

func TestUpgradeKeepsWaitingWhileTheRequestIsPending(t *testing.T) {
	h := newHarness(t)
	h.cli.UpgradeStall = time.Minute
	pending := info(st("failed", "old", -60))
	pending.Pending = &upgrade.Request{Version: "v0.5.0"}
	infos := []api.UpdateInfo{info(st("failed", "old", -60))}
	for i := 0; i < 60; i++ { // well past the stall window at 1 ms a poll
		infos = append(infos, pending)
	}
	infos = append(infos, info(st("completed", "", 5)))
	box := &fakeBox{infos: infos}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

func TestUpgradeSaysRequestedOnceWhileTheRequestWaits(t *testing.T) {
	h := newHarness(t)
	pending := info(st("failed", "old", -60))
	pending.Pending = &upgrade.Request{Version: "v0.5.0"}
	box := &fakeBox{infos: []api.UpdateInfo{info(st("failed", "old", -60)), pending, pending, pending,
		info(st("fetching", "", 2)), info(st("completed", "", 5))}}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	i, j := strings.Index(out, "\nrequested\n"), strings.Index(out, "fetching")
	if strings.Count(out, "\nrequested\n") != 1 || i < 0 || j < i {
		t.Fatalf("output:\n%s", out)
	}
}

func TestUpgradeStopsWhenTheRequestStaysPending(t *testing.T) {
	h := newHarness(t)
	h.cli.UpgradeStall = 30 * time.Millisecond
	h.cli.UpgradeTimeout = testwait.Ceiling
	pending := info(st("failed", "old", -60))
	pending.Pending = &upgrade.Request{Version: "v0.5.0"}
	pending.Stuck = true
	box := &fakeBox{infos: []api.UpdateInfo{info(st("failed", "old", -60)), pending}}
	box.install(h)
	code := h.run("upgrade", "--yes")
	e := h.stderr.String()
	if code == 0 || !strings.Contains(e, "has not picked up") || !strings.Contains(e, api.UpdateResetCommand) {
		t.Fatalf("exit %d: %s", code, e)
	}
}

func TestUpgradeNoNewerWhenTheBoxRunsANewerRelease(t *testing.T) {
	h := newHarness(t)
	box := &fakeBox{infos: []api.UpdateInfo{{Running: "v0.6.0", Latest: "v0.5.0"}}}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code != 0 || !strings.Contains(h.stdout.String(), "no newer release is known") || len(box.posted) != 0 {
		t.Fatalf("exit %d: %s %s", code, h.stdout, h.stderr)
	}
}

func TestUpgradeAHeldConnectionFallsIntoTheQuietRetry(t *testing.T) {
	h := newHarness(t)
	h.cli.UpgradeCall = 20 * time.Millisecond
	box := &fakeBox{holdGets: 2, infos: []api.UpdateInfo{info(nil), info(st("completed", "", 5))}}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s %s", code, h.stdout, h.stderr)
	}
}

func TestUpgradeOverallTimeout(t *testing.T) {
	h := newHarness(t)
	h.cli.UpgradeTimeout = 50 * time.Millisecond
	box := &fakeBox{infos: []api.UpdateInfo{info(nil), info(st("upgrading", "", 3))}}
	box.install(h)
	e := ""
	if code := h.run("upgrade", "--yes"); code == 0 {
		t.Fatal("exit 0")
	}
	e = h.stderr.String()
	if !strings.Contains(e, "may still be running") || strings.Contains(e, "is still going") {
		t.Fatalf("stderr: %s", e)
	}
}

func TestUpgradeToOlderShowsTheServersRefusal(t *testing.T) {
	h := newHarness(t)
	box := &fakeBox{infos: []api.UpdateInfo{info(nil)}, refuse: 400, refusal: "v0.3.0 is not newer than v0.4.0"}
	box.install(h)
	if code := h.run("upgrade", "--to", "v0.3.0", "--yes"); code == 0 || !strings.Contains(h.stderr.String(), "not newer") {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

func TestUpgradeNoWaitReturnsAfterTheRequest(t *testing.T) {
	h := newHarness(t)
	box := &fakeBox{infos: []api.UpdateInfo{info(nil)}}
	box.install(h)
	if code := h.run("upgrade", "--yes", "--no-wait", "--to", "v0.5.0"); code != 0 || len(box.posted) != 1 {
		t.Fatalf("exit %d: %s %s", code, h.stdout, h.stderr)
	}
	if n := box.gets; n != 0 {
		t.Fatalf("polled %d times", n)
	}
}

func TestUpgradeRolledBackExitsNonZeroWithTheBackup(t *testing.T) {
	h := newHarness(t)
	rb := st("rolled_back", "the agent failed its check", 5)
	rb.Backup = "/root/sheerglass-backups/20261204T100500Z"
	box := &fakeBox{infos: []api.UpdateInfo{info(nil), info(st("upgrading", "", 3)), info(rb)}}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code == 0 {
		t.Fatal("exit 0")
	}
	if e := h.stderr.String(); !strings.Contains(e, "the agent failed its check") || !strings.Contains(e, "20261204T100500Z") {
		t.Fatalf("stderr: %s", e)
	}
	if strings.Contains(h.stdout.String(), "the agent failed its check") {
		t.Fatalf("failure message printed twice:\n%s", h.stdout)
	}
}

func TestUpgradeRetriesWhileTheServerRestarts(t *testing.T) {
	h := newHarness(t)
	box := &fakeBox{failGets: 3, infos: []api.UpdateInfo{info(nil), info(st("completed", "", 5))}}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s %s", code, h.stdout, h.stderr)
	}
}

func TestUpgradeGivesUpWhenTheBoxStaysDown(t *testing.T) {
	h := newHarness(t)
	h.cli.UpgradeRetry = 20 * time.Millisecond
	box := &fakeBox{failGets: 1 << 20, infos: []api.UpdateInfo{info(nil)}}
	box.install(h)
	code := h.run("upgrade", "--yes")
	if e := h.stderr.String(); code == 0 || !strings.Contains(e, "may still be running") || !strings.Contains(e, "journalctl -u sheerglass-update") {
		t.Fatalf("exit %d: %s", code, e)
	}
}

func TestUpgradeAlreadyRunningTheTarget(t *testing.T) {
	h := newHarness(t)
	done := info(st("completed", "done", 5))
	done.Running = "v0.5.0"
	box := &fakeBox{infos: []api.UpdateInfo{info(nil), done}}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
}

func TestUpgradeSSHFlagsDoNotMixWithTheBoxFlags(t *testing.T) {
	h := newHarness(t)
	for _, a := range [][]string{{"--ssh", "u@h", "--to", "v1.0.0"}, {"--ssh", "u@h", "--yes"}, {"--ssh", "u@h", "--no-wait"}} {
		if code := h.run(append([]string{"upgrade"}, a...)...); code == 0 || !strings.Contains(h.stderr.String(), "usage: sheerglass upgrade") {
			t.Errorf("%v: exit %d: %s", a, code, h.stderr)
		}
	}
}

func TestStatusShowsTheUpdateAvailable(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.Status{Warnings: []api.Warning{{Kind: api.WarnUpdateAvailable, Message: "SheerGlass v0.5.0 is available (running v0.4.0)"}}})
	})
	if code := h.run("status"); code != 0 || !strings.Contains(h.stdout.String(), "update available: v0.5.0 (running v0.4.0)") {
		t.Fatalf("exit %d: %s %s", code, h.stdout, h.stderr)
	}
}
