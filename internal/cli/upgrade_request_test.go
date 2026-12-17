package cli

import (
	"encoding/json"
	"fmt"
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
	starting int // GETs after the POST that answer as a server that starts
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
		if len(b.posted) > 0 && b.starting > 0 {
			b.starting--
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			writeJSON(w, map[string]string{"error": fmt.Sprintf("SheerGlass is starting (%d to go)", b.starting), "code": "starting"})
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

// The box took the request and could not even write that it started.
func TestUpgradeNamesAFullDiskWhenNothingStarts(t *testing.T) {
	h := newHarness(t)
	h.cli.UpgradeStall = 30 * time.Millisecond
	h.cli.UpgradeTimeout = testwait.Ceiling
	box := &fakeBox{infos: []api.UpdateInfo{info(st("failed", "old", -60))}}
	box.install(h)
	code := h.run("upgrade", "--yes")
	if e := h.stderr.String(); code == 0 || !strings.Contains(e, "full disk") || !strings.Contains(e, "df -h /var/lib/sheerglass-update") {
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

// A server that brings its database up to date says so, and isn't taken for one
// that is down, however long it takes.
func TestUpgradeFollowsALongStart(t *testing.T) {
	h := newHarness(t)
	h.cli.UpgradeRetry = time.Nanosecond
	box := &fakeBox{starting: 5, infos: []api.UpdateInfo{info(nil), info(st("completed", "", 5))}}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s %s", code, h.stdout, h.stderr)
	}
	if n := strings.Count(h.stdout.String(), "SheerGlass is starting"); n != 1 {
		t.Errorf("said %d times within some seconds:\n%s", n, h.stdout)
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
	for _, a := range [][]string{{"--ssh", "u@h", "--to", "v1.0.0"}, {"--ssh", "u@h", "--yes"}, {"--ssh", "u@h", "--no-wait"}, {"--max-pause", "5m"}} {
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

// affected is info as a server with a known security problem answers.
func affected(latest, patch string, f api.SecurityFix) api.UpdateInfo {
	f.ID, f.Severity, f.Title = "SG-2026-002", "high", "A <b>crafted</b> name"
	f.Allows, f.Do = "Read logs.", "Look for odd names."
	return api.UpdateInfo{Running: "v0.18.0", Latest: latest, LatestPatch: patch,
		Security: &api.SecurityState{State: "affected", Fixes: []api.SecurityFix{f}}}
}

// With a fix for the running minor and a newer minor out, the newest
// release is installed as before, and the fix without a new minor is named
// first.
func TestUpgradeNamesBoth(t *testing.T) {
	h := newHarness(t)
	box := &fakeBox{infos: []api.UpdateInfo{affected("v0.19.1", "v0.18.5",
		api.SecurityFix{InstallVersion: "v0.18.5", AdvisoryURL: "https://github.com/x/y/security/advisories/GHSA-abcd-1234-wxyz"})}}
	box.install(h)
	if code := h.run("upgrade", "--yes", "--no-wait"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	fix := strings.Index(out, "v0.18.5 fixes it without a new minor version. Run `sheerglass upgrade --to v0.18.5`.")
	if fix < 0 || fix > strings.Index(out, "v0.18.0 -> v0.19.1") {
		t.Errorf("the patch is not named first:\n%s", out)
	}
	// Once is enough.
	if strings.Count(out, "--to v0.18.5") != 1 {
		t.Errorf("the patch is named twice:\n%s", out)
	}
	for _, want := range []string{"known security problem (high): A <b>crafted</b> name", "SG-2026-002", "Read logs.", "Look for odd names.", "GHSA-abcd-1234-wxyz"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if len(box.posted) != 1 || box.posted[0] != "v0.19.1" {
		t.Errorf("posted %v", box.posted)
	}
}

// The other cases of a server with a known problem: what comes next.
func TestUpgradeSaysWhatComesNext(t *testing.T) {
	for name, tc := range map[string]struct {
		info api.UpdateInfo
		want string
	}{
		"not published yet": {affected("v0.18.0", "", api.SecurityFix{PendingVersion: "v0.18.5"}), "v0.18.5 fixes this and is being published."},
		"by itself":         {affected("v0.18.5", "v0.18.5", api.SecurityFix{InstallVersion: "v0.18.5", Automatic: true}), "SheerGlass will install v0.18.5 by itself."},
		"a new minor":       {affected("v0.19.1", "", api.SecurityFix{InstallVersion: "v0.19.1", ByHand: true}), "needs a person"},
	} {
		h := newHarness(t)
		(&fakeBox{infos: []api.UpdateInfo{tc.info}}).install(h)
		if code := h.run("upgrade", "--yes", "--no-wait"); code != 0 || !strings.Contains(h.stdout.String(), tc.want) {
			t.Errorf("%s: exit %d, want %q:\n%s%s", name, code, tc.want, h.stdout, h.stderr)
		}
	}
}

// In doubt the command says what is going on, with a newer release and
// without one: never only "no newer release is known".
func TestUpgradeExplainsDoubt(t *testing.T) {
	const reason = "The last check found a release that is not what SheerGlass signed."
	for _, latest := range []string{"v0.18.0", "v0.19.1"} {
		for _, state := range []string{"unknown", "affected"} {
			h := newHarness(t)
			i := affected(latest, "", api.SecurityFix{})
			i.Security.State, i.Security.Reason, i.Security.CheckFailed = state, reason, true
			if state == "unknown" {
				i.Security.Fixes = nil
			}
			(&fakeBox{infos: []api.UpdateInfo{i}}).install(h)
			if code := h.run("upgrade", "--yes", "--no-wait"); code != 0 {
				t.Fatalf("exit %d: %s", code, h.stderr)
			}
			if out := h.stdout.String(); strings.Count(out, reason) != 1 || strings.Contains(out, "the box checks every 6 hours") {
				t.Errorf("%s, %s:\n%s", latest, state, out)
			}
		}
	}
}

// What the server sends can't act on the terminal.
func TestNoticeTextIsText(t *testing.T) {
	h := newHarness(t)
	i := affected("v0.18.0", "", api.SecurityFix{})
	i.Security.Fixes[0].Title = "a\x1b[2Jb\nc"
	(&fakeBox{infos: []api.UpdateInfo{i}}).install(h)
	h.mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.Status{Warnings: []api.Warning{{Kind: api.WarnSecurityProblem, Key: "SG-2026-002", Message: "x\x1b[2J <b>y</b>"}}})
	})
	for _, cmd := range []string{"upgrade", "status"} {
		if code := h.run(cmd); code != 0 {
			t.Fatalf("exit %d: %s", code, h.stderr)
		}
		if strings.Contains(h.stdout.String(), "\x1b") {
			t.Errorf("%s passes an escape on: %q", cmd, h.stdout)
		}
	}
	if out := h.stdout.String(); !strings.Contains(out, "SG-2026-002: x[2J <b>y</b>") {
		t.Errorf("status: %q", out)
	}
}

// Nothing is offered to somebody whose organisation can't request it, and
// "no newer release is known" would be wrong.
func TestUpgradeInAnotherOrganisation(t *testing.T) {
	h := newHarness(t)
	i := affected("", "", api.SecurityFix{InstallVersion: "v0.18.5", NotYours: true})
	box := &fakeBox{infos: []api.UpdateInfo{i}}
	box.install(h)
	if code := h.run("upgrade", "--yes"); code != 0 || len(box.posted) != 0 {
		t.Fatalf("exit %d, posted %v: %s", code, box.posted, h.stderr)
	}
	out := h.stdout.String()
	if !strings.Contains(out, "as a member of the default organisation") || strings.Contains(out, "no newer release is known") {
		t.Errorf("output:\n%s", out)
	}
}

// The patch named first may have other known problems.
func TestUpgradeSaysThatOthersRemain(t *testing.T) {
	h := newHarness(t)
	(&fakeBox{infos: []api.UpdateInfo{affected("v0.19.1", "v0.18.5", api.SecurityFix{InstallVersion: "v0.18.5", OthersRemain: true, Limited: true})}}).install(h)
	if code := h.run("upgrade", "--yes", "--no-wait"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	for _, want := range []string{"still has other known problems", "limits the problem"} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, h.stdout)
		}
	}
}

// The check is blamed only for a fault, and then not by the command itself:
// the server's reason says it.
func TestUpgradeBlamesNoWorkingCheck(t *testing.T) {
	h := newHarness(t)
	i := affected("v0.18.0", "", api.SecurityFix{})
	i.Security.Reason = "The list of security problems can't settle one that this server was warned of."
	(&fakeBox{infos: []api.UpdateInfo{i}}).install(h)
	if code := h.run("upgrade", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	if strings.Contains(out, "does not work") || !strings.Contains(out, i.Security.Reason) || !strings.Contains(out, "no newer release is known; the box checks every 6 hours") {
		t.Errorf("output:\n%s", out)
	}
}

// Where the newest release is not the one advised, the command says that it
// installs it, before it does.
func TestUpgradeSaysWhatItInstalls(t *testing.T) {
	for name, tc := range map[string]struct {
		fix  api.SecurityFix
		want bool
	}{
		"not advised": {api.SecurityFix{WhyNot: "v0.18.5 fixes this, but has another known problem that is as bad."}, true},
		"advised":     {api.SecurityFix{InstallVersion: "v0.18.5"}, false},
	} {
		h := newHarness(t)
		box := &fakeBox{infos: []api.UpdateInfo{affected("v0.18.5", "v0.18.5", tc.fix)}}
		box.install(h)
		if code := h.run("upgrade", "--yes", "--no-wait"); code != 0 || len(box.posted) != 1 || box.posted[0] != "v0.18.5" {
			t.Fatalf("%s: exit %d, posted %v: %s", name, code, box.posted, h.stderr)
		}
		out := h.stdout.String()
		i := strings.Index(out, "Without --to, this command installs the newest release: v0.18.5.")
		if (i >= 0) != tc.want || i > strings.Index(out, "v0.18.0 -> v0.18.5") || !strings.Contains(out, tc.fix.WhyNot) {
			t.Errorf("%s:\n%s", name, out)
		}
	}
}

// The patch beside the advised new minor is named once, with its command.
func TestUpgradeNamesThePatchToo(t *testing.T) {
	for _, notYours := range []bool{false, true} {
		h := newHarness(t)
		(&fakeBox{infos: []api.UpdateInfo{affected("v0.19.1", "v0.18.5", api.SecurityFix{InstallVersion: "v0.19.1", ByHand: true, NotYours: notYours,
			PatchVersion: "v0.18.5", PatchLeaves: "has another known problem that is less severe"})}}).install(h)
		if code := h.run("upgrade", "--yes", "--no-wait"); code != 0 {
			t.Fatalf("exit %d: %s", code, h.stderr)
		}
		out := h.stdout.String()
		cmd := strings.Count(out, "sheerglass upgrade --to v0.18.5")
		if !strings.Contains(out, "v0.18.5 fixes this too without a new minor version, but has another known problem that is less severe.") || cmd != 1 {
			t.Errorf("not yours %v:\n%s", notYours, out)
		}
	}
}

// The first check still to come is said, and not as a fault.
func TestUpgradeBeforeTheFirstCheck(t *testing.T) {
	const reason = "The first check has not finished yet."
	for _, state := range []string{"affected", "unknown"} {
		h := newHarness(t)
		i := affected("v0.18.0", "", api.SecurityFix{})
		i.Security.State, i.Security.Reason = state, reason
		if state == "unknown" {
			i.Security.Fixes = nil
		}
		(&fakeBox{infos: []api.UpdateInfo{i}}).install(h)
		if code := h.run("upgrade", "--yes"); code != 0 {
			t.Fatalf("exit %d: %s", code, h.stderr)
		}
		if out := h.stdout.String(); !strings.Contains(out, reason) || strings.Contains(out, "does not work") || strings.Contains(out, "see above") {
			t.Errorf("%s:\n%s", state, out)
		}
	}
}

// The agents on other nodes are named, and that automatic updates stand
// still.
func TestUpgradeNamesAgentsAndAPause(t *testing.T) {
	h := newHarness(t)
	i := affected("v0.18.0", "", api.SecurityFix{})
	i.Security.Fixes, i.Security.State = nil, "affected"
	i.Security.Agents = []api.SecurityAgent{{Node: "nas", State: "affected", Message: "Node nas: its agent runs v0.17.0."}}
	i.AutoPatchPaused = "Automatic updates are paused."
	(&fakeBox{infos: []api.UpdateInfo{i}}).install(h)
	if code := h.run("upgrade", "--yes"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	for _, want := range []string{"Node nas: its agent runs v0.17.0.", "Automatic updates are paused."} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("no %q in\n%s", want, h.stdout)
		}
	}
	if strings.Contains(h.stdout.String(), "does not work") {
		t.Errorf("the check is blamed:\n%s", h.stdout)
	}
}

// From another organisation, upgrade says where updates are instead of "no
// newer release is known".
func TestUpgradeSaysWhereUpdatesAre(t *testing.T) {
	for in, want := range map[string]string{
		"main": "Updates are managed in the default organisation, main: run sheerglass org use main, then sheerglass upgrade.",
		"":     "Updates are managed in the default organisation, which this account is not a member of.",
	} {
		h := newHarness(t)
		box := &fakeBox{infos: []api.UpdateInfo{{Running: "v0.4.0", Elsewhere: true, ManagedIn: in}}}
		box.install(h)
		if code := h.run("upgrade", "--yes"); code != 0 || len(box.posted) != 0 {
			t.Fatalf("exit %d, posted %v: %s", code, box.posted, h.stderr)
		}
		if out := h.stdout.String(); !strings.Contains(out, want) || strings.Contains(out, "no newer release is known") {
			t.Errorf("output:\n%s", out)
		}
	}
}
