package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

type followBox struct {
	f      *Follower
	starts [][]string
	logs   []string
	now    time.Time
	mu     sync.Mutex
}

func newFollowBox(t *testing.T, version string) *followBox {
	t.Helper()
	dir := t.TempDir()
	b := &followBox{now: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	rel := filepath.Join(dir, "release.yaml")
	if err := os.WriteFile(rel, []byte("repo: o/r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b.f = &Follower{
		Version:       version,
		Exe:           "/usr/local/lib/sheerglass/releases/v0.5.0/sheerglass-agent",
		ReleaseConfig: rel,
		UpdateStatus:  filepath.Join(dir, "update", "status.json"),
		ResultFile:    filepath.Join(dir, "state", UpgradeResultFile),
		Start: func(_ context.Context, argv []string) error {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.starts = append(b.starts, argv)
			return nil
		},
		Now:  func() time.Time { return b.now },
		Logf: func(format string, args ...any) { b.logs = append(b.logs, format) },
	}
	return b
}

func TestFollowIgnoresATargetNotNewer(t *testing.T) {
	b := newFollowBox(t, "v0.5.0")
	for _, target := range []string{"", "v0.5.0", "v0.4.9", "v0.6.0-rc.1", "latest", "../v9.0.0"} {
		b.f.Follow(context.Background(), target)
	}
	if len(b.starts) != 0 {
		t.Fatalf("started %v", b.starts)
	}
	dev := newFollowBox(t, "dev")
	dev.f.Follow(context.Background(), "v0.6.0")
	if len(dev.starts) != 0 {
		t.Fatalf("a dev agent started %v", dev.starts)
	}
}

func TestFollowWithoutReleaseConfigDoesNothing(t *testing.T) {
	b := newFollowBox(t, "v0.5.0")
	b.f.ReleaseConfig = filepath.Join(t.TempDir(), "absent.yaml")
	b.f.Follow(context.Background(), "v0.6.0")
	b.f.Follow(context.Background(), "v0.6.0")
	if len(b.starts) != 0 {
		t.Fatalf("started %v", b.starts)
	}
	n := 0
	for _, l := range b.logs {
		if strings.Contains(l, "release.yaml") || strings.Contains(l, "release-config") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("logged %d times about the missing release.yaml: %q", n, b.logs)
	}
}

func TestFollowWaitsWhileAnUpgradeRuns(t *testing.T) {
	b := newFollowBox(t, "v0.5.0")
	if err := os.MkdirAll(filepath.Dir(b.f.UpdateStatus), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := upgrade.WriteStatus(b.f.UpdateStatus, upgrade.Status{State: upgrade.StateUpgrading, At: b.now.Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	b.f.Follow(context.Background(), "v0.6.0")
	if len(b.starts) != 0 {
		t.Fatalf("started during a box upgrade: %v", b.starts)
	}
	// Once it has finished, the agent follows.
	if err := upgrade.WriteStatus(b.f.UpdateStatus, upgrade.Status{State: upgrade.StateCompleted, At: b.now}); err != nil {
		t.Fatal(err)
	}
	b.f.Follow(context.Background(), "v0.6.0")
	if len(b.starts) != 1 {
		t.Fatalf("starts %v", b.starts)
	}
}

// A date in the future says nothing: the self-upgrade takes the box's lock,
// and that decides.
func TestFollowIgnoresAnUpgradeFromTheFuture(t *testing.T) {
	b := newFollowBox(t, "v0.5.0")
	if err := os.MkdirAll(filepath.Dir(b.f.UpdateStatus), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := upgrade.WriteStatus(b.f.UpdateStatus, upgrade.Status{State: upgrade.StateFetching, At: b.now.Add(30 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if b.f.Follow(context.Background(), "v0.6.0"); len(b.starts) != 1 {
		t.Fatalf("starts %v", b.starts)
	}
}

func TestFollowStartsTheRootSideUpgradeOnce(t *testing.T) {
	b := newFollowBox(t, "v0.5.0")
	b.f.Follow(context.Background(), "v0.6.0")
	want := []string{"systemd-run", "--unit", "sheerglass-agent-update", "--collect", "--quiet",
		b.f.Exe, "self-upgrade", "--to", "v0.6.0"}
	if len(b.starts) != 1 || !reflect.DeepEqual(b.starts[0], want) {
		t.Fatalf("starts %q", b.starts)
	}
	// The next polls carry the same target: not started again for a while.
	b.now = b.now.Add(time.Minute)
	b.f.Follow(context.Background(), "v0.6.0")
	if len(b.starts) != 1 {
		t.Fatalf("started again at once: %q", b.starts)
	}
	b.now = b.now.Add(followRetry)
	b.f.Follow(context.Background(), "v0.6.0")
	if len(b.starts) != 2 {
		t.Fatalf("not retried: %q", b.starts)
	}
}

func TestFollowSkipsAVersionThatRolledBack(t *testing.T) {
	b := newFollowBox(t, "v0.5.0")
	res := UpgradeResult{UpgradeRecord: api.UpgradeRecord{Event: "rolled_back", From: "v0.5.0", To: "v0.6.0", Agent: "rolled_back",
		Backup: "/root/sheerglass-backups/20261204T120000Z"}, At: b.now}
	if err := WriteUpgradeResult(b.f.ResultFile, res); err != nil {
		t.Fatal(err)
	}
	b.f.Follow(context.Background(), "v0.6.0")
	if len(b.starts) != 0 {
		t.Fatalf("retried a rolled-back version: %q", b.starts)
	}
	b.f.Follow(context.Background(), "v0.6.1")
	if len(b.starts) != 1 {
		t.Fatalf("a newer version was not followed: %q", b.starts)
	}
}

func TestAgentSendsItsVersionWritesLastReportAndReportsTheOutcomeOnce(t *testing.T) {
	fs := newFakeServer(t)
	fs.target = "v0.6.0"
	dir := t.TempDir()
	a := newTestAgent(t, fs.srv.URL, dir, &fakeRuntime{})
	a.Version = "v0.5.0"
	fb := newFollowBox(t, "v0.5.0")
	fb.f.ResultFile = filepath.Join(dir, UpgradeResultFile)
	a.Follower = fb.f
	res := UpgradeResult{UpgradeRecord: api.UpgradeRecord{Event: "completed", From: "v0.4.0", To: "v0.5.0", Agent: "upgraded"}, At: time.Now()}
	if err := WriteUpgradeResult(fb.f.ResultFile, res); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	runFor(t, a, func() bool {
		fb.mu.Lock()
		defer fb.mu.Unlock()
		return fs.polls() >= 3 && len(fb.starts) >= 1
	})
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for _, v := range fs.versions {
		if v != "v0.5.0" {
			t.Fatalf("poll sent version %q", v)
		}
	}
	var outcomes []*api.UpgradeRecord
	for _, r := range fs.reports {
		if r.Upgrade != nil {
			outcomes = append(outcomes, r.Upgrade)
		}
	}
	if len(outcomes) != 1 || outcomes[0].Event != "completed" || outcomes[0].To != "v0.5.0" {
		t.Fatalf("outcomes reported %+v", outcomes)
	}
	got, err := ReadUpgradeResult(fb.f.ResultFile)
	if err != nil || !got.Reported {
		t.Fatalf("result after reporting: %+v, %v", got, err)
	}
	lr, err := ReadLastReport(filepath.Join(dir, LastReportFile))
	if err != nil {
		t.Fatal(err)
	}
	if lr.Version != "v0.5.0" || lr.At.Before(start) {
		t.Fatalf("last-report %+v", lr)
	}
}

// A server from before the upgrade field refuses a report carrying it: the
// outcome is dropped, not every report after it.
func TestAnOutcomeTheServerRefusesIsDropped(t *testing.T) {
	var mu sync.Mutex
	refused, accepted := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/report") {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			defer mu.Unlock()
			if strings.Contains(string(b), `"upgrade"`) {
				refused++
				http.Error(w, `{"error":"unknown field \"upgrade\""}`, http.StatusBadRequest)
				return
			}
			accepted++
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	a := newTestAgent(t, srv.URL, dir, &fakeRuntime{})
	p := filepath.Join(dir, UpgradeResultFile)
	if err := WriteUpgradeResult(p, UpgradeResult{UpgradeRecord: api.UpgradeRecord{Event: "completed", To: "v0.5.0"}}); err != nil {
		t.Fatal(err)
	}
	// The condition is the server's own count (a refusal, then the report
	// without the outcome); the agent is stopped before its result file is
	// read once, so a read never races the file's atomic rewrite.
	runFor(t, a, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return refused >= 1 && accepted >= 1
	})
	res, err := ReadUpgradeResult(p)
	if err != nil || !res.Reported {
		t.Fatalf("result after the refusal: %+v, %v", res, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if refused != 1 {
		t.Fatalf("refused %d reports", refused)
	}
}

// Another 400 never blocks reports: the same report goes again without
// the outcome, which is offered again at the next polls, up to 3 refusals
// or a day.
func TestAnOutcomeRefusedOtherwiseNeverBlocksReports(t *testing.T) {
	for _, tc := range []struct {
		age      time.Duration
		refusals int
	}{{time.Hour, 3}, {25 * time.Hour, 1}} {
		var mu sync.Mutex
		refused, accepted := 0, 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/report") {
				b, _ := io.ReadAll(r.Body)
				mu.Lock()
				defer mu.Unlock()
				if strings.Contains(string(b), `"upgrade"`) {
					refused++
					http.Error(w, `{"error":"bad request body: json: unknown field \"bogus\""}`, http.StatusBadRequest)
					return
				}
				accepted++
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		dir := t.TempDir()
		a := newTestAgent(t, srv.URL, dir, &fakeRuntime{})
		p := filepath.Join(dir, UpgradeResultFile)
		if err := WriteUpgradeResult(p, UpgradeResult{UpgradeRecord: api.UpgradeRecord{Event: "completed", To: "v0.5.0"}, At: time.Now().Add(-tc.age)}); err != nil {
			t.Fatal(err)
		}
		runFor(t, a, func() bool {
			res, err := ReadUpgradeResult(p)
			mu.Lock()
			defer mu.Unlock()
			return err == nil && res.Reported && accepted >= tc.refusals
		})
		srv.Close()
		mu.Lock()
		if refused != tc.refusals || accepted != tc.refusals {
			t.Fatalf("age %s: refused %d, accepted %d; want %d each (every refusal followed by the report without it)", tc.age, refused, accepted, tc.refusals)
		}
		mu.Unlock()
	}
}

func TestFollowClampsAFutureResultTime(t *testing.T) {
	b := newFollowBox(t, "v0.5.0")
	res := UpgradeResult{UpgradeRecord: api.UpgradeRecord{Event: "failed", To: "v0.6.0"}, At: b.now.Add(10 * 365 * 24 * time.Hour), Attempts: 1}
	if err := WriteUpgradeResult(b.f.ResultFile, res); err != nil {
		t.Fatal(err)
	}
	b.f.Follow(context.Background(), "v0.6.0")
	if len(b.starts) != 0 {
		t.Fatal("no back-off at all")
	}
	b.now = b.now.Add(time.Hour + time.Minute)
	b.f.Follow(context.Background(), "v0.6.0")
	if len(b.starts) != 1 {
		t.Fatal("a result time in the future held the back-off beyond an hour")
	}
}

func TestFollowBacksOffAVersionThatFailedBeforeAnyChange(t *testing.T) {
	for _, tc := range []struct {
		attempts int
		wait     time.Duration
	}{{1, time.Hour}, {2, 6 * time.Hour}, {3, 24 * time.Hour}, {7, 24 * time.Hour}} {
		b := newFollowBox(t, "v0.5.0")
		failedAt := b.now
		res := UpgradeResult{UpgradeRecord: api.UpgradeRecord{Event: "failed", To: "v0.6.0", Error: "fetch v0.6.0: no asset"}, At: failedAt, Attempts: tc.attempts}
		if err := WriteUpgradeResult(b.f.ResultFile, res); err != nil {
			t.Fatal(err)
		}
		b.now = failedAt.Add(tc.wait - time.Minute)
		b.f.Follow(context.Background(), "v0.6.0")
		if len(b.starts) != 0 {
			t.Fatalf("attempts %d: retried before %s", tc.attempts, tc.wait)
		}
		// Another target is followed at once.
		b.f.Follow(context.Background(), "v0.6.1")
		if len(b.starts) != 1 {
			t.Fatalf("attempts %d: a new target waited", tc.attempts)
		}
		b.now = failedAt.Add(tc.wait + time.Minute)
		b.f.Follow(context.Background(), "v0.6.0")
		if len(b.starts) != 2 {
			t.Fatalf("attempts %d: not retried after %s", tc.attempts, tc.wait)
		}
	}
}

func TestFailedBeforeCountsOnlyTheSameVersion(t *testing.T) {
	at := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	rec := api.UpgradeRecord{To: "v0.6.0", Error: "x"}
	if r := FailedBefore(nil, rec, at); r.Attempts != 1 || r.Event != "failed" || r.Backup != "" {
		t.Fatalf("%+v", r)
	}
	prev := &UpgradeResult{UpgradeRecord: api.UpgradeRecord{Event: "failed", To: "v0.6.0"}, Attempts: 2}
	if r := FailedBefore(prev, rec, at); r.Attempts != 3 {
		t.Fatalf("%+v", r)
	}
	prev.To = "v0.5.9"
	if r := FailedBefore(prev, rec, at); r.Attempts != 1 {
		t.Fatalf("%+v", r)
	}
}
