package backup

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// endsWith reports whether args end with tail: the end of a call's argv, where the lock flags go.
func endsWith(args []string, tail ...string) bool {
	return len(args) >= len(tail) && slices.Equal(args[len(args)-len(tail):], tail)
}

func TestRetryLockOnlyWithARecentRestic(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		wait    time.Duration
		want    []string // the flags every call ends with; nil for none
	}{
		{"0.16", "restic 0.16.4 compiled with go1.22.2 on linux/amd64\n", 0, []string{"--retry-lock", "1h0m0s"}},
		{"0.17 with a set wait", "restic 0.17.3 compiled with go1.23.3 on linux/amd64\n", 90 * time.Second, []string{"--retry-lock", "1m30s"}},
		{"1.0", "restic 1.0.0 compiled with go1.26.0 on linux/amd64\n", 0, []string{"--retry-lock", "1h0m0s"}},
		{"0.14 has no --retry-lock", "restic 0.14.0 compiled with go1.19 on linux/amd64\n", 0, nil},
		{"unreadable", "something else\n", 0, nil},
		{"never waits", "restic 0.16.4 compiled with go1.22.2 on linux/amd64\n", -1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.s.Restic.RetryLock = tc.wait
			h.r.out["version"] = tc.version
			h.r.out["stats"] = `{"total_size":10}`
			h.s.Backup(context.Background(), volJob(localTarget, offboxTarget))
			h.s.Check(context.Background(), volJob(localTarget, offboxTarget), false)
			calls := h.r.all()
			if len(calls) < 8 {
				t.Fatalf("calls = %+v", calls)
			}
			for _, c := range calls {
				has := slices.Contains(c.args, "--retry-lock")
				if tc.want == nil && has || tc.want != nil && !endsWith(c.args, tc.want...) {
					t.Errorf("restic %q, want it to end with %q", c.args, tc.want)
				}
			}
			if tc.wait >= 0 && h.r.versions != 1 {
				t.Errorf("restic version ran %d times, want once", h.r.versions)
			}
		})
	}
}

func TestParseVersion(t *testing.T) {
	for in, want := range map[string][2]int{
		"restic 0.16.4 compiled with go1.22.2 on linux/amd64": {0, 16},
		"restic 0.9.6 compiled with go1.13":                   {0, 9},
		"0.17.0":                                              {0, 17},
		"restic v1.2.3":                                       {1, 2},
	} {
		if got, ok := parseVersion(in); !ok || got != want {
			t.Errorf("parseVersion(%q) = %v %v, want %v", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "restic", "restic x.y", "restic 0.0.1", "restic 1"} {
		if got, ok := parseVersion(in); ok {
			t.Errorf("parseVersion(%q) = %v, want unreadable", in, got)
		}
	}
}

func TestSummaryWriterReadsAddedBytes(t *testing.T) {
	status := `{"message_type":"status","percent_done":0.5,"total_bytes":100}` + "\n"
	for _, tc := range []struct {
		name   string
		chunks []string
		want   int64
	}{
		{"uncompressed (restic 0.16)", []string{status, `{"message_type":"summary","data_added":3000421,"total_bytes_processed":3000000}` + "\n"}, 3000421},
		{"packed preferred (restic 0.17)", []string{`{"message_type":"summary","data_added":900,"data_added_packed":400}` + "\n"}, 400},
		{"split across writes", []string{`{"message_type":"summ`, `ary","data_ad`, `ded":77}`, "\n"}, 77},
		{"no final newline", []string{status, `{"message_type":"summary","data_added":5}`}, 5},
		{"no summary", []string{status, status}, 0},
		{"an overlong line is skipped", []string{`{"message_type":"summary","data_added":9,"x":"` + strings.Repeat("a", maxJSONLine) + `"}` + "\n",
			`{"message_type":"summary","data_added":12}` + "\n"}, 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var w summaryWriter
			for _, c := range tc.chunks {
				if n, err := w.Write([]byte(c)); n != len(c) || err != nil {
					t.Fatalf("Write = %d, %v", n, err)
				}
			}
			if got := w.added(); got != tc.want {
				t.Errorf("added = %d, want %d", got, tc.want)
			}
			if cap(w.line) > 2*maxJSONLine {
				t.Errorf("held %d bytes", cap(w.line))
			}
		})
	}
}

func TestBackupSizeMeasuredWeeklyAndAddedBetween(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 12, 1, 3, 0, 0, 0, time.Local)}
	h.s.Now = c.now
	h.r.out["stats"] = `{"total_size":1000}`
	h.r.out["backup"] = `{"message_type":"summary","data_added":50}` + "\n"
	sizes := func() []int64 {
		var out []int64
		for _, r := range h.reported() {
			out = append(out, r.SizeBytes)
		}
		return out
	}
	h.s.Backup(ctx, pgJob()) // first backup: measured
	for d := 1; d <= 3; d++ {
		c.set(c.now().Add(24 * time.Hour))
		h.s.Backup(ctx, pgJob())
	}
	if got := sizes(); !slices.Equal(got, []int64{1000, 1050, 1100, 1150}) {
		t.Fatalf("sizes = %v, want the measurement then 50 more a night", got)
	}
	if n := len(h.r.sub("stats")); n != 1 {
		t.Fatalf("stats ran %d times in four nights, want once", n)
	}
	// A week after the measurement, it is measured again.
	h.r.out["stats"] = `{"total_size":1020}`
	c.set(time.Date(2026, 12, 8, 3, 0, 0, 0, time.Local))
	h.s.Backup(ctx, pgJob())
	if got := sizes(); got[len(got)-1] != 1020 || len(h.r.sub("stats")) != 2 {
		t.Fatalf("sizes = %v, stats %d", got, len(h.r.sub("stats")))
	}

	// The state file names repositories by hash, never by their URL.
	b, err := os.ReadFile(filepath.Join(h.root, "state", StateFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "backups/restic") || strings.Contains(string(b), "rest:") {
		t.Errorf("state file names a repository: %s", b)
	}
	var st map[string]jobState
	if err := json.Unmarshal(b, &st); err != nil || len(st[key(pgJob())].Sizes) != 1 {
		t.Errorf("state = %s (%v)", b, err)
	}
}

func TestSizeFailureFailsTheBackupAndMeasuresAgain(t *testing.T) {
	h := newHarness(t)
	h.r.fail["stats"] = "Fatal: unable to create lock in backend"
	if rs := h.s.Backup(context.Background(), pgJob()); rs[0].OK {
		t.Fatalf("backup with a failed size = %+v", rs)
	}
	delete(h.r.fail, "stats")
	h.r.out["stats"] = `{"total_size":7}`
	if rs := h.s.Backup(context.Background(), pgJob()); !rs[0].OK || rs[0].SizeBytes != 7 {
		t.Fatalf("next backup = %+v, want it measured", rs)
	}
}

// subsetSlices are the slices the check calls read, in order.
func subsetSlices(cs []call) []string {
	var out []string
	for _, c := range cs {
		if i := slices.Index(c.args, "--read-data-subset"); i >= 0 {
			out = append(out, c.args[i+1])
		}
	}
	return out
}

func TestWeeklyCheckAndPruneOncePerRepository(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.r.out["dump"] = dumpBytes
	// Four jobs over two repositories (the node's own and one off box).
	vol2 := volJob(localTarget, offboxTarget)
	vol2.Resource, vol2.Path = "thumbs", "default/galerie/thumbs"
	if err := os.MkdirAll(filepath.Join(h.root, "volumes", "default", "galerie", "thumbs"), 0o700); err != nil {
		t.Fatal(err)
	}
	pg2 := pgJob(localTarget, offboxTarget)
	pg2.App, pg2.Container = "shop", "sg-shop-db"
	jobs := []model.BackupJob{pgJob(localTarget, offboxTarget), volJob(localTarget, offboxTarget), vol2, pg2}
	c := &clock{t: time.Date(2026, 12, 5, 2, 59, 0, 0, time.Local)} // Saturday
	h.s.Now = c.now
	h.s.SetJobs(jobs)
	h.s.Tick(ctx)
	c.set(time.Date(2026, 12, 5, 3, 0, 30, 0, time.Local))
	h.s.Tick(ctx) // the nightly backups
	if n := len(h.r.sub("prune")); n != 0 {
		t.Fatalf("the nightly backups pruned %d times", n)
	}
	// Sunday 04:00: every job's check, then one prune per repository.
	c.set(time.Date(2026, 12, 6, 4, 0, 10, 0, time.Local))
	h.s.Tick(ctx)
	nChecks := 0
	for _, k := range kinds(h.reported()) {
		if k == KindCheck {
			nChecks++
		}
	}
	if nChecks != 4*2 { // every job on both targets
		t.Fatalf("ran %q, want 8 checks", kinds(h.reported()))
	}
	checks := h.r.sub("check")
	if len(checks) != 2 || checks[0].repo == checks[1].repo {
		t.Fatalf("check calls = %+v, want one per repository", checks)
	}
	prunes := h.r.sub("prune")
	if len(prunes) != 2 || prunes[0].repo == prunes[1].repo || !slices.Equal(prunes[0].args, []string{"prune"}) {
		t.Fatalf("prune calls = %+v, want one per repository", prunes)
	}
	// The prune comes after the checks.
	all := h.r.all()
	if all[len(all)-1].args[0] != "prune" || all[len(all)-2].args[0] != "prune" {
		t.Errorf("last calls %q, %q: want the prunes last", all[len(all)-2].args, all[len(all)-1].args)
	}
	h.s.Tick(ctx)
	if len(h.r.sub("prune")) != 2 || len(h.r.sub("check")) != 2 {
		t.Errorf("ran again in the same window")
	}

	// The next week, each repository reads its next slice.
	first := subsetSlices(checks)
	c.set(time.Date(2026, 12, 13, 4, 0, 10, 0, time.Local))
	h.s.Tick(ctx)
	next := subsetSlices(h.r.sub("check"))[2:]
	for i := range first {
		if n, m := sliceOf(t, first[i]), sliceOf(t, next[i]); m != n%RepoCheckSlices+1 {
			t.Errorf("slices %s then %s, want the next one", first[i], next[i])
		}
	}
	if len(h.r.sub("prune")) != 4 {
		t.Errorf("prunes after two weeks = %d, want 4", len(h.r.sub("prune")))
	}
}

// sliceOf is n of "n/12".
func sliceOf(t *testing.T, s string) int {
	t.Helper()
	a, b, _ := strings.Cut(s, "/")
	n, err := strconv.Atoi(a)
	if err != nil || b != strconv.Itoa(RepoCheckSlices) {
		t.Fatalf("slice %q", s)
	}
	return n
}

func TestRepoCheckSlicesWrapAround(t *testing.T) {
	h := newHarness(t)
	h.r.out["dump"] = dumpBytes
	c := &clock{t: time.Date(2026, 1, 4, 4, 0, 0, 0, time.Local)}
	h.s.Now = c.now
	var got []string
	for range RepoCheckSlices + 1 {
		h.s.Check(context.Background(), pgJob(), false)
		c.set(c.now().Add(7 * 24 * time.Hour))
	}
	got = subsetSlices(h.r.sub("check"))
	if len(got) != RepoCheckSlices+1 || got[0] != got[RepoCheckSlices] {
		t.Fatalf("slices %q: want all twelve, then the first again", got)
	}
	seen := map[string]bool{}
	for _, s := range got[:RepoCheckSlices] {
		seen[s] = true
	}
	if len(seen) != RepoCheckSlices {
		t.Errorf("slices %q: want each of the twelve once", got)
	}
}

func TestOnDemandCheckReadsASliceEvenAfterTheWeeklyOne(t *testing.T) {
	h := newHarness(t)
	h.r.out["dump"] = dumpBytes
	ctx := context.Background()
	h.s.Check(ctx, pgJob(), false)
	h.s.Check(ctx, pgJob(), false) // scheduled, same week: shares the read
	if n := len(h.r.sub("check")); n != 1 {
		t.Fatalf("two scheduled checks in a week read %d slices, want 1", n)
	}
	h.s.SetJobs([]model.BackupJob{pgJob()})
	h.s.Request(Request{ID: "r1", Org: "default", App: "galerie", Resource: "db", Kind: KindCheck})
	h.s.Tick(ctx)
	if n := len(h.r.sub("check")); n != 2 {
		t.Fatalf("an asked-for check read %d slices in all, want a fresh one", n)
	}
}

func TestFailedRepoCheckFailsEveryJobsCheckOnIt(t *testing.T) {
	h := newHarness(t)
	h.r.out["dump"] = dumpBytes
	h.r.fail["check"] = "Fatal: repository contains errors"
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 12, 6, 4, 0, 0, 0, time.Local)}
	h.s.Now = c.now
	h.s.SetJobs([]model.BackupJob{pgJob(), volJob()})
	h.s.load()
	h.s.repoChecked = nil
	a := h.s.check(ctx, pgJob(), false, "")
	b := h.s.check(ctx, volJob(), false, "")
	if a[0].OK || b[0].OK || !strings.Contains(b[0].Error, "contains errors") {
		t.Fatalf("checks = %+v %+v, want both failed", a, b)
	}
	if n := len(h.r.sub("check")); n != 1 {
		t.Errorf("a failing repository was checked %d times in one round", n)
	}
	// The next round tries again.
	delete(h.r.fail, "check")
	if rs := h.s.Check(ctx, pgJob(), false); !rs[0].OK || len(h.r.sub("check")) != 2 {
		t.Errorf("check after the repository was fixed = %+v", rs)
	}
}

func TestMissedPruneRunsAtStartup(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 12, 5, 3, 0, 0, 0, time.Local)}
	h.s.Now = c.now
	h.s.Backup(ctx, pgJob())
	// Never pruned: a new scheduler waits for the weekly window.
	s2 := NewScheduler(h.s.Restic, h.ex, h.root, filepath.Join(h.root, "state"),
		func(context.Context, Result) error { return nil })
	s2.Now = c.now
	s2.SetJobs([]model.BackupJob{pgJob()})
	s2.Tick(ctx)
	if n := len(h.r.sub("prune")); n != 0 {
		t.Fatalf("a never-pruned repository was pruned at startup (%d)", n)
	}
	// Pruned twelve days ago: the next start prunes.
	s2.state[s2.Restic.keyOf(localTarget)].LastPrune = c.now().Add(-12 * 24 * time.Hour)
	if err := s2.save(); err != nil {
		t.Fatal(err)
	}
	s3 := NewScheduler(h.s.Restic, h.ex, h.root, filepath.Join(h.root, "state"),
		func(context.Context, Result) error { return nil })
	s3.Now = c.now
	s3.SetJobs([]model.BackupJob{pgJob()})
	s3.Tick(ctx)
	if n := len(h.r.sub("prune")); n != 1 {
		t.Fatalf("a repository pruned 12 days ago was pruned %d times at startup", n)
	}
	s3.Tick(ctx)
	if n := len(h.r.sub("prune")); n != 1 {
		t.Fatalf("pruned again: %d", n)
	}
}

func TestPruneFailureIsLoggedNotReported(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	var logs []string
	h.s.Logf = func(f string, a ...any) { logs = append(logs, f) }
	h.r.fail["prune"] = "Fatal: unable to create lock in backend: repository is already locked exclusively"
	c := &clock{t: time.Date(2026, 12, 5, 2, 59, 0, 0, time.Local)}
	h.s.Now = c.now
	h.s.SetJobs([]model.BackupJob{pgJob(offboxTarget)})
	h.s.Tick(ctx)
	c.set(time.Date(2026, 12, 5, 3, 0, 30, 0, time.Local))
	h.s.Tick(ctx)
	h.r.out["dump"] = dumpBytes
	c.set(time.Date(2026, 12, 6, 4, 0, 10, 0, time.Local))
	h.s.Tick(ctx)
	for _, r := range h.reported() {
		if !r.OK {
			t.Errorf("result %+v: a prune failure is not a resource's", r)
		}
	}
	if len(h.r.sub("prune")) != 1 || !slices.ContainsFunc(logs, func(s string) bool { return strings.Contains(s, "prune") }) {
		t.Errorf("prunes %d, logs %q", len(h.r.sub("prune")), logs)
	}
	noSecrets(t, h)
}

func TestSelfPrunesWeekly(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"), store.Options{Master: testMaster})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := newFakeRunner()
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)}
	self := &Self{Store: st, Restic: &Restic{Runner: r}, TempDir: tmp, Org: "default", Master: testMaster, Now: c.now,
		Target: func(context.Context) (*model.BackupTarget, error) { t := offboxTarget; return &t, nil },
		Record: func(context.Context, Result) error { return nil }}
	for range 7 {
		if res, _ := self.Once(context.Background()); !res.OK {
			t.Fatalf("self backup = %+v", res)
		}
		c.set(c.now().Add(24 * time.Hour))
	}
	if n := len(r.sub("prune")); n != 1 {
		t.Fatalf("seven daily self backups pruned %d times, want once", n)
	}
	for _, f := range r.sub("forget") {
		if slices.Contains(f.args, "--prune") {
			t.Errorf("forget %q prunes", f.args)
		}
	}
	self.Once(context.Background())
	if n := len(r.sub("prune")); n != 2 {
		t.Errorf("a week on, prunes = %d, want 2", n)
	}
	// A failed prune does not fail the backup.
	r.fail["prune"] = "Fatal: repository is already locked"
	c.set(c.now().Add(8 * 24 * time.Hour))
	if res, _ := self.Once(context.Background()); !res.OK {
		t.Errorf("self backup with a failed prune = %+v", res)
	}
}

func TestVersionWarning(t *testing.T) {
	for v, want := range map[string]string{
		"restic 0.16.4 compiled with go1.22.2 on linux/amd64\n": "",
		"restic 0.18.0 compiled with go1.24.1 on linux/amd64\n": "",
		"restic 0.14.0 compiled with go1.19 on linux/amd64\n":   "restic 0.14 has no --retry-lock",
		"": "could not be read",
	} {
		r := newFakeRunner()
		r.out["version"] = v
		got := (&Restic{Runner: r}).VersionWarning(context.Background())
		if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
			t.Errorf("version %q: warning %q, want %q", v, got, want)
		}
	}
}
