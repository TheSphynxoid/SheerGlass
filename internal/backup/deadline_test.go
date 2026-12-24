package backup

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	sgclock "github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// hangingExec is fakeExec, but a command in a container named in hang
// waits until its ctx ends, as pg_dump waits for a lock another session
// holds. Each such command's container is sent on started once it waits.
type hangingExec struct {
	*fakeExec
	hang    map[string]bool
	started chan string
}

func (h *hangingExec) Exec(ctx context.Context, container string, cmd []string, stdout io.Writer) error {
	if h.hang[container] {
		h.fakeExec.mu.Lock()
		h.fakeExec.calls = append(h.fakeExec.calls, execCall{container: container, cmd: slices.Clone(cmd)})
		h.fakeExec.mu.Unlock()
		h.started <- container
		<-ctx.Done()
		return ctx.Err()
	}
	return h.fakeExec.Exec(ctx, container, cmd, stdout)
}

// hangingRunner is fakeRunner, but a restic backup of a path in hang waits
// until its ctx ends, as restic reading a huge sparse file does.
type hangingRunner struct {
	*fakeRunner
	hang    map[string]bool
	started chan string
}

func (h *hangingRunner) Run(ctx context.Context, c Cmd) error {
	if len(c.Args) > 0 && c.Args[0] == "backup" {
		for _, a := range c.Args {
			if h.hang[a] {
				h.started <- a
				<-ctx.Done()
				return ctx.Err()
			}
		}
	}
	return h.fakeRunner.Run(ctx, c)
}

func shopJob(kind string) model.BackupJob {
	j := pgJob()
	if kind == model.BackupVolume {
		j = volJob()
	}
	j.App, j.Container, j.User, j.Database = "shop", "sg-shop-db", "shop", "shop"
	if kind == model.BackupVolume {
		j.Path = "default/shop/media"
	}
	return j
}

// pg_dump waits a bounded time for the locks it takes: a table another
// session keeps locked ends the dump, never waits for it.
func TestDumpWaitsABoundedTimeForLocks(t *testing.T) {
	h := newHarness(t)
	if rs := h.s.Backup(context.Background(), pgJob()); len(rs) != 1 || !rs[0].OK {
		t.Fatalf("results = %+v", rs)
	}
	ex := h.ex.all()
	if len(ex) != 1 || !slices.Contains(ex[0].cmd, "--lock-wait-timeout=600000") {
		t.Fatalf("pg_dump argv %q has no --lock-wait-timeout of 10 minutes", ex[0].cmd)
	}
}

// One backup that never ends is stopped at the node's time limit, reported
// as failed with that reason, and the next app's backup runs after it.
func TestABackupThatNeverEndsIsStoppedAndTheNextRuns(t *testing.T) {
	for _, kind := range []string{model.BackupPostgres, model.BackupVolume} {
		t.Run(kind, func(t *testing.T) {
			h := newHarness(t)
			clk := sgclock.NewFake(time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC))
			h.s.Clock = clk
			h.s.JobTimeout = 2 * time.Hour
			started := make(chan string, 4)
			stuck := pgJob()
			switch kind {
			case model.BackupPostgres:
				h.s.Exec = &hangingExec{fakeExec: h.ex, hang: map[string]bool{stuck.Container: true}, started: started}
			case model.BackupVolume:
				stuck = volJob()
				dir, err := volumeDir(h.root, stuck)
				if err != nil {
					t.Fatal(err)
				}
				h.s.Restic.Runner = &hangingRunner{fakeRunner: h.r, hang: map[string]bool{dir: true}, started: started}
			}
			next := shopJob(model.BackupPostgres)
			h.s.SetJobs([]model.BackupJob{stuck, next})
			h.s.Request(Request{ID: "r1", Org: stuck.Org, App: stuck.App, Resource: stuck.Resource, Kind: KindBackup})
			h.s.Request(Request{ID: "r2", Org: next.Org, App: next.App, Resource: next.Resource, Kind: KindBackup})
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.s.Tick(context.Background())
			}()
			<-started
			clk.BlockUntil(1)
			clk.Advance(2 * time.Hour)
			<-done

			var stuckR, nextR *Result
			for _, r := range h.reported() {
				switch r.App {
				case stuck.App:
					stuckR = &r
				case next.App:
					nextR = &r
				}
			}
			if stuckR == nil || stuckR.OK || !strings.Contains(stuckR.Error, "2h0m0s") || !strings.Contains(stuckR.Error, "backup_timeout") {
				t.Errorf("the stuck backup's result = %+v, want failed at the time limit, naming it", stuckR)
			}
			if nextR == nil || !nextR.OK {
				t.Errorf("the next app's backup = %+v, want it run and ok", nextR)
			}
		})
	}
}

// pg_dump runs in its container under timeout, set to what is left of its
// job's time: a dump the node stops waiting for ends there too, and holds no
// snapshot or lock in the database after its job.
func TestDumpEndsInItsContainerAtItsJobsDeadline(t *testing.T) {
	h := newHarness(t)
	h.s.Clock = sgclock.NewFake(time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC))
	h.s.JobTimeout = 2 * time.Hour
	if rs := h.s.Backup(context.Background(), pgJob()); len(rs) != 1 || !rs[0].OK {
		t.Fatalf("results = %+v", rs)
	}
	ex := h.ex.all()
	if len(ex) != 1 || len(ex[0].cmd) < 3 || !slices.Equal(ex[0].cmd[:3], []string{"timeout", "7200", "pg_dump"}) {
		t.Fatalf("argv %q: want pg_dump under timeout 7200", ex[0].cmd)
	}
}

// A restic command the node cut short leaves its lock in the repository:
// the next command there removes the stale locks first (restic unlock).
func TestResticCutShortIsUnlockedBeforeTheNextCommand(t *testing.T) {
	h := newHarness(t)
	clk := sgclock.NewFake(time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC))
	h.s.Clock = clk
	h.s.JobTimeout = 2 * time.Hour
	started := make(chan string, 4)
	stuck := volJob()
	dir, err := volumeDir(h.root, stuck)
	if err != nil {
		t.Fatal(err)
	}
	h.s.Restic.Runner = &hangingRunner{fakeRunner: h.r, hang: map[string]bool{dir: true}, started: started}
	next := shopJob(model.BackupPostgres)
	h.s.SetJobs([]model.BackupJob{stuck, next})
	h.s.Request(Request{ID: "r1", Org: stuck.Org, App: stuck.App, Resource: stuck.Resource, Kind: KindBackup})
	h.s.Request(Request{ID: "r2", Org: next.Org, App: next.App, Resource: next.Resource, Kind: KindBackup})
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.s.Tick(context.Background())
	}()
	<-started
	clk.BlockUntil(1)
	clk.Advance(2 * time.Hour)
	<-done
	var after []string
	for _, c := range h.r.all() {
		after = append(after, c.args[0])
	}
	i := slices.Index(after, "unlock")
	j := slices.Index(after, "backup")
	if i < 0 || (j >= 0 && j < i) {
		t.Fatalf("restic commands after the cut-short backup: %q; want unlock before the next backup", after)
	}
	for _, c := range h.r.all() {
		if c.args[0] == "unlock" && slices.Contains(c.args, "--remove-all") {
			t.Errorf("unlock %q removes live locks too", c.args)
		}
	}
}
