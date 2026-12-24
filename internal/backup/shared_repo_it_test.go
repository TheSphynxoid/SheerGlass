//go:build restic

// Two nodes backing up to one repository, against the real restic binary
// (PATH, or $RESTIC). Run: go test -tags restic ./internal/backup
package backup

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// heldDump is a pg_dump that writes part of a dump, then waits for release
// before it ends: restic's backup of it holds its lock on the repository
// until then.
type heldDump struct {
	*fakeExec
	started chan struct{}
	release chan struct{}
}

func (h *heldDump) Exec(ctx context.Context, container string, cmd []string, stdout io.Writer) error {
	// The dump runs under timeout(1): pg_dump is not the first word.
	if !slices.Contains(cmd, "pg_dump") {
		return h.fakeExec.Exec(ctx, container, cmd, stdout)
	}
	if _, err := io.WriteString(stdout, dumpBytes); err != nil {
		return err
	}
	close(h.started)
	select {
	case <-h.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// signalRunner tells when a subcommand starts.
type signalRunner struct {
	Runner
	sub     string
	started chan struct{}
}

func (s *signalRunner) Run(ctx context.Context, c Cmd) error {
	if c.Args[0] == s.sub {
		select {
		case <-s.started:
		default:
			close(s.started)
		}
	}
	return s.Runner.Run(ctx, c)
}

// locked reports whether repo holds a lock file.
func locked(repo string) bool {
	es, err := os.ReadDir(filepath.Join(repo, "locks"))
	return err == nil && len(es) > 0
}

// TestTwoNodesShareARepository runs node A's backup of a database, held
// open (its lock held), while node B backs a volume up to the same
// repository and then prunes it. B's forget and prune need the repository
// to themselves: with --retry-lock they wait for A instead of failing.
func TestTwoNodesShareARepository(t *testing.T) {
	for _, tc := range []struct {
		name      string
		retryLock time.Duration
		wantOK    bool
	}{
		{"waiting for the lock", time.Minute, true},
		{"without waiting, the other node's backup fails", -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			root := t.TempDir()
			shared := model.BackupTarget{Name: "r2", Repo: filepath.Join(root, "shared"), Password: offboxPassword, Offbox: true}
			real := ExecRunner{Path: os.Getenv("RESTIC")}
			report := func(context.Context, Result) error { return nil }

			rootA := filepath.Join(root, "a")
			exA := &heldDump{fakeExec: newFakeExec(), started: make(chan struct{}), release: make(chan struct{})}
			a := NewScheduler(&Restic{Runner: real, DataRoot: rootA, RetryLock: tc.retryLock}, exA, rootA, filepath.Join(rootA, "state"), report)
			a.Logf = t.Logf

			rootB := filepath.Join(root, "b")
			liveVolume(t, rootB, 20)
			sig := &signalRunner{Runner: real, sub: "forget", started: make(chan struct{})}
			b := NewScheduler(&Restic{Runner: sig, DataRoot: rootB, RetryLock: tc.retryLock}, newFakeExec(), rootB, filepath.Join(rootB, "state"), report)
			b.Logf = t.Logf
			// The repository exists before either node uses it.
			if err := b.Restic.Ensure(ctx, shared); err != nil {
				t.Fatal(err)
			}

			doneA := make(chan []Result, 1)
			go func() { doneA <- a.Backup(ctx, pgJob(shared)) }()
			<-exA.started
			testwait.For(t, "node A's backup to lock the repository", func() bool { return locked(shared.Repo) })

			doneB := make(chan []Result, 1)
			go func() { doneB <- b.Backup(ctx, volJob(shared)) }()
			select {
			case <-sig.started: // B's backup is stored; its forget needs A gone
			case rs := <-doneB:
				doneB <- rs // B failed before its forget; checked below
			}
			if tc.wantOK {
				close(exA.release)
			}
			rsB := <-doneB
			if !tc.wantOK {
				close(exA.release)
			}
			rsA := <-doneA
			if !rsA[0].OK {
				t.Fatalf("node A's backup = %+v", rsA)
			}
			if rsB[0].OK != tc.wantOK {
				t.Fatalf("node B's backup = %+v, want OK %v", rsB, tc.wantOK)
			}
			if !tc.wantOK {
				if !strings.Contains(rsB[0].Error, "lock") {
					t.Errorf("node B failed with %q, want a lock error", rsB[0].Error)
				}
				return
			}
			if rsB[0].SizeBytes <= 0 {
				t.Errorf("node B's size = %d", rsB[0].SizeBytes)
			}

			// B's weekly prune waits out A's next backup the same way.
			exA.started, exA.release = make(chan struct{}), make(chan struct{})
			go func() { doneA <- a.Backup(ctx, pgJob(shared)) }()
			<-exA.started
			testwait.For(t, "node A's backup to lock the repository", func() bool { return locked(shared.Repo) })
			pruned := make(chan error, 1)
			go func() { pruned <- b.Restic.Prune(ctx, shared) }()
			close(exA.release)
			if err := <-pruned; err != nil {
				t.Fatalf("prune while node A backs up: %v", err)
			}
			if rs := <-doneA; !rs[0].OK {
				t.Fatalf("node A's second backup = %+v", rs)
			}
			// And both nodes' checks pass on the shared repository.
			if rs := b.Check(ctx, volJob(shared), false); !rs[0].OK {
				t.Fatalf("node B's check = %+v", rs)
			}
			exA.started = make(chan struct{})
			if rs := a.Check(ctx, pgJob(shared), false); !rs[0].OK {
				t.Fatalf("node A's check = %+v", rs)
			}
		})
	}
}
