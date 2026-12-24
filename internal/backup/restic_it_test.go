//go:build restic

// Round trip against the real restic binary (PATH, or $RESTIC) and a
// repository in a temp dir. Run: go test -tags restic ./internal/backup
// (on Windows hosts, under WSL: GOOS=linux go test -c -tags restic
// ./internal/backup, then wsl -e ./backup.test -test.v).
package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// itRunner is the real restic. Run as a user that can't make a mount
// namespace (CI's restic job), it reads volumes as backup_allow_symlink_follow
// has it: what these tests check is restic's round trip, and the guard
// against links in a volume is TestVolumeToolsNeverFollowALinkInTheVolume's,
// as root (with restic too, where it is installed).
func itRunner() ExecRunner {
	return ExecRunner{Path: os.Getenv("RESTIC"), AllowSymlinkFollow: os.Geteuid() != 0}
}

func TestBackupAndRestoreRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	root := t.TempDir()
	liveVolume(t, root, 30)
	runner := itRunner()
	var results []Result
	s := NewScheduler(&Restic{Runner: runner, DataRoot: root}, newFakeExec(), root, filepath.Join(root, "state"),
		func(_ context.Context, r Result) error { results = append(results, r); return nil })
	s.Logf = t.Logf
	target := model.BackupTarget{Name: LocalTarget, Repo: LocalRepo, Password: localPassword}
	job := volJob(target)

	if rs := s.Backup(ctx, job); len(rs) != 1 || !rs[0].OK || rs[0].SizeBytes <= 0 {
		t.Fatalf("backup = %+v", rs)
	}
	if _, err := os.Stat(filepath.Join(root, "backups", "restic", "config")); err != nil {
		t.Fatalf("repository not created under the data root: %v", err)
	}
	// A second backup reuses the repository and keeps within retention.
	if rs := s.Backup(ctx, job); !rs[0].OK {
		t.Fatalf("second backup = %+v", rs)
	}
	if rs := s.Check(ctx, job, false); !rs[0].OK {
		t.Fatalf("check = %+v", rs)
	}
	if rs := s.Check(ctx, job, true); !rs[0].OK {
		t.Fatalf("full check = %+v", rs)
	}

	// A wrong password fails without echoing it.
	bad := target
	bad.Password = "wr0ng-p4ssword-value"
	s2 := NewScheduler(&Restic{Runner: runner, DataRoot: root}, newFakeExec(), root, filepath.Join(root, "state2"),
		func(context.Context, Result) error { return nil })
	rs := s2.Backup(ctx, volJob(bad))
	if rs[0].OK || strings.Contains(rs[0].Error, bad.Password) || strings.Contains(rs[0].Error, localPassword) {
		t.Fatalf("backup with a wrong password = %+v", rs)
	}
	t.Logf("wrong password: %s", rs[0].Error)
}

// A full check in batches against real restic: every batch restores only
// its own files (names with pattern characters included) from the listed
// snapshot.
func TestFullCheckInBatches(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	root := t.TempDir()
	dir := liveVolume(t, root, 20)
	for _, name := range []string{"a*b.bin", "c[d].bin", "e?f.bin"} {
		if err := os.WriteFile(filepath.Join(dir, "sub", name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runner := itRunner()
	s := NewScheduler(&Restic{Runner: runner, DataRoot: root}, newFakeExec(), root, filepath.Join(root, "state"),
		func(context.Context, Result) error { return nil })
	s.Logf = t.Logf
	target := model.BackupTarget{Name: LocalTarget, Repo: LocalRepo, Password: localPassword}
	job := volJob(target)
	if rs := s.Backup(ctx, job); !rs[0].OK {
		t.Fatalf("backup = %+v", rs)
	}
	s.batch = batchLimits{Bytes: 1 << 30, Files: 4, Args: 1 << 20}
	if rs := s.Check(ctx, job, true); !rs[0].OK {
		t.Fatalf("full check in batches = %+v", rs)
	}
}
