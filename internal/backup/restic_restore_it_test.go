//go:build restic

// End-to-end restores against the real restic binary (PATH, or $RESTIC):
// the state backup's recovery key, and a volume put back from its backup.
// Run: go test -tags restic ./internal/backup
package backup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A state backup to a real repository adds the recovery key's restic key;
// on a "new box" the recovery key alone restores the state database, and a
// repository whose only key is the owner's opens with that one.
func TestRealResticStateRestoreWithTheRecoveryKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	runner := ExecRunner{Path: os.Getenv("RESTIC")}
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"), store.Options{Master: testMaster})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	repo := filepath.Join(dir, "offsite")
	target := model.BackupTarget{Name: "offsite", Repo: repo, Password: offboxPassword, Offbox: true}
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	var rec []Result
	self := &Self{Store: st, Restic: &Restic{Runner: runner}, TempDir: tmp, Org: "default", Master: testMaster,
		Target: func(context.Context) (*model.BackupTarget, error) { t := target; return &t, nil },
		Record: func(_ context.Context, r Result) error { rec = append(rec, r); return nil }}
	for i := range 2 { // the second run finds the key already there
		if res, _ := self.Once(ctx); !res.OK {
			t.Fatalf("state backup %d = %+v", i, res)
		}
	}
	var keys bytes.Buffer
	if err := runner.Run(ctx, Cmd{Args: []string{"key", "list", "--json"}, Env: map[string]string{"RESTIC_REPOSITORY": repo, "RESTIC_PASSWORD": offboxPassword}, Stdout: &keys}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(keys.String(), `"id"`); n != 2 {
		t.Fatalf("the repository has %d keys, want the owner's and the recovery key's: %s", n, keys.String())
	}

	dst := filepath.Join(t.TempDir(), "state.db")
	snap, err := RestoreSelf(ctx, &Restic{Runner: runner}, repo, testMaster, "", "default", "", dst)
	if err != nil {
		t.Fatalf("restore with the recovery key: %v", err)
	}
	if !ValidSnapshotID(snap.ID) {
		t.Errorf("snapshot %+v", snap)
	}
	restored, err := store.Open(dst, store.Options{Master: testMaster})
	if err != nil {
		t.Fatalf("the restored database does not open: %v", err)
	}
	restored.Close()

	// Another master key opens nothing and leaves nothing behind.
	other := bytes.Repeat([]byte{9}, 32)
	dst2 := filepath.Join(t.TempDir(), "state.db")
	if _, err := RestoreSelf(ctx, &Restic{Runner: runner}, repo, other, "", "default", "", dst2); err == nil {
		t.Fatal("restored with another master key")
	} else if strings.Contains(err.Error(), offboxPassword) {
		t.Fatalf("error carries the password: %v", err)
	}
	if _, err := os.Stat(dst2); !os.IsNotExist(err) {
		t.Errorf("a failed restore left %s", dst2)
	}
	// The owner's own password still opens it.
	dst3 := filepath.Join(t.TempDir(), "state.db")
	if _, err := RestoreSelf(ctx, &Restic{Runner: runner}, repo, other, offboxPassword, "default", snap.ID[:8], dst3); err != nil {
		t.Fatalf("restore with the owner's password: %v", err)
	}
}

// A volume backed up to a real repository, then emptied, comes back from
// its backup with every file (rsync faked; restic real).
func TestRealResticVolumeRestoreFromBackup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	root := t.TempDir()
	live := liveVolume(t, root, 30)
	runner := ExecRunner{Path: os.Getenv("RESTIC")}
	var imports []ImportResult
	s := NewScheduler(&Restic{Runner: runner, DataRoot: root}, newFakeExec(), root, filepath.Join(root, "state"),
		func(context.Context, Result) error { return nil })
	s.Logf, s.Rsync = t.Logf, &fakeRsync{}
	s.OwnTree = func(string, int, int) error { return nil }
	s.BoundDirs = func(context.Context) ([]string, error) { return nil, nil }
	s.ReportImport = func(_ context.Context, r ImportResult) error { imports = append(imports, r); return nil }
	target := model.BackupTarget{Name: LocalTarget, Repo: LocalRepo, Password: localPassword}
	job := volJob(target)
	if rs := s.Backup(ctx, job); len(rs) != 1 || !rs[0].OK {
		t.Fatalf("backup = %+v", rs)
	}
	files, size, err := tree(ctx, live)
	if err != nil {
		t.Fatal(err)
	}
	// Lose the volume's contents, keep its directory (a redeploy makes it).
	if err := os.RemoveAll(live); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(live, 0o755); err != nil {
		t.Fatal(err)
	}
	s.SetJobs([]model.BackupJob{job})
	s.Request(Request{ID: "im-1", App: job.App, Resource: job.Resource, Kind: KindImport,
		Import: &ImportSpec{Kind: ImportVolume, FromBackup: LocalTarget}})
	s.Tick(ctx)
	if len(imports) != 1 || !imports[0].OK || imports[0].Files != files || imports[0].Bytes != size || !ValidSnapshotID(imports[0].Snapshot) {
		t.Fatalf("restore = %+v, want %d files and %d bytes", imports, files, size)
	}
	es, _ := os.ReadDir(root)
	for _, e := range es {
		if strings.HasPrefix(e.Name(), restoreScratchPrefix) {
			t.Errorf("scratch directory %s left", e.Name())
		}
	}
}
