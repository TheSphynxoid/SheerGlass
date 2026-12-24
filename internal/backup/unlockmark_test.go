package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A restic command cut short marks its repository in the agent's state
// (UnlockFile), so the next command there removes stale locks first after a
// restart too; once that unlock went through, the mark goes. The file names
// the repository by its keyed name only, never by the repository or its
// password.
func TestUnlockMarkOutlivesARestart(t *testing.T) {
	state := t.TempDir()
	names, err := RepoNamer(state)
	if err != nil {
		t.Fatal(err)
	}
	target := model.BackupTarget{Name: "offsite", Repo: "sftp:backup@offsite:/srv/restic", Password: offboxPassword}
	f := newFakeRunner()
	f.inited[target.Repo] = true
	r := &Restic{Runner: f, DataRoot: t.TempDir(), Names: names, StateDir: state}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.run(ctx, target, []string{"snapshots"}, nil, nil); err == nil {
		t.Fatal("a command whose job ended went through")
	}
	b, err := os.ReadFile(filepath.Join(state, UnlockFile))
	if err != nil {
		t.Fatalf("the mark is not kept: %v", err)
	}
	if strings.Contains(string(b), "offsite") || strings.Contains(string(b), offboxPassword) || !strings.Contains(string(b), names.Name(target.Repo)) {
		t.Errorf("the mark holds %q, want the repository's keyed name only", b)
	}

	// The agent starts again.
	f2 := newFakeRunner()
	f2.inited[target.Repo] = true
	again := &Restic{Runner: f2, DataRoot: r.DataRoot, Names: names, StateDir: state}
	if err := again.run(context.Background(), target, []string{"snapshots"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	calls := f2.all()
	if len(calls) != 2 || calls[0].args[0] != "unlock" || calls[0].repo != target.Repo || calls[1].args[0] != "snapshots" {
		t.Fatalf("after the restart restic ran %+v, want unlock, then the command", calls)
	}
	if b, err := os.ReadFile(filepath.Join(state, UnlockFile)); err == nil && strings.Contains(string(b), names.Name(target.Repo)) {
		t.Errorf("the mark stays after the unlock: %q", b)
	}
	f3 := newFakeRunner()
	f3.inited[target.Repo] = true
	third := &Restic{Runner: f3, DataRoot: r.DataRoot, Names: names, StateDir: state}
	if err := third.run(context.Background(), target, []string{"snapshots"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if calls := f3.all(); len(calls) != 1 {
		t.Errorf("once unlocked, the next start ran %+v", calls)
	}
}
