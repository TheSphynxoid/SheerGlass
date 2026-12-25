package backup

import (
	"context"
	"fmt"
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

// markReader is a Runner that reads UnlockFile while each command runs, and
// ends "snapshots" as a restic killed by a signal does (its job's context
// alive).
type markReader struct {
	*fakeRunner
	state  string
	during []string
}

func (m *markReader) Run(ctx context.Context, c Cmd) error {
	if c.Args[0] != "version" {
		b, _ := os.ReadFile(filepath.Join(m.state, UnlockFile))
		m.during = append(m.during, c.Args[0]+" "+string(b))
	}
	if err := m.fakeRunner.Run(ctx, c); err != nil {
		return err
	}
	if c.Args[0] == "snapshots" {
		return fmt.Errorf("restic snapshots: %w", signalled{})
	}
	return nil
}

// signalled is the exit of a process a signal ended, as *exec.ExitError
// tells it.
type signalled struct{}

func (signalled) Error() string { return "signal: killed" }
func (signalled) Exited() bool  { return false }

// The mark is written before a restic command starts, and taken away only
// once it ends well: a restic killed while it holds the lock (the OOM
// killer, the agent or the box gone) leaves the mark, and the next command
// there removes the stale lock first.
func TestUnlockMarkIsKeptUntilACommandEndsWell(t *testing.T) {
	state := t.TempDir()
	names, err := RepoNamer(state)
	if err != nil {
		t.Fatal(err)
	}
	target := model.BackupTarget{Name: "offsite", Repo: "sftp:backup@offsite:/srv/restic", Password: offboxPassword}
	key := names.Name(target.Repo)
	m := &markReader{fakeRunner: newFakeRunner(), state: state}
	m.inited[target.Repo] = true
	r := &Restic{Runner: m, DataRoot: t.TempDir(), Names: names, StateDir: state}
	if err := r.run(context.Background(), target, []string{"snapshots"}, nil, nil); err == nil {
		t.Fatal("the killed command went through")
	}
	if len(m.during) != 1 || !strings.Contains(m.during[0], key) {
		t.Errorf("while restic ran the mark was %q, want it there", m.during)
	}
	if b, err := os.ReadFile(filepath.Join(state, UnlockFile)); err != nil || !strings.Contains(string(b), key) {
		t.Errorf("after restic was killed the mark is %q, %v", b, err)
	}

	// The agent starts again: unlock first, then the command, which ends
	// well and takes the mark away.
	f2 := newFakeRunner()
	f2.inited[target.Repo] = true
	again := &Restic{Runner: f2, DataRoot: r.DataRoot, Names: names, StateDir: state}
	if err := again.run(context.Background(), target, []string{"forget"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if calls := f2.all(); len(calls) != 2 || calls[0].args[0] != "unlock" || calls[1].args[0] != "forget" {
		t.Fatalf("after the restart restic ran %+v, want unlock, then the command", calls)
	}
	if b, _ := os.ReadFile(filepath.Join(state, UnlockFile)); strings.Contains(string(b), key) {
		t.Errorf("the mark stays after a command that ended well: %q", b)
	}
}
