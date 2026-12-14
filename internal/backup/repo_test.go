package backup

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A relative repository path lies under the data root; one that would
// leave it is refused on the node, before restic runs.
func TestRelativeRepoStaysUnderDataRoot(t *testing.T) {
	root := t.TempDir()
	r := &Restic{Runner: runnerFunc(func(context.Context, Cmd) error {
		t.Fatal("restic ran")
		return nil
	}), DataRoot: root}
	for _, repo := range []string{"../x", "a/../../x", "..", "a/../.."} {
		if got, err := r.Repo(model.BackupTarget{Name: "t", Repo: repo}); err == nil {
			t.Errorf("Repo(%q) = %q, want an error", repo, got)
		}
		if err := r.Ensure(context.Background(), model.BackupTarget{Name: "t", Repo: repo, Password: "pw"}); err == nil {
			t.Errorf("Ensure(%q) ran", repo)
		}
	}
	for repo, want := range map[string]string{
		"backups/x":        filepath.Join(root, "backups", "x"),
		"a/../b":           filepath.Join(root, "b"),
		"/srv/restic":      "/srv/restic",
		"sftp:u@h:/srv/r":  "sftp:u@h:/srv/r",
		"rest:https://h/r": "rest:https://h/r",
	} {
		if got, err := r.Repo(model.BackupTarget{Name: "t", Repo: repo}); err != nil || got != want {
			t.Errorf("Repo(%q) = %q, %v; want %q", repo, got, err, want)
		}
	}
}

type runnerFunc func(context.Context, Cmd) error

func (f runnerFunc) Run(ctx context.Context, c Cmd) error { return f(ctx, c) }
