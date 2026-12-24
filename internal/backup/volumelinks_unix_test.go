//go:build unix

package backup

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/nofollow"
)

// Where a node can't keep a command on a volume from following links (a
// kernel older than nosymfollow, or no mount namespace for the agent), the
// command is refused and never runs, with the reason and the way to allow
// it; agent.yaml's backup_allow_symlink_follow runs it as before.
func TestVolumeCommandRefusedWhereLinksCantBeKeptOut(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	mark := filepath.Join(dir, "ran")
	run := func(r ExecRunner) error {
		return r.Run(context.Background(), Cmd{Args: []string{"-c", `echo ran > "$0"`, mark}, Volume: dir, VolumeWrite: true})
	}
	cases := map[string]func(ctx context.Context, dir string, write bool, path string, args ...string) (*exec.Cmd, error){
		"an old kernel": func(ctx context.Context, _ string, _ bool, _ string, _ ...string) (*exec.Cmd, error) {
			return exec.CommandContext(ctx, sh, "-c", `echo "`+nofollow.HelperName+`: the kernel can't mount it without following links" >&2; exit 87`), nil
		},
		"a failed mount": func(ctx context.Context, _ string, _ bool, _ string, _ ...string) (*exec.Cmd, error) {
			return exec.CommandContext(ctx, sh, "-c", `echo "`+nofollow.HelperName+`: mount: operation not permitted" >&2; exit 88`), nil
		},
		"no namespace": func(ctx context.Context, _ string, _ bool, _ string, _ ...string) (*exec.Cmd, error) {
			return exec.CommandContext(ctx, filepath.Join(dir, "no-such-helper")), nil
		},
		"no Linux": func(context.Context, string, bool, string, ...string) (*exec.Cmd, error) {
			return nil, nofollow.ErrUnsupported
		},
	}
	for name, fake := range cases {
		t.Run(name, func(t *testing.T) {
			old := confine
			confine = fake
			t.Cleanup(func() { confine = old })
			os.Remove(mark)
			err := run(ExecRunner{Path: sh})
			if err == nil || !strings.Contains(err.Error(), "backup_allow_symlink_follow: true") || !strings.Contains(err.Error(), dir) {
				t.Fatalf("refusal = %v, want the volume and the way to allow it named", err)
			}
			if _, err := os.Stat(mark); err == nil {
				t.Fatal("the command ran")
			}
			if err := run(ExecRunner{Path: sh, AllowSymlinkFollow: true}); err != nil {
				t.Fatalf("allowed in agent.yaml: %v", err)
			}
			if _, err := os.Stat(mark); err != nil {
				t.Fatalf("allowed in agent.yaml, the command did not run: %v", err)
			}
		})
	}

	// A command that ran and failed is the command's own failure, never a
	// reason to run it again without the guard.
	old := confine
	confine = func(ctx context.Context, _ string, _ bool, _ string, _ ...string) (*exec.Cmd, error) {
		return exec.CommandContext(ctx, sh, "-c", `echo "rsync: some files vanished" >&2; exit 24`), nil
	}
	t.Cleanup(func() { confine = old })
	os.Remove(mark)
	if err := run(ExecRunner{Path: sh, AllowSymlinkFollow: true}); err == nil || !strings.Contains(err.Error(), "vanished") {
		t.Fatalf("failure = %v", err)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("a failed command was run again without the guard")
	}
}
