//go:build unix

package backup

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A job that ends asks restic to stop (SIGINT), as Ctrl-C would: restic then
// removes its lock and ends the ssh or rclone it started, which a kill
// leaves behind.
func TestResticIsAskedToStopWhenItsJobEnds(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	mark := filepath.Join(t.TempDir(), "mark")
	script := `trap 'echo stopped > "$0"; exit 3' INT; echo up > "$0.up"; while :; do sleep 0.05; done`
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- (ExecRunner{Path: sh}).Run(ctx, Cmd{Args: []string{"-c", script, mark}}) }()
	testwait.For(t, "the command to start", func() bool { _, err := os.Stat(mark + ".up"); return err == nil })
	cancel()
	<-done
	if b, _ := os.ReadFile(mark); string(b) != "stopped\n" {
		t.Errorf("the command was not asked to stop: %q", b)
	}
}
