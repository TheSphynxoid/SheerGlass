package api

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"time"
)

// toolTimeout bounds one run of a local tool (RunTool), and toolOutputMax
// what of its output is read: as a node's agent runs them.
const (
	toolTimeout   = 10 * time.Second
	toolOutputMax = 4 << 20
)

// RunTool runs a local program by name, without a shell, with the server's
// environment and as its user (as the server's restic runs ssh and rclone),
// and returns what it printed on its standard output, at most toolOutputMax.
// Its standard error is dropped: nothing of a tool's config is said.
func RunTool(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out := &boundedBuffer{max: toolOutputMax}
	cmd.Stdout = out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s: %w", name, ctx.Err())
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if out.over {
		return nil, fmt.Errorf("%s: its output is too large", name)
	}
	return out.b.Bytes(), nil
}

// boundedBuffer keeps the first max bytes written to it, and says when more
// came.
type boundedBuffer struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (l *boundedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); len(p) > room {
		l.over = true
		if room > 0 {
			l.b.Write(p[:room])
		}
		return len(p), nil
	}
	return l.b.Write(p)
}
