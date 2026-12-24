package docker

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// maxLogLine caps one log line (with its timestamp); the rest of a longer
// line is dropped, so a line without a newline cannot grow without bound.
const maxLogLine = 64 << 10

// checkLogsReadable refuses a container that is not managed (by the managed
// label and the driver's selector, as Running and reconcile judge it), or
// is a run container (runs have their own log path). The error names the
// container only.
func (d *Driver) checkLogsReadable(name string, labels map[string]string) error {
	if !isManaged(labels, d.Selector) {
		return fmt.Errorf("logs of %s: not a managed container (label %s)", name, resolve.LabelManaged)
	}
	if isRun(name, labels) {
		return fmt.Errorf("logs of %s: a run container", name)
	}
	return nil
}

// ContainerLogs writes the past output of managed container name from
// since, as lines "<RFC3339Nano time> <message>\n" in Docker's order.
// Errors never carry log output.
func (d *Driver) ContainerLogs(ctx context.Context, name string, since time.Time, w io.Writer) error {
	opts := client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Timestamps: true}
	if !since.IsZero() {
		opts.Since = strconv.FormatInt(since.Unix(), 10)
	}
	return d.copyLogs(ctx, name, opts, w)
}

// FollowLogs is ContainerLogs that keeps going: it writes the output of
// managed container name from since (to the nanosecond), then each new line
// as it arrives. It returns nil when the container's stream ends (the
// container stopped) and ctx's error when ctx ends. Errors never carry log
// output.
func (d *Driver) FollowLogs(ctx context.Context, name string, since time.Time, w io.Writer) error {
	opts := client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Timestamps: true, Follow: true}
	if !since.IsZero() {
		opts.Since = fmt.Sprintf("%d.%09d", since.Unix(), since.Nanosecond())
	}
	err := d.copyLogs(ctx, name, opts, w)
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("logs of %s: %w", name, ctx.Err())
	}
	return err
}

// copyLogs checks that container name may be read, then frames its logs
// (read with opts) onto w.
func (d *Driver) copyLogs(ctx context.Context, name string, opts client.ContainerLogsOptions, w io.Writer) error {
	ins, err := d.cli.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if err != nil {
		if cerrdefs.IsNotFound(err) {
			return fmt.Errorf("logs of %s: %w", name, runtime.ErrNoContainer)
		}
		return fmt.Errorf("logs of %s: inspect: %w", name, err)
	}
	cfg := ins.Container.Config
	if cfg == nil {
		return fmt.Errorf("logs of %s: no container config", name)
	}
	cname := strings.TrimPrefix(ins.Container.Name, "/")
	if err := d.checkLogsReadable(cname, d.ownLabels(ctx, ins.Container.ID, cname, ins.Container.Image, cfg.Labels)); err != nil {
		return err
	}
	rc, err := d.cli.ContainerLogs(ctx, ins.Container.ID, opts)
	if err != nil {
		if cerrdefs.IsNotFound(err) {
			return fmt.Errorf("logs of %s: %w", name, runtime.ErrNoContainer)
		}
		return fmt.Errorf("logs of %s: %w", name, err)
	}
	defer rc.Close()
	if err := frameLogs(w, rc, cfg.Tty); err != nil {
		return fmt.Errorf("logs of %s: %w", name, err)
	}
	return nil
}

// frameLogs copies Docker's log stream src to w as whole lines, each
// keeping the timestamp Docker put in front of it; a last line without a
// newline gets one. src is multiplexed unless tty.
func frameLogs(w io.Writer, src io.Reader, tty bool) error {
	out, errf := &lineFramer{w: w}, &lineFramer{w: w}
	var err error
	if tty {
		_, err = io.Copy(out, src)
	} else {
		_, err = stdcopy.StdCopy(out, errf, src)
	}
	if err != nil {
		return err
	}
	if err := out.flush(); err != nil {
		return err
	}
	return errf.flush()
}

// lineFramer writes complete lines only, so a line split across frames
// stays whole and lines of the two streams never interleave mid-line.
type lineFramer struct {
	w   io.Writer
	buf []byte
}

func (l *lineFramer) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}
		if room := maxLogLine - len(l.buf); room > 0 {
			l.buf = append(l.buf, chunk[:min(room, len(chunk))]...)
		}
		if i < 0 {
			break
		}
		if err := l.flushLine(); err != nil {
			return 0, err
		}
		p = p[i+1:]
	}
	return n, nil
}

func (l *lineFramer) flushLine() error {
	l.buf = append(l.buf, '\n')
	_, err := l.w.Write(l.buf)
	l.buf = l.buf[:0]
	return err
}

// flush writes a last line that had no newline.
func (l *lineFramer) flush() error {
	if len(l.buf) == 0 {
		return nil
	}
	return l.flushLine()
}
