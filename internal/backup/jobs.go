package backup

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Execer runs commands in managed containers; runtime.Runtime satisfies
// it. Errors never carry env values.
type Execer interface {
	Exec(ctx context.Context, container string, cmd []string, stdout io.Writer) error
	ExecInput(ctx context.Context, container string, cmd []string, stdin io.Reader, stdout io.Writer) error
}

// dumpName is the file name of a postgres resource's dump in its snapshots.
func dumpName(j model.BackupJob) string { return j.App + "-" + j.Resource + ".dump" }

func jobTags(j model.BackupJob) string { return Tags(j.Org, j.App, j.Resource) }

// volumeDir is a volume job's directory, inside <DataRoot>/volumes.
func volumeDir(dataRoot string, j model.BackupJob) (string, error) {
	if j.Path == "" {
		return "", fmt.Errorf("volume %s/%s: no path", j.App, j.Resource)
	}
	return volume.Dir(dataRoot, model.VolumeSpec{Name: j.App + "/" + j.Resource, Path: j.Path})
}

// backupTo backs j up to t, then applies retention and measures the
// resource's snapshots. It returns the size.
func (s *Scheduler) backupTo(ctx context.Context, j model.BackupJob, t model.BackupTarget) (int64, error) {
	tags := jobTags(j)
	switch j.Kind {
	case model.BackupPostgres:
		if err := s.Restic.Ensure(ctx, t); err != nil {
			return 0, err
		}
		// -Z0: an uncompressed dump changes only where the data changed,
		// so restic stores each night's changes rather than most of the
		// dump again, and compresses what it stores itself.
		err := pipe(ctx,
			func(ctx context.Context, w io.Writer) error {
				return s.Exec.Exec(ctx, j.Container, []string{"pg_dump", "-Fc", "-Z0", "-U", j.User, j.Database}, w)
			},
			func(ctx context.Context, r io.Reader) error {
				return s.Restic.Run(ctx, t, []string{"backup", "--stdin", "--stdin-filename", dumpName(j), "--tag", tags}, r, nil)
			})
		if err != nil {
			return 0, err
		}
	case model.BackupVolume:
		dir, err := volumeDir(s.DataRoot, j)
		if err != nil {
			return 0, err
		}
		if err := s.Restic.Run(ctx, t, []string{"backup", dir, "--tag", tags}, nil, nil); err != nil {
			return 0, err
		}
	default:
		return 0, fmt.Errorf("unknown backup kind %q", j.Kind)
	}
	if err := s.Restic.Retain(ctx, t, tags); err != nil {
		return 0, err
	}
	return s.Restic.Size(ctx, t, tags)
}

// errConsumerDone ends a producer still writing after its consumer failed.
var errConsumerDone = errors.New("reader finished")

// pipe connects produce to consume. When produce fails, consume is
// cancelled before its input is closed, so it never sees a clean end of a
// partial stream (restic would store a truncated dump as a snapshot). A
// consumer that succeeds without reading everything (pg_restore --list
// reads only the table of contents) has the rest drained, so the producer
// still runs to its end. The error names every side that failed.
func pipe(ctx context.Context, produce func(context.Context, io.Writer) error, consume func(context.Context, io.Reader) error) error {
	pr, pw := io.Pipe()
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	consumed := make(chan error, 1)
	go func() {
		err := consume(cctx, pr)
		if err == nil {
			_, _ = io.Copy(io.Discard, pr)
		}
		pr.CloseWithError(errConsumerDone)
		consumed <- err
	}()
	perr := produce(ctx, pw)
	if perr == nil {
		pw.Close()
		return <-consumed
	}
	cancel()
	cerr := <-consumed
	pw.CloseWithError(perr)
	switch {
	case cerr == nil || errors.Is(cerr, context.Canceled):
		return perr
	case errors.Is(perr, errConsumerDone):
		return cerr // the producer failed only because the consumer did
	}
	return fmt.Errorf("%v; %v", perr, cerr)
}
