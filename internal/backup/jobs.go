package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Execer runs commands in managed containers; runtime.Runtime satisfies
// it. Errors never carry env values.
type Execer interface {
	Exec(ctx context.Context, container string, cmd []string, stdout io.Writer) error
	ExecInput(ctx context.Context, container string, cmd []string, stdin io.Reader, stdout io.Writer) error
}

// DumpLockWait is how long a backup's pg_dump waits for the locks it
// takes before it gives up.
const DumpLockWait = 10 * time.Minute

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

// backupTo backs j up to t, then applies retention (without a prune; see
// Restic.Retain) and returns the resource's size on t (see size).
func (s *Scheduler) backupTo(ctx context.Context, j model.BackupJob, t model.BackupTarget) (int64, error) {
	tags := jobTags(j)
	var added int64
	switch j.Kind {
	case model.BackupPostgres:
		if err := s.Restic.Ensure(ctx, t); err != nil {
			return 0, err
		}
		// -Z0: an uncompressed dump changes only where the data changed,
		// so restic stores each night's changes rather than most of the
		// dump again, and compresses what it stores itself.
		// --lock-wait-timeout: a table another session keeps locked fails
		// the dump after DumpLockWait rather than holding every backup of
		// the node behind it (in milliseconds, which every pg_dump reads).
		// timeout: the engine does not end a command whose output nobody
		// reads any more, so the dump ends in its container when its job
		// does, and its session with it (the postgres images have timeout).
		dump := []string{"pg_dump", "-Fc", "-Z0",
			fmt.Sprintf("--lock-wait-timeout=%d", DumpLockWait.Milliseconds()), "-U", j.User, j.Database}
		if left, ok := s.jobTimeLeft(ctx); ok {
			dump = append([]string{"timeout", strconv.Itoa(left)}, dump...)
		}
		err := pipe(ctx,
			func(ctx context.Context, w io.Writer) error {
				return s.Exec.Exec(ctx, j.Container, dump, w)
			},
			func(ctx context.Context, r io.Reader) error {
				var err error
				added, err = s.Restic.Backup(ctx, t, []string{"--stdin", "--stdin-filename", dumpName(j), "--tag", tags}, r)
				return err
			})
		if err != nil {
			return 0, err
		}
	case model.BackupVolume:
		dir, err := volumeDir(s.DataRoot, j)
		if err != nil {
			return 0, err
		}
		if added, err = s.Restic.BackupVolume(ctx, t, dir, tags); err != nil {
			return 0, err
		}
	default:
		return 0, fmt.Errorf("unknown backup kind %q", j.Kind)
	}
	if err := s.Restic.Retain(ctx, t, tags); err != nil {
		return 0, err
	}
	return s.size(ctx, j, t, added)
}

// SizeEvery is how often a resource's size on a target is measured again
// with restic stats, which walks every retained snapshot of the resource.
// Between measurements each backup adds what restic says it added (an
// overestimate until the weekly prune, as the repository itself is).
const SizeEvery = 7 * 24 * time.Hour

// size is j's size on t after a backup that added added bytes: measured
// (restic stats) on the first backup and every SizeEvery, else the last
// measurement plus what each backup added since.
func (s *Scheduler) size(ctx context.Context, j model.BackupJob, t model.BackupTarget, added int64) (int64, error) {
	st := s.stateOf(key(j))
	rk := s.Restic.keyOf(t)
	ss := st.Sizes[rk]
	if ss != nil && s.now().Sub(ss.At) < SizeEvery && !s.now().Before(ss.At) {
		ss.Added += added
		return ss.Measured + ss.Added, nil
	}
	n, err := s.Restic.Size(ctx, t, jobTags(j))
	if err != nil {
		return 0, err
	}
	if st.Sizes == nil {
		st.Sizes = map[string]*sizeState{}
	}
	st.Sizes[rk] = &sizeState{Measured: n, At: s.now()}
	return n, nil
}

// sizeState is a job's size on one repository: the last measurement, when
// it was taken, and what backups added since.
type sizeState struct {
	Measured int64     `json:"measured"`
	Added    int64     `json:"added"`
	At       time.Time `json:"at"`
}

// repoKey was the name of a repository before names were keyed: a plain
// hash of it, which anybody who reads the state file can test a guessed URL
// (with its password) against. Only migrateNames reads it now.
func repoKey(repo string) string {
	sum := sha256.Sum256([]byte(repo))
	return "repo:" + hex.EncodeToString(sum[:8])
}

// keyOf names t's repository in the state file and in the scheduler's maps:
// keyed (Namer), never the repository itself, which may carry credentials
// (user:password@host). A repository Repo refuses (a relative path leaving
// the data root) gets a name of its own target's; every command on it fails
// anyway.
func (r *Restic) keyOf(t model.BackupTarget) string {
	r.namesOnce.Do(func() {
		if r.Names == nil {
			r.Names, r.ephemeral = ephemeralNamer(), true
		}
	})
	repo, err := r.Repo(t)
	if err != nil {
		return r.Names.Name("invalid:" + t.Name)
	}
	return r.Names.Name(repo)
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
