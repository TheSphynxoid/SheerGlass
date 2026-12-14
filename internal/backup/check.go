package backup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/volumeread"
)

// SampleFiles is how many files a volume check restores.
const SampleFiles = 20

// RepoCheckSlices: a repository's data is read in this many slices, one
// per weekly check (restic check --read-data-subset n/RepoCheckSlices), so
// all of it is read every RepoCheckSlices weeks, whatever the number of
// resources backed up to it.
const RepoCheckSlices = 12

// RepoCheckEvery: a scheduled check reads a slice of its repository only
// when none was read for this long; the checks of every resource backed up
// to the repository share that read.
const RepoCheckEvery = 6 * 24 * time.Hour

// dropTimeout bounds dropping the scratch database of a full check.
const dropTimeout = time.Minute

// checkOn checks j's backups on t: restic checks the repository and reads
// a slice of its data (repoCheck; forced reads one even when another check
// did this week), then the latest snapshot is restored: a sample of a
// volume's files (all of them when full), or a postgres dump listed by
// pg_restore (when full, restored into a scratch database).
func (s *Scheduler) checkOn(ctx context.Context, j model.BackupJob, t model.BackupTarget, full, forced bool) error {
	if err := s.repoCheck(ctx, t, forced); err != nil {
		return err
	}
	switch j.Kind {
	case model.BackupPostgres:
		if full {
			return s.restorePostgres(ctx, j, t)
		}
		return s.listDump(ctx, j, t)
	case model.BackupVolume:
		return s.verifyVolume(ctx, j, t, full)
	}
	return fmt.Errorf("unknown backup kind %q", j.Kind)
}

// repoCheck checks t's repository and reads the next slice of its data,
// unless one was read within RepoCheckEvery (and not forced). Within one
// round of work a repository is checked once and every resource's check
// on it shares the outcome.
func (s *Scheduler) repoCheck(ctx context.Context, t model.BackupTarget, forced bool) error {
	rk := s.Restic.keyOf(t)
	if err, done := s.repoChecked[rk]; done {
		return err
	}
	st := s.stateOf(rk)
	if !forced && !st.LastCheck.IsZero() && s.now().Sub(st.LastCheck) < RepoCheckEvery && !s.now().Before(st.LastCheck) {
		return nil
	}
	n := st.Slice
	if n < 1 || n > RepoCheckSlices {
		n = 1 + rand.IntN(RepoCheckSlices) // nodes sharing a repository start apart
	}
	err := s.Restic.Run(ctx, t, []string{"check", "--read-data-subset", fmt.Sprintf("%d/%d", n, RepoCheckSlices)}, nil, nil)
	if err == nil {
		st.LastCheck, st.Slice = s.now(), n%RepoCheckSlices+1
	}
	if s.repoChecked == nil {
		s.repoChecked = map[string]error{}
	}
	s.repoChecked[rk] = err
	return err
}

// dumpInto streams the latest dump of j from t into cmd run in j's
// container.
func (s *Scheduler) dumpInto(ctx context.Context, j model.BackupJob, t model.BackupTarget, cmd []string, out io.Writer) error {
	if err := s.Restic.Ensure(ctx, t); err != nil {
		return err
	}
	return pipe(ctx,
		func(ctx context.Context, w io.Writer) error {
			return s.Restic.Run(ctx, t, []string{"dump", "latest", dumpName(j), "--tag", jobTags(j)}, nil, w)
		},
		func(ctx context.Context, r io.Reader) error {
			return s.Exec.ExecInput(ctx, j.Container, cmd, r, out)
		})
}

// listDump has pg_restore list the latest dump's contents.
func (s *Scheduler) listDump(ctx context.Context, j model.BackupJob, t model.BackupTarget) error {
	var list bytes.Buffer
	if err := s.dumpInto(ctx, j, t, []string{"pg_restore", "--list"}, &list); err != nil {
		return err
	}
	if len(bytes.TrimSpace(list.Bytes())) == 0 {
		return errors.New("pg_restore --list of the latest dump printed nothing")
	}
	return nil
}

// restorePostgres restores the latest dump into a scratch database in the
// live container, queries it and always drops it.
func (s *Scheduler) restorePostgres(ctx context.Context, j model.BackupJob, t model.BackupTarget) (err error) {
	db := fmt.Sprintf("sg_restore_check_%d", s.now().Unix())
	if err := s.Exec.Exec(ctx, j.Container, []string{"createdb", "-U", j.User, db}, io.Discard); err != nil {
		return err
	}
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dropTimeout)
		defer cancel()
		if derr := s.Exec.Exec(dctx, j.Container, []string{"dropdb", "-U", j.User, "--if-exists", db}, io.Discard); derr != nil {
			err = errors.Join(err, fmt.Errorf("drop scratch database %s: %w", db, derr))
		}
	}()
	if err := s.dumpInto(ctx, j, t, []string{"pg_restore", "-U", j.User, "-d", db}, io.Discard); err != nil {
		return err
	}
	return s.Exec.Exec(ctx, j.Container, []string{"psql", "-U", j.User, "-d", db, "-c", "SELECT 1"}, io.Discard)
}

// snapNode is one entry of `restic ls --json`.
type snapNode struct {
	StructType string    `json:"struct_type"`
	Type       string    `json:"type"`
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	Mtime      time.Time `json:"mtime"`
}

// verifyVolume restores files of the latest snapshot (SampleFiles random
// ones, or all when full) and checks each against the snapshot's record of
// it and, when the live file is unchanged since, against the live file.
// A snapshot without files has nothing to verify and passes; a path
// outside the volume (or restoring outside the scratch dir) fails, as does a listed
// file that is not restored fails.
func (s *Scheduler) verifyVolume(ctx context.Context, j model.BackupJob, t model.BackupTarget, full bool) error {
	var out bytes.Buffer
	if err := s.Restic.Run(ctx, t, []string{"ls", "latest", "--json", "--tag", jobTags(j)}, nil, &out); err != nil {
		return err
	}
	var files []snapNode
	sc := bufio.NewScanner(&out)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		var n snapNode
		if json.Unmarshal(sc.Bytes(), &n) == nil && n.StructType == "node" && n.Type == "file" {
			files = append(files, n)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("restic ls: %w", err)
	}
	if len(files) == 0 {
		s.logf("sheerglass-agent: check of %s/%s on %s: the latest snapshot has no files; nothing to verify", j.App, j.Resource, t.Name)
		return nil
	}
	live, err := volumeDir(s.DataRoot, j)
	if err != nil {
		return err
	}
	for _, f := range files {
		if p := filepath.FromSlash(f.Path); !inside(live, p) {
			return fmt.Errorf("snapshot path %s is outside the volume %s", f.Path, live)
		}
	}
	// The live files are read through the volume's root: the app owns
	// what is in it, so a link or a FIFO there must never be followed or
	// opened by the agent.
	liveRoot, err := os.OpenRoot(live)
	if err != nil {
		return fmt.Errorf("open the volume %s: %w", live, err)
	}
	defer liveRoot.Close()
	args := []string{"restore", "latest", "--tag", jobTags(j)}
	if !full {
		rand.Shuffle(len(files), func(a, b int) { files[a], files[b] = files[b], files[a] })
		files = files[:min(len(files), SampleFiles)]
		for _, f := range files {
			args = append(args, "--include", escapePattern(f.Path))
		}
	}
	dir, err := s.scratchDir()
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := s.Restic.Run(ctx, t, append(args, "--target", dir), nil, nil); err != nil {
		return err
	}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		restored := restoredPath(dir, f.Path)
		if !inside(dir, restored) {
			return fmt.Errorf("snapshot path %s restores outside the restore directory", f.Path)
		}
		fi, err := os.Stat(restored)
		if err != nil {
			return fmt.Errorf("%s was not restored", f.Path)
		}
		if fi.Size() != f.Size {
			return fmt.Errorf("restored %s has %d bytes, the snapshot recorded %d", f.Path, fi.Size(), f.Size)
		}
		rel, err := filepath.Rel(live, filepath.FromSlash(f.Path))
		if err != nil {
			return fmt.Errorf("snapshot path %s is outside the volume %s", f.Path, live)
		}
		if err := compare(restored, liveRoot, rel, f.Size, f.Mtime); err != nil {
			return err
		}
	}
	return nil
}

// scratchDir is a new directory under the state dir for a restore.
func (s *Scheduler) scratchDir() (string, error) {
	if err := os.MkdirAll(s.StateDir, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(s.StateDir, "restore-check-")
}

// restoredPath is where restic restores the snapshot path p under target.
func restoredPath(target, p string) string {
	p = filepath.FromSlash(p)
	return filepath.Join(target, strings.TrimPrefix(p, filepath.VolumeName(p)))
}

// escapePattern makes a path a literal restic --include pattern.
func escapePattern(p string) string {
	var b strings.Builder
	for _, c := range p {
		if strings.ContainsRune(`*?[\`, c) {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// compare checks a restored file against the live one, rel inside the
// volume's root, when the live file is unchanged since the snapshot (same
// size and mtime); a changed or removed live file is skipped, and so is
// anything but a regular file there (a link, a FIFO, a device): it is
// never opened.
func compare(restored string, live *os.Root, rel string, size int64, mtime time.Time) error {
	lf, fi, err := volumeread.OpenRegular(live, rel)
	if err != nil {
		return nil // removed, not a regular file, or unreadable: not comparable
	}
	defer lf.Close()
	if fi.Size() != size || !fi.ModTime().Equal(mtime) {
		return nil
	}
	a, err := hashFile(restored)
	if err != nil {
		return fmt.Errorf("read restored %s: %w", rel, err)
	}
	b, err := hashReader(lf)
	if err != nil {
		return nil // unreadable since: not comparable
	}
	if a != b {
		return fmt.Errorf("restored %s differs from the live file", filepath.Join(live.Name(), rel))
	}
	return nil
}

func hashFile(path string) ([sha256.Size]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	defer f.Close()
	return hashReader(f)
}

func hashReader(r io.Reader) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return sum, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// inside reports whether p lies strictly inside dir once cleaned.
func inside(dir, p string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(p))
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) &&
		!filepath.IsAbs(rel)
}
