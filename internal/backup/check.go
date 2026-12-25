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
	"slices"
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
			return s.Restic.Run(ctx, t, []string{"dump", "--tag", jobTags(j), "--", "latest", dumpName(j)}, nil, w)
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

// snapNode is one entry of `restic ls --json`: the snapshot first, then
// its nodes.
type snapNode struct {
	StructType string    `json:"struct_type"`
	ID         string    `json:"id"`
	Type       string    `json:"type"`
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	Mtime      time.Time `json:"mtime"`
}

// A full check restores the snapshot in batches, each verified and deleted
// before the next, so it never needs the volume's size free on the node's
// disk. A batch holds at most FullCheckBatchBytes of files (a larger file
// goes alone), FullCheckBatchFiles files and FullCheckBatchArgs bytes of
// --include patterns (restic 0.16 takes them only as arguments), and is
// started only when it leaves FullCheckReserve free on the disk.
const (
	FullCheckBatchBytes = 1 << 30
	FullCheckBatchFiles = 500
	FullCheckBatchArgs  = 128 << 10
	FullCheckReserve    = 2 << 30
)

// batchLimits are a full check's batch limits; the zero value means the
// FullCheck constants (tests set smaller ones).
type batchLimits struct {
	Bytes, Files, Args, Reserve int64
}

func (b batchLimits) orDefaults() batchLimits {
	if b == (batchLimits{}) {
		return batchLimits{FullCheckBatchBytes, FullCheckBatchFiles, FullCheckBatchArgs, FullCheckReserve}
	}
	return b
}

// maxLsLine bounds one line of `restic ls --json`.
const maxLsLine = 16 << 20

// lsLines hands each line restic writes to fn as it arrives, so a listing
// of half a million files is never held in memory. The first error fn
// returns (or an overlong line) is kept and the rest is discarded; Write
// itself never fails, so restic is left to finish rather than cut off.
type lsLines struct {
	fn  func(snapNode) error
	buf []byte
	err error
}

func (l *lsLines) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 && l.err == nil {
		i := bytes.IndexByte(p, '\n')
		end := i
		if i < 0 {
			end = len(p)
		}
		if len(l.buf)+end > maxLsLine {
			l.err = fmt.Errorf("restic ls: a line is longer than %d bytes", maxLsLine)
			break
		}
		l.buf = append(l.buf, p[:end]...)
		if i < 0 {
			break
		}
		l.line()
		p = p[i+1:]
	}
	return n, nil
}

// close takes a last line without a newline and returns the first error.
func (l *lsLines) close() error {
	if l.err == nil {
		l.line()
	}
	return l.err
}

func (l *lsLines) line() {
	b := l.buf
	l.buf = l.buf[:0]
	var n snapNode
	if len(bytes.TrimSpace(b)) == 0 || json.Unmarshal(b, &n) != nil {
		return
	}
	if err := l.fn(n); err != nil {
		l.err = err
	}
}

// fileRec is one file of a full check's listing, kept on disk.
type fileRec struct {
	Path  string    `json:"p"`
	Size  int64     `json:"s"`
	Mtime time.Time `json:"m"`
}

// verifyVolume restores files of the latest snapshot (SampleFiles random
// ones, or all of them in batches when full) and checks each against the
// snapshot's record of it and, when the live file is unchanged since,
// against the live file. A snapshot without files has nothing to verify
// and passes; a path outside the volume (or restoring outside the scratch
// dir) fails, as does a listed file that is not restored. Every restore
// reads the snapshot the listing named, so all of a full check's batches
// see one snapshot.
func (s *Scheduler) verifyVolume(ctx context.Context, j model.BackupJob, t model.BackupTarget, full bool) error {
	live, err := volumeDir(s.DataRoot, j)
	if err != nil {
		return err
	}
	dir, err := s.scratchDir()
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	snap := "latest"
	var (
		files   int64
		sample  []fileRec
		list    *os.File // full: every file, one JSON line each
		w       *bufio.Writer
		enc     *json.Encoder
		largest fileRec
	)
	if full {
		if list, err = os.Create(filepath.Join(dir, "files.jsonl")); err != nil {
			return err
		}
		defer list.Close()
		w = bufio.NewWriter(list)
		enc = json.NewEncoder(w)
	}
	lines := &lsLines{fn: func(n snapNode) error {
		if n.StructType == "snapshot" && n.ID != "" && files == 0 {
			snap = n.ID
			return nil
		}
		if n.StructType != "node" || n.Type != "file" {
			return nil
		}
		if p := filepath.FromSlash(n.Path); !inside(live, p) {
			return fmt.Errorf("snapshot path %s is outside the volume %s", n.Path, live)
		}
		f := fileRec{n.Path, n.Size, n.Mtime}
		files++
		if full {
			if f.Size > largest.Size {
				largest = f
			}
			return enc.Encode(f)
		}
		// A reservoir sample: every file is kept with the same chance.
		if len(sample) < SampleFiles {
			sample = append(sample, f)
		} else if k := rand.Int64N(files); k < SampleFiles {
			sample[k] = f
		}
		return nil
	}}
	if err := s.Restic.Run(ctx, t, []string{"ls", "latest", "--json", "--tag", jobTags(j)}, nil, lines); err != nil {
		return err
	}
	if err := lines.close(); err != nil {
		return err
	}
	if files == 0 {
		s.logf("sheerglass-agent: check of %s/%s on %s: the latest snapshot has no files; nothing to verify", j.App, j.Resource, t.Name)
		return nil
	}
	// The live files are read through the volume's root: the app owns
	// what is in it, so a link or a FIFO there must never be followed or
	// opened by the agent.
	liveRoot, err := os.OpenRoot(live)
	if err != nil {
		return fmt.Errorf("open the volume %s: %w", live, err)
	}
	defer liveRoot.Close()
	restore := []string{"restore", snap, "--tag", jobTags(j)}
	if !full {
		return s.restoreBatch(ctx, t, restore, filepath.Join(dir, "r"), live, liveRoot, sample)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if _, err := list.Seek(0, io.SeekStart); err != nil {
		return err
	}
	lim := s.batch.orDefaults()
	if free, ok := s.diskFree(dir); ok && largest.Size > free-lim.Reserve {
		return fmt.Errorf("a full check restores each file onto this node's disk, and %s (%d bytes) does not fit: %s has %d bytes free and the check keeps %d free",
			largest.Path, largest.Size, s.StateDir, free, lim.Reserve)
	}
	sc := bufio.NewScanner(list)
	sc.Buffer(make([]byte, 64<<10), maxLsLine)
	var (
		batch     []fileRec
		size, arg int64
	)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if free, ok := s.diskFree(dir); ok && size > free-lim.Reserve {
			return fmt.Errorf("a full check restores in batches onto this node's disk, and the next one (%d bytes) does not fit: %s has %d bytes free and the check keeps %d free",
				size, s.StateDir, free, lim.Reserve)
		}
		err := s.restoreBatch(ctx, t, restore, filepath.Join(dir, "r"), live, liveRoot, batch)
		batch, size, arg = batch[:0], 0, 0
		return err
	}
	for sc.Scan() {
		var f fileRec
		if err := json.Unmarshal(sc.Bytes(), &f); err != nil {
			return fmt.Errorf("read the check's file list: %w", err)
		}
		pat := int64(len(escapePattern(f.Path))) + int64(len("--include")) + 2
		if len(batch) > 0 && (size+f.Size > lim.Bytes || int64(len(batch)) == lim.Files || arg+pat > lim.Args) {
			if err := flush(); err != nil {
				return err
			}
		}
		batch = append(batch, f)
		size += f.Size
		arg += pat
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read the check's file list: %w", err)
	}
	return flush()
}

// restoreBatch restores files from args' snapshot into target, checks
// each (against its live copy in the volume live, read through liveRoot),
// and removes target.
func (s *Scheduler) restoreBatch(ctx context.Context, t model.BackupTarget, args []string, target, live string, liveRoot *os.Root, files []fileRec) error {
	defer os.RemoveAll(target)
	args = slices.Clone(args)
	for _, f := range files {
		args = append(args, "--include", escapePattern(f.Path))
	}
	if err := s.Restic.Run(ctx, t, append(args, "--target", target), nil, nil); err != nil {
		return err
	}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		restored := restoredPath(target, f.Path)
		if !inside(target, restored) {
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
		if err := compare(ctx, restored, liveRoot, rel, f.Size, f.Mtime); err != nil {
			return err
		}
	}
	return nil
}

// diskFree tells the free space on dir's filesystem.
func (s *Scheduler) diskFree(dir string) (int64, bool) {
	if s.DiskFree != nil {
		return s.DiskFree(dir)
	}
	return diskFree(dir)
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
// never opened. Each file is read no further than size and a byte, the
// size the stat showed: a live file the app grows or shrinks while it is
// hashed is skipped as changed meanwhile, not read to its new end. Both
// reads end with ctx, the job's (bounded): the scheduler is never held
// past the job's time.
func compare(ctx context.Context, restored string, live *os.Root, rel string, size int64, mtime time.Time) error {
	lf, fi, err := volumeread.OpenRegular(live, rel)
	if err != nil {
		return nil // removed, not a regular file, or unreadable: not comparable
	}
	defer lf.Close()
	if fi.Size() != size || !fi.ModTime().Equal(mtime) {
		return nil
	}
	a, n, err := hashFile(ctx, restored, size)
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	if err != nil {
		return fmt.Errorf("read restored %s: %w", rel, err)
	}
	if n != size {
		return fmt.Errorf("restored %s has %d bytes, the snapshot recorded %d", rel, n, size)
	}
	b, n, err := hashUpTo(ctx, lf, size)
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	if err != nil || n != size {
		return nil // unreadable, or grown or shrunk since its stat: not comparable
	}
	if a != b {
		return fmt.Errorf("restored %s differs from the live file", filepath.Join(live.Name(), rel))
	}
	return nil
}

// hashFile is hashUpTo of the file at path.
func hashFile(ctx context.Context, path string, size int64) ([sha256.Size]byte, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return [sha256.Size]byte{}, 0, err
	}
	defer f.Close()
	return hashUpTo(ctx, f, size)
}

// hashUpTo hashes what r holds, read no further than size and one byte
// more, and says how much it read: more than size is a file that grew.
// It stops with ctx's error once ctx ends.
func hashUpTo(ctx context.Context, r io.Reader, size int64) ([sha256.Size]byte, int64, error) {
	var sum [sha256.Size]byte
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(ctxReader{ctx, r}, size+1))
	if err != nil {
		return sum, n, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, n, nil
}

// ctxReader is r, each read of which fails once ctx has ended.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// inside reports whether p lies strictly inside dir once cleaned.
func inside(dir, p string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(p))
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) &&
		!filepath.IsAbs(rel)
}
