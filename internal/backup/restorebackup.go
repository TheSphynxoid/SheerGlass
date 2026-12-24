package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Restores put a resource's own backup back into it: the owner names one
// of the resource's backup targets and, optionally, a snapshot (else the
// newest of the resource's snapshots there). They are imports whose
// source is that snapshot (ImportSpec.FromBackup), and run as imports do:
// one at a time with backups, refused over existing data without Replace,
// verified and reported as an ImportResult.
//
// Only snapshots tagged with the resource's own org, app and resource are
// read, so a restore never puts another app's data in. A restore never
// creates a repository: a target whose repository is missing or that the
// password cannot open fails. The snapshot is downloaded whole into a
// scratch directory under the data root (the volumes' filesystem) before
// the resource is touched, so a download that breaks off leaves it as it
// was; the scratch directory is always removed.

// restoreScratchPrefix starts the names of restore scratch directories in
// the data root.
const restoreScratchPrefix = ".sheerglass-restore-"

// restoreBackup restores im's snapshot of j into j.
func (s *Scheduler) restoreBackup(ctx context.Context, j model.BackupJob, im ImportSpec, res *ImportResult) (err error) {
	i := -1
	for k, t := range j.Targets {
		if t.Name == im.FromBackup {
			i = k
		}
	}
	if i < 0 {
		names := make([]string, 0, len(j.Targets))
		for _, t := range j.Targets {
			names = append(names, t.Name)
		}
		return fmt.Errorf("%s/%s is not backed up to %q (its targets: %s)", j.App, j.Resource, im.FromBackup, strings.Join(names, ", "))
	}
	t := j.Targets[i]
	defer func() {
		for _, o := range j.Targets {
			if err == nil {
				break
			}
			err = scrub(err, o.Password)
		}
	}()
	snap, err := s.Restic.findSnapshot(ctx, t, jobTags(j), im.Snapshot)
	if err != nil {
		return err
	}
	res.Snapshot = snap.ID
	if j.Kind == ImportPostgres {
		return s.restorePostgresBackup(ctx, j, t, snap, im.Replace, res)
	}
	return s.restoreVolumeBackup(ctx, j, t, snap, im.Replace, res)
}

// restoreScratch is a new private directory for a restore, under the data
// root, or the state dir when there is none.
func (s *Scheduler) restoreScratch() (string, error) {
	base := s.DataRoot
	if base == "" {
		base = s.StateDir
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(base, restoreScratchPrefix)
}

// restorePostgresBackup downloads snap's dump of j, has pg_restore list it,
// then restores it into j's database and counts what the database holds.
func (s *Scheduler) restorePostgresBackup(ctx context.Context, j model.BackupJob, t model.BackupTarget, snap Snapshot, replace bool, res *ImportResult) error {
	n, err := s.countTables(ctx, j)
	if err != nil {
		return err
	}
	if n > 0 && !replace {
		return fmt.Errorf("%s already has %d tables; pass --replace to restore over them", j.Container, n)
	}
	dir, err := s.restoreScratch()
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "dump")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = s.Restic.run(ctx, t, []string{"dump", "--", snap.ID, dumpName(j)}, nil, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download the dump of snapshot %s: %w", snap.Short, err)
	}
	var list bytes.Buffer
	if err := s.fromFile(path, func(r io.Reader) error {
		return s.Exec.ExecInput(ctx, j.Container, []string{"pg_restore", "--list"}, r, &list)
	}); err != nil {
		return fmt.Errorf("list the dump of snapshot %s: %w", snap.Short, err)
	}
	if len(bytes.TrimSpace(list.Bytes())) == 0 {
		return fmt.Errorf("pg_restore --list of snapshot %s printed nothing", snap.Short)
	}
	restore := []string{"pg_restore", "--no-owner", "--no-acl", "--role=" + j.User, "-d", j.Database, "-U", j.User}
	if replace {
		restore = append(restore, "--clean", "--if-exists")
	}
	if err := s.fromFile(path, func(r io.Reader) error {
		return s.Exec.ExecInput(ctx, j.Container, restore, r, io.Discard)
	}); err != nil {
		return err
	}
	counts, err := s.rowCounts(ctx, func(ctx context.Context, w io.Writer) error {
		return s.Exec.Exec(ctx, j.Container, psqlArgs(j.User, j.Database, countQuery), w)
	})
	if err != nil {
		return fmt.Errorf("count the restored rows: %w", err)
	}
	res.Tables = len(counts)
	for _, c := range counts {
		res.Rows += c
	}
	return nil
}

// countTables counts j's database's user tables.
func (s *Scheduler) countTables(ctx context.Context, j model.BackupJob) (int, error) {
	var out bytes.Buffer
	if err := s.Exec.Exec(ctx, j.Container, psqlArgs(j.User, j.Database, tablesQuery), &out); err != nil {
		return 0, fmt.Errorf("count the target's tables: %w", err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil {
		return 0, errors.New("count the target's tables: unexpected psql output")
	}
	return n, nil
}

func (s *Scheduler) fromFile(path string, use func(io.Reader) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return use(f)
}

// restoreVolumeBackup restores snap into a scratch directory, then copies
// the snapshot's directory into j's volume as a volume import does.
func (s *Scheduler) restoreVolumeBackup(ctx context.Context, j model.BackupJob, t model.BackupTarget, snap Snapshot, replace bool, res *ImportResult) error {
	if s.Rsync == nil {
		return errors.New("this agent has no rsync configured")
	}
	dir, err := s.volumeTarget(ctx, j)
	if err != nil {
		return err
	}
	if len(snap.Paths) != 1 || !filepath.IsAbs(filepath.FromSlash(snap.Paths[0])) {
		return fmt.Errorf("snapshot %s holds %d paths, not the one directory of a volume backup", snap.Short, len(snap.Paths))
	}
	if !replace {
		// Refuse before the download, not only after it.
		entries, err := os.ReadDir(dir)
		if err != nil {
			return fmt.Errorf("volume %s/%s: %w", j.App, j.Resource, err)
		}
		if len(entries) > 0 {
			return fmt.Errorf("volume %s/%s is not empty; pass --replace to restore over its files (rsync --delete, in the volume only)", j.App, j.Resource)
		}
	}
	scratch, err := s.restoreScratch()
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)
	if err := s.Restic.run(ctx, t, []string{"restore", snap.ID, "--target", scratch}, nil, nil); err != nil {
		return fmt.Errorf("restore snapshot %s: %w", snap.Short, err)
	}
	from := restoredPath(scratch, snap.Paths[0])
	if !inside(scratch, from) || from == filepath.Clean(scratch) {
		return fmt.Errorf("snapshot path %s restores outside the restore directory", snap.Paths[0])
	}
	if fi, err := os.Lstat(from); err != nil || !fi.IsDir() {
		return fmt.Errorf("snapshot %s did not restore the directory %s", snap.Short, snap.Paths[0])
	}
	return s.copyIntoVolume(ctx, j, dir, from, replace, res,
		"the volume changed during the restore; stop the app and re-run it with --replace")
}
