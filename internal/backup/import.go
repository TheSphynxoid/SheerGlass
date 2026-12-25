package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime/readonly"
	"github.com/TheSphynxoid/sheerglass/internal/volumeread"
)

// Imports copy data that a hand-run deployment holds into a managed
// resource, once, on the owner's request: a PostgreSQL database dumped
// from a container SheerGlass does not manage (read-only, through
// Exporter.ExportFrom), or a host directory copied into a volume with
// rsync. The source is never stopped, changed or deleted. Imports arrive
// as on-demand requests (KindImport) and run in the scheduler, one at a
// time with backups; each is verified (row counts per table, or file count
// and bytes) and its ImportResult reported.

// KindImport is the Request kind of an import; Request.Import says what.
const KindImport = "import"

// Import kinds: what the target resource is.
const (
	ImportPostgres = model.BackupPostgres
	ImportVolume   = model.BackupVolume
)

// DefaultRsyncPath is the host rsync binary volume imports run; SheerGlass
// never installs it.
const DefaultRsyncPath = "rsync"

// ImportSpec is what to import into a resource. A postgres import dumps
// Database as User from the container FromContainer; a volume import
// copies the host directory FromPath. Replace allows an import over data
// the target already has: pg_restore --clean --if-exists, or rsync
// --delete (which deletes only in the volume, never in the source).
//
// A restore is an import whose source is one of the resource's own
// backups: FromBackup names the backup target and Snapshot the snapshot
// (empty: the newest of the resource's snapshots there), and the other
// source fields stay empty. An agent older than restores refuses one, as
// it finds no source container or path.
type ImportSpec struct {
	Kind          string `json:"kind"`
	FromContainer string `json:"from_container,omitempty"`
	Database      string `json:"database,omitempty"`
	User          string `json:"user,omitempty"`
	FromPath      string `json:"from_path,omitempty"`
	FromBackup    string `json:"from_backup,omitempty"`
	Snapshot      string `json:"snapshot,omitempty"`
	Replace       bool   `json:"replace,omitempty"`
}

// targetNameRe is what a backup target's name may be (as settings
// validate it).
var targetNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// Validate checks the fields of im's kind are set and well formed, and
// the others empty. The agent checks the source path further (exists, a
// directory, outside its data root).
func (im ImportSpec) Validate() error {
	if im.FromBackup != "" || im.Snapshot != "" {
		return im.validateRestore()
	}
	switch im.Kind {
	case ImportPostgres:
		if im.FromPath != "" {
			return errors.New("from_path applies to volume imports only")
		}
		if im.FromContainer == "" {
			return errors.New("a postgres import needs from_container (the source container)")
		}
		if err := readonly.CheckSource(im.FromContainer); err != nil {
			return err
		}
		if !readonly.NameRe.MatchString(im.Database) {
			return fmt.Errorf("database %q must match %s", im.Database, readonly.NameRe)
		}
		if !readonly.NameRe.MatchString(im.User) {
			return fmt.Errorf("user %q must match %s", im.User, readonly.NameRe)
		}
	case ImportVolume:
		if im.FromContainer != "" || im.Database != "" || im.User != "" {
			return errors.New("from_container, database and user apply to postgres imports only")
		}
		if im.FromPath == "" {
			return errors.New("a volume import needs from_path (the source directory)")
		}
		if !isAbs(im.FromPath) {
			return fmt.Errorf("from_path %q must be absolute", im.FromPath)
		}
		if isRoot(im.FromPath) {
			return fmt.Errorf("from_path %q is the root directory", im.FromPath)
		}
	default:
		return fmt.Errorf("import kind %q must be %s or %s", im.Kind, ImportPostgres, ImportVolume)
	}
	return nil
}

func (im ImportSpec) validateRestore() error {
	if !targetNameRe.MatchString(im.FromBackup) {
		return fmt.Errorf("from_backup %q must name a backup target", im.FromBackup)
	}
	if im.Kind != ImportPostgres && im.Kind != ImportVolume {
		return fmt.Errorf("import kind %q must be %s or %s", im.Kind, ImportPostgres, ImportVolume)
	}
	if im.FromContainer != "" || im.Database != "" || im.User != "" || im.FromPath != "" {
		return errors.New("a restore from a backup takes no from_container, database, user or from_path")
	}
	if im.Snapshot != "" && !ValidSnapshotID(im.Snapshot) {
		return fmt.Errorf("snapshot %q must be a snapshot id (8 to 64 lowercase hex digits)", im.Snapshot)
	}
	return nil
}

// isAbs accepts a Linux path (the agent's) or one of the host's own.
func isAbs(p string) bool { return path.IsAbs(p) || filepath.IsAbs(p) }

func isRoot(p string) bool {
	if path.IsAbs(p) && path.Clean(p) == "/" {
		return true
	}
	c := filepath.Clean(p)
	return filepath.IsAbs(c) && filepath.Dir(c) == c
}

// ImportResult is the outcome of one import. Error is the tools' exit
// text and the verification's findings only, never env or passwords. A
// postgres import reports the source's tables and rows and the tables
// whose counts differ in the target; a volume import reports file count
// and apparent bytes on both sides. A restore reports the snapshot it
// restored, and the tables and rows, or files and bytes, it left in the
// target.
type ImportResult struct {
	RequestID   string    `json:"request_id"`
	App         string    `json:"app"`
	Resource    string    `json:"resource"`
	Kind        string    `json:"kind"`
	OK          bool      `json:"ok"`
	Error       string    `json:"error,omitempty"`
	Tables      int       `json:"tables,omitempty"`
	Rows        int64     `json:"rows,omitempty"`
	Mismatched  []string  `json:"mismatched,omitempty"`
	SourceFiles int64     `json:"source_files,omitempty"`
	SourceBytes int64     `json:"source_bytes,omitempty"`
	Files       int64     `json:"files,omitempty"`
	Bytes       int64     `json:"bytes,omitempty"`
	Snapshot    string    `json:"snapshot,omitempty"`
	At          time.Time `json:"at"`
}

// Exporter reads a container SheerGlass does not manage, read-only;
// runtime.Runtime satisfies it (see its ExportFrom).
type Exporter interface {
	ExportFrom(ctx context.Context, container string, cmd []string, stdout io.Writer) error
}

// tablesQuery counts the target's user tables, in any schema.
const tablesQuery = "SELECT count(*) FROM information_schema.tables" +
	" WHERE table_schema NOT IN ('pg_catalog', 'information_schema') AND table_type = 'BASE TABLE'"

// countQuery lists each table of schema public with its exact row count,
// in one read-only statement.
const countQuery = "SELECT table_name, (xpath('/row/n/text()', query_to_xml(format('SELECT count(*) AS n FROM %I.%I'," +
	" table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables" +
	" WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1"

// psqlArgs runs one query as user on database, printing unaligned tuples
// only, fields separated by a zero byte.
func psqlArgs(user, database, query string) []string {
	return []string{"psql", "-X", "-q", "-A", "-t", "-z", "-U", user, "-d", database, "-c", query}
}

// runImport runs request r against the job of its resource and reports
// the result.
func (s *Scheduler) runImport(ctx context.Context, jobs []model.BackupJob, r Request) {
	res := ImportResult{RequestID: r.ID, App: r.App, Resource: r.Resource}
	var err error
	switch i := jobOf(jobs, r); {
	case r.Import == nil:
		err = errors.New("the request says nothing to import")
	case i < 0:
		res.Kind = r.Import.Kind
		err = fmt.Errorf("%s/%s is not on this node", r.App, r.Resource)
	default:
		res.Kind = r.Import.Kind
		err = s.importHeld(ctx, jobs[i], *r.Import, &res)
	}
	res.OK, res.At = err == nil, s.now().UTC()
	if err != nil {
		res.Error = s.scrubbed(err.Error())
		s.logf("sheerglass-agent: import into %s/%s failed: %s", r.App, r.Resource, res.Error)
	}
	s.pendingImports = append(s.pendingImports, res)
	if n := len(s.pendingImports) - maxPendingResults; n > 0 {
		s.pendingImports = slices.Clone(s.pendingImports[n:])
	}
	s.flush(ctx)
}

// importHeld runs an import, or a restore of a backup, under the work
// lock's shared hold; the report after it holds nothing.
func (s *Scheduler) importHeld(ctx context.Context, j model.BackupJob, im ImportSpec, res *ImportResult) error {
	release := s.hold()
	defer release()
	ictx, timedOut, end := s.bounded(ctx, true)
	defer end()
	return timedOut(s.importInto(ictx, j, im, res))
}

func (s *Scheduler) importInto(ctx context.Context, j model.BackupJob, im ImportSpec, res *ImportResult) error {
	if err := im.Validate(); err != nil {
		return err
	}
	if j.Kind != im.Kind {
		return fmt.Errorf("%s/%s is a %s resource, not %s", j.App, j.Resource, j.Kind, im.Kind)
	}
	if im.FromBackup != "" {
		return s.restoreBackup(ctx, j, im, res)
	}
	if im.Kind == ImportPostgres {
		return s.importPostgres(ctx, j, im, res)
	}
	return s.importVolume(ctx, j, im, res)
}

// importPostgres streams pg_dump in the source into pg_restore in the
// managed database, then compares every public table's row count.
func (s *Scheduler) importPostgres(ctx context.Context, j model.BackupJob, im ImportSpec, res *ImportResult) error {
	if s.Export == nil {
		return errors.New("this agent cannot read source containers")
	}
	var out bytes.Buffer
	if err := s.Exec.Exec(ctx, j.Container, psqlArgs(j.User, j.Database, tablesQuery), &out); err != nil {
		return fmt.Errorf("count the target's tables: %w", err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil {
		return fmt.Errorf("count the target's tables: unexpected psql output")
	}
	if n > 0 && !im.Replace {
		return fmt.Errorf("%s already has %d tables; pass --replace to restore over them", j.Container, n)
	}
	restore := []string{"pg_restore", "--no-owner", "--no-acl", "--role=" + j.User, "-d", j.Database, "-U", j.User}
	if im.Replace {
		restore = append(restore, "--clean", "--if-exists")
	}
	err = pipe(ctx,
		func(ctx context.Context, w io.Writer) error {
			return s.Export.ExportFrom(ctx, im.FromContainer, []string{"pg_dump", "-Fc", "-U", im.User, im.Database}, w)
		},
		func(ctx context.Context, r io.Reader) error {
			return s.Exec.ExecInput(ctx, j.Container, restore, r, io.Discard)
		})
	if err != nil {
		return err
	}
	src, err := s.rowCounts(ctx, func(ctx context.Context, w io.Writer) error {
		return s.Export.ExportFrom(ctx, im.FromContainer, psqlArgs(im.User, im.Database, countQuery), w)
	})
	if err != nil {
		return fmt.Errorf("count the source's rows: %w", err)
	}
	dst, err := s.rowCounts(ctx, func(ctx context.Context, w io.Writer) error {
		return s.Exec.Exec(ctx, j.Container, psqlArgs(j.User, j.Database, countQuery), w)
	})
	if err != nil {
		return fmt.Errorf("count the target's rows: %w", err)
	}
	res.Tables = len(src)
	for _, c := range src {
		res.Rows += c
	}
	tables := tableNames(src, dst)
	var diffs []string
	for _, t := range tables {
		sc, sok := src[t]
		dc, dok := dst[t]
		switch {
		case !dok:
			diffs = append(diffs, fmt.Sprintf("%s: %d rows in the source, missing in the target", t, sc))
		case !sok:
			diffs = append(diffs, fmt.Sprintf("%s: only in the target (%d rows)", t, dc))
		case sc != dc:
			diffs = append(diffs, fmt.Sprintf("%s: %d rows in the source, %d in the target", t, sc, dc))
		default:
			continue
		}
		res.Mismatched = append(res.Mismatched, t)
	}
	if len(diffs) > 0 {
		return fmt.Errorf("row counts differ in %d of %d tables (%s); if the source took writes during the import, re-run it with --replace during a pause in writes",
			len(diffs), len(tables), strings.Join(diffs, "; "))
	}
	return nil
}

// tableNames is every table of a or b, sorted.
func tableNames(a, b map[string]int64) []string {
	var out []string
	for k := range a {
		out = append(out, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// rowCounts parses countQuery's output: "table\x00count" per line.
func (s *Scheduler) rowCounts(ctx context.Context, run func(context.Context, io.Writer) error) (map[string]int64, error) {
	var out bytes.Buffer
	if err := run(ctx, &out); err != nil {
		return nil, err
	}
	counts := map[string]int64{}
	for _, line := range strings.Split(strings.TrimRight(out.String(), "\n"), "\n") {
		if line == "" {
			continue
		}
		t, c, ok := strings.Cut(line, "\x00")
		n, err := strconv.ParseInt(c, 10, 64)
		if !ok || err != nil {
			return nil, errors.New("unexpected psql output")
		}
		counts[t] = n
	}
	return counts, nil
}

// importVolume copies the source directory into the volume with rsync,
// gives the copy to the volume's owner and compares file count and bytes.
// A volume that already has entries is refused unless im.Replace.
func (s *Scheduler) importVolume(ctx context.Context, j model.BackupJob, im ImportSpec, res *ImportResult) error {
	if s.Rsync == nil {
		return errors.New("this agent has no rsync configured")
	}
	dir, err := s.volumeTarget(ctx, j)
	if err != nil {
		return err
	}
	from, err := s.importSource(im.FromPath)
	if err != nil {
		return err
	}
	return s.copyIntoVolume(ctx, j, dir, from, im.Replace, res,
		"if the source changed during the import, re-run it during a pause in uploads (with --replace if files were deleted)")
}

// volumeTarget is j's volume directory, which must exist, and which may
// neither hold nor lie inside a directory a container on the node binds
// (BoundDirs): what is written there (rsync --delete, a link included) must
// never replace another volume's directory, which the engine binds again by
// its path at every start.
func (s *Scheduler) volumeTarget(ctx context.Context, j model.BackupJob) (string, error) {
	dir, err := volumeDir(s.DataRoot, j)
	if err != nil {
		return "", err
	}
	if s.BoundDirs == nil {
		return "", fmt.Errorf("volume %s/%s: this agent can't tell which volumes its containers bind, so it writes into none", j.App, j.Resource)
	}
	bound, err := s.BoundDirs(ctx)
	if err != nil {
		return "", fmt.Errorf("volume %s/%s: which volumes the node's containers bind can't be told (%v), so nothing is written", j.App, j.Resource, err)
	}
	if err := volume.Overlap(map[string]string{j.App + "/" + j.Resource: dir}, bound); err != nil {
		return "", err
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("volume %s/%s has no directory yet (%s): deploy the app first", j.App, j.Resource, dir)
	}
	return dir, nil
}

// copyIntoVolume copies the directory from into the volume directory dir
// with rsync, gives the copy to the volume's owner and compares file
// count and bytes; hint ends the error when they differ. A volume that
// already has entries is refused unless replace.
func (s *Scheduler) copyIntoVolume(ctx context.Context, j model.BackupJob, dir, from string, replace bool, res *ImportResult, hint string) error {
	if !replace {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return fmt.Errorf("volume %s/%s: %w", j.App, j.Resource, err)
		}
		if len(entries) > 0 {
			return fmt.Errorf("volume %s/%s is not empty; pass --replace to import over its files (rsync --delete, in the volume only)", j.App, j.Resource)
		}
	}
	var uid, gid int
	var err error
	if j.Owner != "" {
		if uid, gid, err = parseOwner(j.Owner); err != nil {
			return fmt.Errorf("volume %s/%s: %w", j.App, j.Resource, err)
		}
	}
	args := []string{"-aHAX", "--numeric-ids"}
	if replace {
		args = append(args, "--delete") // deletes in the volume only
	}
	args = append(args, "--", from+"/", dir+"/")
	// rsync writes as root while the app's containers can change the
	// volume: it runs where no link inside the volume is followed, so one
	// swapped in for a directory on its way leads it nowhere.
	if err := s.Rsync.Run(ctx, Cmd{Args: args, Volume: dir, VolumeWrite: true}); err != nil {
		return err
	}
	if j.Owner != "" {
		if err := s.chownTree(ctx, dir, uid, gid); err != nil {
			return err
		}
	}
	if res.SourceFiles, res.SourceBytes, err = tree(ctx, from); err != nil {
		return err
	}
	if res.Files, res.Bytes, err = tree(ctx, dir); err != nil {
		return err
	}
	if res.Files != res.SourceFiles || res.Bytes != res.SourceBytes {
		return fmt.Errorf("the copy differs: the source has %d files (%d bytes), the volume %d files (%d bytes); %s",
			res.SourceFiles, res.SourceBytes, res.Files, res.Bytes, hint)
	}
	return nil
}

// deniedImportPaths are host directories a volume import never reads,
// whatever import_roots say: system configuration, home directories
// (ssh keys), kernel and runtime filesystems, and SheerGlass's own state
// (the control plane's master key and database, the agent's assignment).
// The agent's state_dir and data root are added at run time.
var deniedImportPaths = []string{
	"/etc", "/root", "/home", "/proc", "/sys", "/dev", "/boot", "/run",
	"/var/lib/sheerglassd", "/var/lib/sheerglass",
}

// importSource checks a volume import's source and returns it with
// symlinks resolved. The source must be an absolute path, not the root;
// it must resolve inside one of s.ImportRoots (none: volume imports are
// refused); neither it nor its resolved form may lie in or hold a denied
// path (deniedImportPaths, the state dir, the data root); and it must be
// an existing directory.
func (s *Scheduler) importSource(p string) (string, error) {
	if p == "" {
		return "", errors.New("a volume import needs from_path")
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("from_path %q must be absolute", p)
	}
	p = filepath.Clean(p)
	if isRoot(p) {
		return "", fmt.Errorf("from_path %q is the root directory", p)
	}
	if len(s.ImportRoots) == 0 {
		return "", errors.New("volume imports are off on this node: set import_roots in the agent's agent.yaml to the directory holding the source (for example [\"/data/galerie\"]) and restart the agent")
	}
	if err := s.deniedSource(p, p); err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("from_path %s does not exist", p)
	}
	if err != nil {
		return "", fmt.Errorf("from_path %s: %w", p, err)
	}
	resolved = filepath.Clean(resolved)
	if err := s.deniedSource(p, resolved); err != nil {
		return "", err
	}

	inRoot := false
	for _, r := range s.ImportRoots {
		if !filepath.IsAbs(r) {
			continue
		}
		forms := []string{filepath.Clean(r)}
		if rr, err := filepath.EvalSymlinks(r); err == nil {
			forms = append(forms, filepath.Clean(rr))
		}
		for _, f := range forms {
			if !isRoot(f) && within(f, resolved) {
				inRoot = true
			}
		}
	}
	if !inRoot {
		return "", fmt.Errorf("from_path %s (resolved %s) is not inside an import root (import_roots %q in agent.yaml)", p, resolved, s.ImportRoots)
	}

	fi, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("from_path %s: %w", p, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("from_path %s is not a directory", p)
	}
	return resolved, nil
}

// deniedSource refuses src (from_path p, or its resolved form) when it
// lies in or holds a denied path, in either form of that path.
func (s *Scheduler) deniedSource(p, src string) error {
	type denied struct{ path, name string }
	var deny []denied
	if s.DataRoot != "" {
		root := filepath.Clean(s.DataRoot)
		deny = append(deny, denied{root, "the data root " + root})
	}
	if s.StateDir != "" {
		dir := filepath.Clean(s.StateDir)
		deny = append(deny, denied{dir, "the agent's state directory " + dir})
	}
	for _, d := range deniedImportPaths {
		deny = append(deny, denied{d, d})
	}
	for _, d := range deny {
		forms := []string{d.path}
		if r, err := filepath.EvalSymlinks(d.path); err == nil && r != d.path {
			forms = append(forms, r)
		}
		for _, b := range forms {
			if within(b, src) || within(src, b) {
				return fmt.Errorf("from_path %s overlaps %s, which imports never read", p, d.name)
			}
		}
	}
	return nil
}

// within reports whether p is dir or lies under it.
func within(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// chownTree gives dir and everything under it to uid:gid (OwnTree, or
// ownTree, which never follows a symlink a container swaps in).
func (s *Scheduler) chownTree(ctx context.Context, dir string, uid, gid int) error {
	own := s.OwnTree
	if own == nil {
		own = ownTree
	}
	return own(ctx, dir, uid, gid)
}

// tree counts the entries under dir that are not directories and sums the
// apparent size of its regular files; symlinks are not followed. It reads
// through dir's root (os.Root, volumeread.Walk): a link, a FIFO or a device
// a container swaps in for a directory meanwhile is never opened, nor leads
// it out of dir. It ends with ctx, the job's (bounded).
func tree(ctx context.Context, dir string) (files, size int64, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, 0, fmt.Errorf("measure %s: %w", dir, err)
	}
	defer root.Close()
	skipped, err := volumeread.Walk(ctx, root, func(e volumeread.WalkEntry) error {
		if e.Info.IsDir() {
			return nil
		}
		files++
		if e.Info.Mode().IsRegular() {
			size += e.Info.Size()
		}
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("measure %s: %w", dir, err)
	}
	if skipped > 0 {
		return 0, 0, fmt.Errorf("measure %s: %d directories lie over %d levels deep, so the copy can't be checked", dir, skipped, volumeread.MaxWalkDepth)
	}
	return files, size, nil
}

// parseOwner parses "uid:gid" or "uid" (gid = uid), numeric only.
func parseOwner(s string) (uid, gid int, err error) {
	u, g, found := strings.Cut(s, ":")
	if !found {
		g = u
	}
	uid, err1 := strconv.Atoi(u)
	gid, err2 := strconv.Atoi(g)
	if err1 != nil || err2 != nil || uid < 0 || gid < 0 {
		return 0, 0, fmt.Errorf("owner %q must be numeric uid:gid", s)
	}
	return uid, gid, nil
}
