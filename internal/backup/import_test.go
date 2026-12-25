package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime/readonly"
)

const (
	srcContainer = "galerie-postgres-1"
	// srcPassword is in the source container's env; nothing may carry it.
	srcPassword = "s0urce-pg-p4ssword"
)

// pgCall is one command run in a source (export) or managed container.
type pgCall struct {
	export    bool
	container string
	cmd       []string
	stdin     string
}

// fakePG answers the runtime's Exec, ExecInput and ExportFrom with handle.
type fakePG struct {
	mu     sync.Mutex
	calls  []pgCall
	handle func(c pgCall) (string, error)
}

func (f *fakePG) run(ctx context.Context, c pgCall, stdin io.Reader, stdout io.Writer) error {
	if stdin != nil {
		// Like the runtime, stop reading when ctx ends.
		type res struct {
			b   []byte
			err error
		}
		ch := make(chan res, 1)
		go func() {
			b, err := io.ReadAll(stdin)
			ch <- res{b, err}
		}()
		select {
		case r := <-ch:
			if r.err != nil {
				return r.err
			}
			c.stdin = string(r.b)
		case <-ctx.Done():
			return fmt.Errorf("exec in %s: %w", c.container, ctx.Err())
		}
	}
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	out, err := f.handle(c)
	if out != "" && stdout != nil {
		if _, werr := io.WriteString(stdout, out); werr != nil {
			return werr
		}
	}
	if err != nil {
		return err
	}
	return ctx.Err()
}

func (f *fakePG) Exec(ctx context.Context, container string, cmd []string, stdout io.Writer) error {
	return f.run(ctx, pgCall{container: container, cmd: slices.Clone(cmd)}, nil, stdout)
}

func (f *fakePG) ExecInput(ctx context.Context, container string, cmd []string, stdin io.Reader, stdout io.Writer) error {
	return f.run(ctx, pgCall{container: container, cmd: slices.Clone(cmd)}, stdin, stdout)
}

func (f *fakePG) ExportFrom(ctx context.Context, container string, cmd []string, stdout io.Writer) error {
	if err := readonly.CheckSource(container); err != nil {
		return err
	}
	if err := readonly.CheckCommand(cmd); err != nil {
		return err
	}
	return f.run(ctx, pgCall{export: true, container: container, cmd: slices.Clone(cmd)}, nil, stdout)
}

func (f *fakePG) all() []pgCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// query is the -c argument of a psql call ("" for others).
func (c pgCall) query() string {
	if i := slices.Index(c.cmd, "-c"); i >= 0 && i+1 < len(c.cmd) {
		return c.cmd[i+1]
	}
	return ""
}

// pgDB is a fake database: its user tables and their row counts.
type pgDB map[string]int

func (d pgDB) countsOut() string {
	var b strings.Builder
	for _, t := range slices.Sorted(mapsKeys(d)) {
		fmt.Fprintf(&b, "%s\x00%d\n", t, d[t])
	}
	return b.String()
}

func mapsKeys(d pgDB) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range d {
			if !yield(k) {
				return
			}
		}
	}
}

// pgWorld fakes a source and a target database; pg_restore copies the
// source's tables into the target (unless restoreTo overrides what lands).
type pgWorld struct {
	src, dst  pgDB
	restoreTo pgDB // what the target holds after pg_restore; src when nil
	dumpFail  bool
}

func (w *pgWorld) handle(c pgCall) (string, error) {
	switch {
	case c.export && c.cmd[0] == "pg_dump":
		if w.dumpFail {
			return "PGDMP partial", fmt.Errorf("exec in %s: pg_dump exited with code 1", c.container)
		}
		return dumpBytes, nil
	case c.export && c.cmd[0] == "psql" && c.query() == countQuery:
		return w.src.countsOut(), nil
	case !c.export && c.cmd[0] == "psql" && c.query() == tablesQuery:
		return fmt.Sprintf("%d\n", len(w.dst)), nil
	case !c.export && c.cmd[0] == "psql" && c.query() == countQuery:
		return w.dst.countsOut(), nil
	case !c.export && c.cmd[0] == "pg_restore":
		if c.stdin != dumpBytes {
			return "", fmt.Errorf("pg_restore read %q", c.stdin)
		}
		if slices.Contains(c.cmd, "--list") {
			return "; Archive created at 2026-12-11 03:00:00 UTC\n215; 1259 16385 TABLE public users galerie\n", nil
		}
		to := w.restoreTo
		if to == nil {
			to = w.src
		}
		if w.dst == nil || slices.Contains(c.cmd, "--clean") {
			w.dst = pgDB{}
		}
		for k, v := range to {
			w.dst[k] = v
		}
		return "", nil
	}
	return "", fmt.Errorf("unexpected %+v", c)
}

// importHarness is a Scheduler with fake databases, rsync and chown.
type importHarness struct {
	*harness
	pg      *fakePG
	world   *pgWorld
	rsync   *fakeRsync
	mu      sync.Mutex
	imports []ImportResult
	chowned map[string]string // path -> "uid:gid"
}

func newImportHarness(t *testing.T) *importHarness {
	t.Helper()
	h := &importHarness{harness: newHarness(t), world: &pgWorld{}, rsync: &fakeRsync{}, chowned: map[string]string{}}
	h.pg = &fakePG{handle: func(c pgCall) (string, error) { return h.world.handle(c) }}
	h.s.Exec, h.s.Export, h.s.Rsync = h.pg, h.pg, h.rsync
	// Sources (mediaSource) and the data root share this test's temporary
	// parent directory.
	h.s.ImportRoots = []string{filepath.Dir(h.root)}
	// The fake records every path under the directory it is given; the
	// real ownTree is tested in owntree_linux_test.go.
	h.s.OwnTree = func(_ context.Context, dir string, uid, gid int) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		return filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			h.chowned[p] = fmt.Sprintf("%d:%d", uid, gid)
			return nil
		})
	}
	h.s.ReportImport = func(_ context.Context, r ImportResult) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.imports = append(h.imports, r)
		return nil
	}
	return h
}

// run queues one import request for jobs and returns its reported result.
func (h *importHarness) run(t *testing.T, jobs []model.BackupJob, resource string, im ImportSpec) ImportResult {
	t.Helper()
	h.s.SetJobs(jobs)
	h.s.Request(Request{ID: "im-1", App: "galerie", Resource: resource, Kind: KindImport, Import: &im})
	h.s.Tick(context.Background())
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.imports) != 1 {
		t.Fatalf("reported %d import results, want 1: %+v", len(h.imports), h.imports)
	}
	r := h.imports[0]
	if r.RequestID != "im-1" || r.App != "galerie" || r.Resource != resource || r.Kind != im.Kind {
		t.Errorf("result names %+v", r)
	}
	if len(h.reported()) != 0 {
		t.Errorf("an import reported backup results: %+v", h.reported())
	}
	b, _ := json.Marshal(r)
	for _, secret := range []string{localPassword, offboxPassword, srcPassword} {
		if strings.Contains(string(b), secret) {
			t.Errorf("secret in import result %s", b)
		}
	}
	return r
}

func pgImport() ImportSpec {
	return ImportSpec{Kind: ImportPostgres, FromContainer: srcContainer, Database: "galerie", User: "galerie"}
}

func TestImportPostgresArgv(t *testing.T) {
	h := newImportHarness(t)
	h.world.src = pgDB{"users": 3, "galleries": 10, "photos": 250}
	r := h.run(t, []model.BackupJob{pgJob(), volJob()}, "db", pgImport())
	if !r.OK || r.Error != "" {
		t.Fatalf("import failed: %+v", r)
	}
	if r.Tables != 3 || r.Rows != 263 || len(r.Mismatched) != 0 {
		t.Errorf("result counts %+v, want 3 tables, 263 rows", r)
	}

	psql := func(user, db, q string) []string {
		return []string{"psql", "-X", "-q", "-A", "-t", "-z", "-U", user, "-d", db, "-c", q}
	}
	want := []pgCall{
		{container: "sg-galerie-db", cmd: psql("galerie", "galerie", tablesQuery)},
		{export: true, container: srcContainer, cmd: []string{"pg_dump", "-Fc", "-U", "galerie", "galerie"}},
		{container: "sg-galerie-db", cmd: []string{"pg_restore", "--no-owner", "--no-acl", "--role=galerie", "-d", "galerie", "-U", "galerie"}, stdin: dumpBytes},
		{export: true, container: srcContainer, cmd: psql("galerie", "galerie", countQuery)},
		{container: "sg-galerie-db", cmd: psql("galerie", "galerie", countQuery)},
	}
	got := h.pg.all()
	// pg_dump and pg_restore run concurrently; their order is not fixed.
	slices.SortStableFunc(got[1:3], func(a, b pgCall) int {
		if a.export == b.export {
			return 0
		}
		if a.export {
			return -1
		}
		return 1
	})
	if len(got) != len(want) {
		t.Fatalf("calls =\n%+v\nwant\n%+v", got, want)
	}
	for i := range want {
		if got[i].export != want[i].export || got[i].container != want[i].container || !slices.Equal(got[i].cmd, want[i].cmd) || got[i].stdin != want[i].stdin {
			t.Errorf("call %d = %+v\nwant %+v", i, got[i], want[i])
		}
		if got[i].export {
			if err := readonly.CheckCommand(got[i].cmd); err != nil {
				t.Errorf("source command %q is not read-only: %v", got[i].cmd, err)
			}
		}
	}
	if len(h.r.all()) != 0 || len(h.rsync.all()) != 0 {
		t.Errorf("a postgres import ran restic %v or rsync %v", h.r.all(), h.rsync.all())
	}
}

func TestImportPostgresRefusesFilledTargetUnlessReplace(t *testing.T) {
	h := newImportHarness(t)
	h.world.src = pgDB{"users": 3}
	h.world.dst = pgDB{"users": 1, "old": 7}
	r := h.run(t, []model.BackupJob{pgJob()}, "db", pgImport())
	if r.OK || !strings.Contains(r.Error, "already has 2 tables") || !strings.Contains(r.Error, "--replace") {
		t.Errorf("import into a filled database: %+v", r)
	}
	for _, c := range h.pg.all() {
		if c.cmd[0] != "psql" {
			t.Errorf("ran %q after finding the target filled", c.cmd)
		}
	}

	// --replace restores with --clean --if-exists; a table only the target
	// had is a mismatch.
	h = newImportHarness(t)
	h.world.src = pgDB{"users": 3}
	h.world.dst = pgDB{"users": 1}
	im := pgImport()
	im.Replace = true
	r = h.run(t, []model.BackupJob{pgJob()}, "db", im)
	if !r.OK {
		t.Fatalf("replace import failed: %+v", r)
	}
	var restore []string
	for _, c := range h.pg.all() {
		if c.cmd[0] == "pg_restore" {
			restore = c.cmd
		}
	}
	if want := []string{"pg_restore", "--no-owner", "--no-acl", "--role=galerie", "-d", "galerie", "-U", "galerie", "--clean", "--if-exists"}; !slices.Equal(restore, want) {
		t.Errorf("pg_restore = %q, want %q", restore, want)
	}
}

func TestImportPostgresCountMismatch(t *testing.T) {
	h := newImportHarness(t)
	h.world.src = pgDB{"users": 3, "photos": 250, "tags": 4}
	h.world.restoreTo = pgDB{"users": 3, "photos": 249, "extra": 1} // tags missing
	r := h.run(t, []model.BackupJob{pgJob()}, "db", pgImport())
	if r.OK {
		t.Fatalf("mismatched import reported OK: %+v", r)
	}
	if want := []string{"extra", "photos", "tags"}; !slices.Equal(r.Mismatched, want) {
		t.Errorf("mismatched = %q, want %q", r.Mismatched, want)
	}
	for _, s := range []string{"photos", "tags", "extra", "250", "249"} {
		if !strings.Contains(r.Error, s) {
			t.Errorf("error %q does not mention %s", r.Error, s)
		}
	}
}

func TestImportPostgresDumpFailureFailsRestore(t *testing.T) {
	h := newImportHarness(t)
	h.world.src = pgDB{"users": 3}
	h.world.dumpFail = true
	r := h.run(t, []model.BackupJob{pgJob()}, "db", pgImport())
	if r.OK || !strings.Contains(r.Error, "pg_dump") {
		t.Errorf("failed dump: %+v", r)
	}
	for _, c := range h.pg.all() {
		if c.query() == countQuery {
			t.Errorf("counted rows after a failed dump: %q", c.cmd)
		}
	}
}

func TestImportRefusesManagedSource(t *testing.T) {
	for _, from := range []string{"sg-galerie-db", "sg-other-db"} {
		h := newImportHarness(t)
		im := pgImport()
		im.FromContainer = from
		r := h.run(t, []model.BackupJob{pgJob()}, "db", im)
		if r.OK || !strings.Contains(r.Error, "managed by SheerGlass") {
			t.Errorf("import from %s: %+v", from, r)
		}
		if n := len(h.pg.all()); n != 0 {
			t.Errorf("import from %s ran %d commands", from, n)
		}
	}
}

func TestImportRefusesWrongKindOrUnknownResource(t *testing.T) {
	h := newImportHarness(t)
	r := h.run(t, []model.BackupJob{pgJob(), volJob()}, "media", pgImport())
	if r.OK || !strings.Contains(r.Error, "volume") {
		t.Errorf("postgres import into a volume: %+v", r)
	}
	h = newImportHarness(t)
	r = h.run(t, []model.BackupJob{pgJob()}, "nope", pgImport())
	if r.OK || !strings.Contains(r.Error, "galerie/nope") {
		t.Errorf("import into an unknown resource: %+v", r)
	}
	if len(h.pg.all()) != 0 {
		t.Errorf("ran %+v", h.pg.all())
	}
}

// fakeRsync copies the source tree into the destination like rsync -a,
// skipping files named in skip.
type fakeRsync struct {
	mu    sync.Mutex
	calls [][]string
	// volumes is each call's Cmd.Volume, "write:" before it with
	// VolumeWrite.
	volumes []string
	skip    map[string]bool
	fail    string
}

func (f *fakeRsync) Run(_ context.Context, c Cmd) error {
	f.mu.Lock()
	f.calls = append(f.calls, slices.Clone(c.Args))
	v := c.Volume
	if c.VolumeWrite {
		v = "write:" + v
	}
	f.volumes = append(f.volumes, v)
	f.mu.Unlock()
	if f.fail != "" {
		return errors.New(f.fail)
	}
	src, dst := c.Args[len(c.Args)-2], c.Args[len(c.Args)-1]
	if slices.Contains(c.Args, "--delete") {
		// Delete in dst what src lacks.
		err := filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(dst, p)
			if _, serr := os.Lstat(filepath.Join(src, rel)); errors.Is(serr, fs.ErrNotExist) {
				if err := os.RemoveAll(p); err != nil {
					return err
				}
				if d.IsDir() {
					return filepath.SkipDir
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		if f.skip[d.Name()] {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o644)
	})
}

func (f *fakeRsync) all() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// mediaSource makes a source tree of 3 files, 6+5+4 bytes, and the
// volume's (empty) directory.
func (h *importHarness) mediaSource(t *testing.T) (src, dst string) {
	t.Helper()
	src = filepath.Join(t.TempDir(), "galerie")
	for p, body := range map[string]string{"a.jpg": "aaaaaa", "sub/b.jpg": "bbbbb", "sub/deep/c.zip": "cccc"} {
		path := filepath.Join(src, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dst = filepath.Join(h.root, "volumes", "default", "galerie", "media")
	if err := os.MkdirAll(dst, 0o750); err != nil {
		t.Fatal(err)
	}
	return src, dst
}

// snapshot lists every path under dir with its content, to prove a tree
// was not changed.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		var body []byte
		if !d.IsDir() {
			if body, err = os.ReadFile(p); err != nil {
				return err
			}
		}
		out[p] = string(body)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func ownedVolJob() model.BackupJob {
	j := volJob()
	j.Owner = "10001:10001"
	return j
}

func TestImportVolumeVerifies(t *testing.T) {
	h := newImportHarness(t)
	src, dst := h.mediaSource(t)
	before := snapshot(t, src)
	r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src})
	if !r.OK {
		t.Fatalf("volume import failed: %+v", r)
	}
	if r.Files != 3 || r.Bytes != 15 || r.SourceFiles != 3 || r.SourceBytes != 15 {
		t.Errorf("counts %+v, want 3 files and 15 bytes on both sides", r)
	}
	if want := [][]string{{"-aHAX", "--numeric-ids", "--", src + "/", dst + "/"}}; !slices.EqualFunc(h.rsync.all(), want, slices.Equal) {
		t.Errorf("rsync = %q, want %q", h.rsync.all(), want)
	}
	for _, p := range []string{dst, filepath.Join(dst, "a.jpg"), filepath.Join(dst, "sub"), filepath.Join(dst, "sub", "deep", "c.zip")} {
		if h.chowned[p] != "10001:10001" {
			t.Errorf("%s chowned to %q, want 10001:10001", p, h.chowned[p])
		}
	}
	for p := range h.chowned {
		if strings.HasPrefix(p, src) {
			t.Errorf("source path %s chowned", p)
		}
	}
	if after := snapshot(t, src); !mapsEqual(before, after) {
		t.Errorf("source changed:\nbefore %v\nafter  %v", before, after)
	}

	// A copy that misses a file fails, naming both sides' counts.
	h = newImportHarness(t)
	src, _ = h.mediaSource(t)
	h.rsync.skip = map[string]bool{"b.jpg": true}
	r = h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src})
	if r.OK || r.Files != 2 || r.Bytes != 10 || r.SourceFiles != 3 || r.SourceBytes != 15 {
		t.Errorf("short copy: %+v", r)
	}
	for _, s := range []string{"3 files", "15 bytes", "2 files", "10 bytes"} {
		if !strings.Contains(r.Error, s) {
			t.Errorf("error %q does not say %q", r.Error, s)
		}
	}

	// --replace makes rsync delete what the source no longer has, in the
	// volume only.
	h = newImportHarness(t)
	src, dst = h.mediaSource(t)
	r = h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src, Replace: true})
	if want := [][]string{{"-aHAX", "--numeric-ids", "--delete", "--", src + "/", dst + "/"}}; !r.OK || !slices.EqualFunc(h.rsync.all(), want, slices.Equal) {
		t.Errorf("replace: %+v, rsync = %q, want %q", r, h.rsync.all(), want)
	}
	for _, a := range h.rsync.all()[0] {
		if strings.Contains(a, "remove-source") {
			t.Errorf("rsync told to remove source files: %q", h.rsync.all()[0])
		}
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func TestImportVolumeRefusesPaths(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "none")
	for _, c := range []struct {
		from func(root, dst string) string
		want string
	}{
		{func(string, string) string { return "" }, "from_path"},
		{func(string, string) string { return "relative/galerie" }, "absolute"},
		{func(root, _ string) string { return filepath.VolumeName(root) + string(filepath.Separator) }, "root"},
		{func(root, _ string) string { return root }, "data root"},
		{func(_, dst string) string { return dst }, "data root"},
		{func(root, _ string) string { return filepath.Join(root, "backups") }, "data root"},
		{func(root, _ string) string { return filepath.Dir(root) }, "data root"}, // holds the data root
		{func(string, string) string { return missing }, "not exist"},
		{func(string, string) string { return file }, "directory"},
	} {
		h := newImportHarness(t)
		_, dst := h.mediaSource(t)
		from := c.from(h.root, dst)
		r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: from})
		if r.OK || !strings.Contains(r.Error, c.want) {
			t.Errorf("from_path %q: %+v, want an error saying %q", from, r, c.want)
		}
		if n := len(h.rsync.all()); n != 0 {
			t.Errorf("from_path %q: rsync ran", from)
		}
	}
}

func TestImportVolumeRefusesNonEmptyVolumeUnlessReplace(t *testing.T) {
	h := newImportHarness(t)
	src, dst := h.mediaSource(t)
	if err := os.WriteFile(filepath.Join(dst, "staging-upload.jpg"), []byte("zz"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src})
	if r.OK || !strings.Contains(r.Error, "not empty") || !strings.Contains(r.Error, "--replace") {
		t.Errorf("import into a non-empty volume: %+v", r)
	}
	if n := len(h.rsync.all()); n != 0 {
		t.Errorf("rsync ran %d times into a non-empty volume", n)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "staging-upload.jpg")); err != nil || string(b) != "zz" {
		t.Errorf("volume file changed: %q, %v", b, err)
	}
	// An empty subdirectory is an entry too.
	h = newImportHarness(t)
	src, dst = h.mediaSource(t)
	if err := os.Mkdir(filepath.Join(dst, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src}); r.OK {
		t.Errorf("import into a volume with a directory: %+v", r)
	}

	// With --replace it runs (rsync --delete, as TestImportVolumeVerifies checks).
	h = newImportHarness(t)
	src, dst = h.mediaSource(t)
	if err := os.WriteFile(filepath.Join(dst, "a.jpg"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	r = h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src, Replace: true})
	if !r.OK || len(h.rsync.all()) != 1 || !slices.Contains(h.rsync.all()[0], "--delete") {
		t.Errorf("replace into a non-empty volume: %+v, rsync %q", r, h.rsync.all())
	}
}

func TestImportVolumeRsyncFailure(t *testing.T) {
	h := newImportHarness(t)
	src, _ := h.mediaSource(t)
	h.rsync.fail = "rsync -aHAX: exit status 23: some files could not be transferred"
	r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src})
	if r.OK || !strings.Contains(r.Error, "exit status 23") {
		t.Errorf("rsync failure: %+v", r)
	}
	if len(h.chowned) != 0 {
		t.Errorf("chowned after a failed copy: %v", h.chowned)
	}
}

func TestImportSpecValidate(t *testing.T) {
	ok := []ImportSpec{
		pgImport(),
		{Kind: ImportVolume, FromPath: "/data/galerie"},
		{Kind: ImportVolume, FromPath: "/data/galerie", Replace: true},
	}
	for _, im := range ok {
		if err := im.Validate(); err != nil {
			t.Errorf("%+v: %v", im, err)
		}
	}
	bad := map[string]ImportSpec{
		"kind":           {Kind: "mysql"},
		"managed":        {Kind: ImportPostgres, FromContainer: "sg-galerie-db", Database: "galerie", User: "galerie"},
		"container":      {Kind: ImportPostgres, Database: "galerie", User: "galerie"},
		"database":       {Kind: ImportPostgres, FromContainer: srcContainer, Database: "-f", User: "galerie"},
		"user":           {Kind: ImportPostgres, FromContainer: srcContainer, Database: "galerie", User: "a b"},
		"from_path":      {Kind: ImportPostgres, FromContainer: srcContainer, Database: "galerie", User: "galerie", FromPath: "/x"},
		"absolute":       {Kind: ImportVolume, FromPath: "data/galerie"},
		"root":           {Kind: ImportVolume, FromPath: "/"},
		"from_container": {Kind: ImportVolume, FromPath: "/data", FromContainer: srcContainer},
	}
	for want, im := range bad {
		if err := im.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want an error saying %q", im, err, want)
		}
	}
}

// Without import_roots a volume import is refused, naming the setting.
func TestImportVolumeNeedsImportRoots(t *testing.T) {
	h := newImportHarness(t)
	h.s.ImportRoots = nil
	src, _ := h.mediaSource(t)
	r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src})
	if r.OK || !strings.Contains(r.Error, "import_roots") || !strings.Contains(r.Error, "agent.yaml") {
		t.Errorf("import without import_roots: %+v", r)
	}
	if n := len(h.rsync.all()); n != 0 {
		t.Errorf("rsync ran %d times", n)
	}
}

// A source must resolve inside an import root: a path outside every root,
// and a symlink inside a root that leads out of it (or into the data root
// or the state directory), are refused.
func TestImportVolumeStaysInImportRoots(t *testing.T) {
	h := newImportHarness(t)
	src, _ := h.mediaSource(t)
	h.s.ImportRoots = []string{filepath.Join(t.TempDir(), "allowed")}
	if err := os.MkdirAll(h.s.ImportRoots[0], 0o755); err != nil {
		t.Fatal(err)
	}
	r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src})
	if r.OK || !strings.Contains(r.Error, "not inside an import root") {
		t.Errorf("source outside the roots: %+v", r)
	}

	// Inside the root it runs, from the resolved path.
	h = newImportHarness(t)
	src, _ = h.mediaSource(t)
	h.s.ImportRoots = []string{src}
	r = h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src})
	if !r.OK || len(h.rsync.all()) != 1 {
		t.Fatalf("source equal to its root: %+v", r)
	}

	// Symlinks inside a root are followed before the checks.
	for _, c := range []struct{ name, want string }{
		{"out", "not inside an import root"},
		{"data", "data root"},
		{"state", "state directory"},
	} {
		h := newImportHarness(t)
		src, dst := h.mediaSource(t)
		stateDir := filepath.Join(filepath.Dir(h.root), "agent-state")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		h.s.StateDir = stateDir
		root := filepath.Join(t.TempDir(), "imports")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		h.s.ImportRoots = []string{root}
		target := map[string]string{"out": src, "data": dst, "state": stateDir}[c.name]
		link := filepath.Join(root, c.name)
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlinks: %v", err)
		}
		r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: link})
		if r.OK || !strings.Contains(r.Error, c.want) {
			t.Errorf("symlink to %s: %+v, want an error saying %q", c.name, r, c.want)
		}
		if n := len(h.rsync.all()); n != 0 {
			t.Errorf("symlink to %s: rsync ran", c.name)
		}
	}
}

// System and SheerGlass state directories are refused whatever the roots
// say, as is a source that holds one of them.
func TestImportVolumeDenylist(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux paths")
	}
	for _, c := range []struct{ root, from, want string }{
		{"/etc", "/etc/ssh", "/etc"},
		{"/root", "/root/.ssh", "/root"},
		{"/home", "/home/someone", "/home"},
		{"/proc", "/proc/self", "/proc"},
		{"/sys", "/sys/kernel", "/sys"},
		{"/dev", "/dev/disk", "/dev"},
		{"/boot", "/boot/grub", "/boot"},
		{"/run", "/run/secrets", "/run"},
		{"/var/lib/sheerglassd", "/var/lib/sheerglassd", "/var/lib/sheerglassd"},
		{"/var/lib/sheerglass", "/var/lib/sheerglass/x", "/var/lib/sheerglass"},
		{"/var", "/var/lib", "/var/lib/sheerglass"}, // holds the state dirs
	} {
		h := newImportHarness(t)
		h.mediaSource(t)
		h.s.ImportRoots = []string{c.root}
		r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: c.from})
		if r.OK || !strings.Contains(r.Error, "overlaps "+c.want) {
			t.Errorf("from_path %s (root %s): %+v, want refusal naming %s", c.from, c.root, r, c.want)
		}
		if n := len(h.rsync.all()); n != 0 {
			t.Errorf("from_path %s: rsync ran", c.from)
		}
	}
}

// A node may serve two organisations with an app and resource of one name.
// A request naming its organisation runs that organisation's job alone,
// whichever comes first in the assignment: an import goes into its own
// organisation's database, a backup reports its own organisation. One
// naming none (a server older than A2b, whose node serves one) is matched
// by app and resource, as before.
func TestRequestRunsItsOrganisationsJob(t *testing.T) {
	mine, theirs := pgJob(), pgJob()
	mine.Org, theirs.Org = "o1", "o2"
	theirs.Container = "sg-o2pfx-galerie-db"
	for _, jobs := range [][]model.BackupJob{{mine, theirs}, {theirs, mine}} {
		h := newImportHarness(t)
		h.world.src = pgDB{"users": 3}
		h.s.SetJobs(jobs)
		im := pgImport()
		h.s.Request(Request{ID: "im-1", Org: "o1", App: "galerie", Resource: "db", Kind: KindImport, Import: &im})
		h.s.Tick(context.Background())
		calls := len(h.pg.all())
		for _, c := range h.pg.all() {
			if !c.export && c.container != mine.Container {
				t.Errorf("jobs %s first: the import ran %q in %s, want o1's %s", jobs[0].Org, c.cmd[0], c.container, mine.Container)
			}
		}
		h.s.Request(Request{ID: "br-1", Org: "o2", App: "galerie", Resource: "db", Kind: KindBackup})
		h.s.Tick(context.Background())
		for _, c := range h.pg.all()[calls:] {
			if c.container != theirs.Container {
				t.Errorf("jobs %s first: the backup ran %q in %s, want o2's %s", jobs[0].Org, c.cmd[0], c.container, theirs.Container)
			}
		}
		h.mu.Lock()
		imports := slices.Clone(h.imports)
		h.mu.Unlock()
		if len(imports) != 1 || !imports[0].OK {
			t.Errorf("jobs %s first: import results %+v", jobs[0].Org, imports)
		}
		res := h.reported()
		if len(res) != 1 || res[0].RequestID != "br-1" || res[0].Org != "o2" {
			t.Errorf("jobs %s first: backup results %+v, want br-1 of o2", jobs[0].Org, res)
		}
	}
	if i := jobOf([]model.BackupJob{mine}, Request{App: "galerie", Resource: "db"}); i != 0 {
		t.Errorf("a request naming no organisation: job %d, want 0", i)
	}
	if i := jobOf([]model.BackupJob{mine}, Request{Org: "o2", App: "galerie", Resource: "db"}); i != -1 {
		t.Errorf("a request of another organisation: job %d, want none", i)
	}
}

// An import or a restore writes only into a volume's own directory: never
// into one that holds, or lies inside, a directory a container on the node
// binds (rsync --delete would put what the source holds, a link included,
// where a container's volume is). Without a way to tell what is bound, it
// writes nothing.
func TestImportNeverWritesAroundABoundVolume(t *testing.T) {
	h := newImportHarness(t)
	src, dst := h.mediaSource(t)
	org := filepath.Dir(filepath.Dir(dst)) // volumes/default
	h.s.BoundDirs = func(context.Context) ([]string, error) { return []string{dst}, nil }
	around := ownedVolJob()
	around.Path = "default"
	r := h.run(t, []model.BackupJob{around}, "media", ImportSpec{Kind: ImportVolume, FromPath: src, Replace: true})
	if r.OK || len(h.rsync.all()) != 0 {
		t.Errorf("import into %s, around a bound volume: %+v, rsync %q", org, r, h.rsync.all())
	}
	// Into the bound volume itself: as before.
	h = newImportHarness(t)
	src, dst = h.mediaSource(t)
	h.s.BoundDirs = func(context.Context) ([]string, error) { return []string{dst}, nil }
	r = h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src, Replace: true})
	if !r.OK {
		t.Errorf("import into the volume itself: %+v", r)
	}
	// What is bound can't be told: nothing is written.
	h = newImportHarness(t)
	src, _ = h.mediaSource(t)
	h.s.BoundDirs = func(context.Context) ([]string, error) { return nil, errors.New("engine down") }
	if r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src}); r.OK || len(h.rsync.all()) != 0 {
		t.Errorf("import while the bound directories can't be told: %+v", r)
	}
}
