package backup

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

const (
	oldSnap   = "1111111111111111111111111111111111111111111111111111111111111111"
	newSnap   = "2222222222222222222222222222222222222222222222222222222222222222"
	otherSnap = "3333333333333333333333333333333333333333333333333333333333333333"
)

// snapshotsJSON is `restic snapshots --json` for two snapshots of
// galerie/<resource> holding path, and a newer one of another app.
func snapshotsJSON(resource, path string) string {
	snap := func(id, at, app string) string {
		return fmt.Sprintf(`{"id":%q,"short_id":%q,"time":%q,"paths":[%q],"tags":["org=default","app=%s","resource=%s"]}`,
			id, id[:8], at, path, app, resource)
	}
	return "[" + snap(oldSnap, "2026-12-10T03:00:00Z", "galerie") + "," +
		snap(newSnap, "2026-12-11T03:00:00Z", "galerie") + "," +
		snap(otherSnap, "2026-12-12T03:00:00Z", "wiki") + "]"
}

// otherBoxPath is p, a path of the box a snapshot was taken on, as restic
// records an absolute path where the tests run: with a volume name on
// Windows, where a path without one is not absolute.
func otherBoxPath(p string) string {
	if runtime.GOOS == "windows" {
		return "C:" + p
	}
	return p
}

// noScratchLeft fails if a restore scratch directory is left in the data root.
func noScratchLeft(t *testing.T, h *importHarness) {
	t.Helper()
	es, _ := os.ReadDir(h.root)
	for _, e := range es {
		if strings.HasPrefix(e.Name(), restoreScratchPrefix) {
			t.Errorf("scratch directory %s left behind", e.Name())
		}
	}
}

func pgRestore(target string) ImportSpec {
	return ImportSpec{Kind: ImportPostgres, FromBackup: target}
}

func TestRestorePostgresFromBackup(t *testing.T) {
	h := newImportHarness(t)
	h.world.src = pgDB{"users": 3, "photos": 250}
	h.world.dst = pgDB{}
	h.r.out = map[string]string{"snapshots": snapshotsJSON("db", "/galerie-db.dump"), "dump": dumpBytes}
	r := h.run(t, []model.BackupJob{pgJob(localTarget, offboxTarget)}, "db", pgRestore("b2"))
	if !r.OK || r.Snapshot != newSnap || r.Tables != 2 || r.Rows != 253 {
		t.Fatalf("restore = %+v, want the newest galerie snapshot, 2 tables, 253 rows", r)
	}
	var subs []string
	for _, c := range h.r.all() {
		subs = append(subs, c.args[0])
		if c.repo != offboxTarget.Repo {
			t.Errorf("restic ran on %s, not the target named", c.repo)
		}
	}
	if !slices.Equal(subs, []string{"snapshots", "dump"}) {
		t.Errorf("restic ran %q; a restore lists and dumps, and never creates a repository", subs)
	}
	if got := h.r.sub("snapshots")[0].args; !slices.Equal(got, []string{"snapshots", "--json", "--tag", "org=default,app=galerie,resource=db"}) {
		t.Errorf("snapshots args %q", got)
	}
	if got := h.r.sub("dump")[0].args; !slices.Equal(got, []string{"dump", "--", newSnap, "galerie-db.dump"}) {
		t.Errorf("dump args %q", got)
	}
	var restores [][]string
	for _, c := range h.pg.all() {
		if c.cmd[0] == "pg_restore" {
			if c.container != "sg-galerie-db" || c.stdin != dumpBytes {
				t.Errorf("pg_restore in %s read %q", c.container, c.stdin)
			}
			restores = append(restores, c.cmd)
		}
	}
	want := [][]string{{"pg_restore", "--list"},
		{"pg_restore", "--no-owner", "--no-acl", "--role=galerie", "-d", "galerie", "-U", "galerie"}}
	if !slices.EqualFunc(restores, want, slices.Equal) {
		t.Errorf("pg_restore runs %q, want %q", restores, want)
	}
	noScratchLeft(t, h)

	// A snapshot named by id; one of another app is not found.
	h = newImportHarness(t)
	h.world.src, h.world.dst = pgDB{"users": 3}, pgDB{}
	h.r.out = map[string]string{"snapshots": snapshotsJSON("db", "/galerie-db.dump"), "dump": dumpBytes}
	im := pgRestore("b2")
	im.Snapshot = oldSnap[:8]
	if r := h.run(t, []model.BackupJob{pgJob(localTarget, offboxTarget)}, "db", im); !r.OK || r.Snapshot != oldSnap {
		t.Errorf("restore by id = %+v", r)
	}
	h = newImportHarness(t)
	h.world.dst = pgDB{}
	h.r.out = map[string]string{"snapshots": snapshotsJSON("db", "/galerie-db.dump"), "dump": dumpBytes}
	im.Snapshot = otherSnap[:8]
	if r := h.run(t, []model.BackupJob{pgJob(localTarget, offboxTarget)}, "db", im); r.OK || !strings.Contains(r.Error, "no snapshot "+otherSnap[:8]) {
		t.Errorf("restore of another app's snapshot = %+v", r)
	}
	if len(h.r.sub("dump")) != 0 {
		t.Error("another app's snapshot was dumped")
	}
}

func TestRestorePostgresRefusesFilledDatabaseUnlessReplace(t *testing.T) {
	h := newImportHarness(t)
	h.world.src, h.world.dst = pgDB{"users": 3}, pgDB{"users": 1}
	h.r.out = map[string]string{"snapshots": snapshotsJSON("db", "/galerie-db.dump"), "dump": dumpBytes}
	r := h.run(t, []model.BackupJob{pgJob(localTarget)}, "db", pgRestore(LocalTarget))
	if r.OK || !strings.Contains(r.Error, "--replace") || len(h.r.sub("dump")) != 0 {
		t.Fatalf("restore over a filled database = %+v", r)
	}

	h = newImportHarness(t)
	h.world.src, h.world.dst = pgDB{"users": 3}, pgDB{"users": 1, "old": 9}
	h.r.out = map[string]string{"snapshots": snapshotsJSON("db", "/galerie-db.dump"), "dump": dumpBytes}
	im := pgRestore(LocalTarget)
	im.Replace = true
	r = h.run(t, []model.BackupJob{pgJob(localTarget)}, "db", im)
	if !r.OK || r.Tables != 1 || r.Rows != 3 {
		t.Fatalf("restore with replace = %+v", r)
	}
	last := h.pg.all()
	var restore []string
	for _, c := range last {
		if c.cmd[0] == "pg_restore" && !slices.Contains(c.cmd, "--list") {
			restore = c.cmd
		}
	}
	if !slices.Contains(restore, "--clean") || !slices.Contains(restore, "--if-exists") {
		t.Errorf("replace restore ran %q", restore)
	}
}

// A dump that does not download whole never reaches the database.
func TestRestorePostgresDownloadFailureLeavesTheDatabase(t *testing.T) {
	h := newImportHarness(t)
	h.world.dst = pgDB{"users": 1}
	h.r.out = map[string]string{"snapshots": snapshotsJSON("db", "/galerie-db.dump"), "dump": "PGDMP par"}
	h.r.fail = map[string]string{"dump": "connection reset; password " + offboxPassword}
	im := pgRestore("b2")
	im.Replace = true
	r := h.run(t, []model.BackupJob{pgJob(localTarget, offboxTarget)}, "db", im)
	if r.OK || !strings.Contains(r.Error, "download the dump") {
		t.Fatalf("restore = %+v", r)
	}
	for _, c := range h.pg.all() {
		if c.cmd[0] == "pg_restore" {
			t.Errorf("pg_restore ran after a failed download: %q", c.cmd)
		}
	}
	if h.world.dst["users"] != 1 {
		t.Errorf("database changed: %v", h.world.dst)
	}
	noScratchLeft(t, h)
}

func TestRestoreNeedsATargetOfTheResource(t *testing.T) {
	h := newImportHarness(t)
	h.world.dst = pgDB{}
	r := h.run(t, []model.BackupJob{pgJob(localTarget)}, "db", pgRestore("b2"))
	if r.OK || !strings.Contains(r.Error, `not backed up to "b2"`) || !strings.Contains(r.Error, LocalTarget) {
		t.Fatalf("restore from another target = %+v", r)
	}
	if len(h.r.all()) != 0 {
		t.Errorf("restic ran: %+v", h.r.all())
	}
}

// restoreTree has the fake restic restore the media tree under target at
// the snapshot's path.
func restoreTree(t *testing.T, snapPath string) func(target string, _ []string) {
	return func(target string, _ []string) {
		for p, body := range map[string]string{"a.jpg": "aaaaaa", "sub/b.jpg": "bbbbb", "sub/deep/c.zip": "cccc"} {
			path := filepath.Join(restoredPath(target, snapPath), filepath.FromSlash(p))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Error(err)
			}
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Error(err)
			}
		}
	}
}

func TestRestoreVolumeFromBackup(t *testing.T) {
	h := newImportHarness(t)
	_, dst := h.mediaSource(t)
	// The snapshot was taken on another box, with another data root.
	snapPath := otherBoxPath("/srv/old-box/volumes/default/galerie/media")
	h.r.out = map[string]string{"snapshots": snapshotsJSON("media", snapPath)}
	var scratch string
	tree := restoreTree(t, snapPath)
	h.r.restore = func(target string, inc []string) {
		scratch = target
		tree(target, inc)
	}
	r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromBackup: LocalTarget})
	if !r.OK || r.Snapshot != newSnap || r.Files != 3 || r.Bytes != 15 || r.SourceFiles != 3 {
		t.Fatalf("restore = %+v", r)
	}
	if !strings.HasPrefix(scratch, filepath.Join(h.root, restoreScratchPrefix)) {
		t.Errorf("restored into %s, not a scratch directory in the data root", scratch)
	}
	if got := h.r.sub("restore")[0].args; !slices.Equal(got, []string{"restore", newSnap, "--target", scratch}) {
		t.Errorf("restore args %q", got)
	}
	from := restoredPath(scratch, snapPath)
	if want := [][]string{{"-aHAX", "--numeric-ids", "--", from + "/", dst + "/"}}; !slices.EqualFunc(h.rsync.all(), want, slices.Equal) {
		t.Errorf("rsync = %q, want %q", h.rsync.all(), want)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "sub", "deep", "c.zip")); err != nil || string(b) != "cccc" {
		t.Errorf("restored file: %q, %v", b, err)
	}
	if h.chowned[filepath.Join(dst, "a.jpg")] != "10001:10001" {
		t.Errorf("restored files not given to the volume's owner: %v", h.chowned)
	}
	noScratchLeft(t, h)
}

func TestRestoreVolumeRefusals(t *testing.T) {
	snapPath := otherBoxPath("/srv/old-box/volumes/default/galerie/media")
	// A volume with files is refused before anything is downloaded.
	h := newImportHarness(t)
	_, dst := h.mediaSource(t)
	if err := os.WriteFile(filepath.Join(dst, "keep.jpg"), []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.r.out = map[string]string{"snapshots": snapshotsJSON("media", snapPath)}
	h.r.restore = restoreTree(t, snapPath)
	r := h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromBackup: LocalTarget})
	if r.OK || !strings.Contains(r.Error, "--replace") || len(h.r.sub("restore")) != 0 {
		t.Fatalf("restore over files = %+v", r)
	}

	// With replace, rsync deletes in the volume what the snapshot lacks.
	h = newImportHarness(t)
	_, dst = h.mediaSource(t)
	os.WriteFile(filepath.Join(dst, "stale.jpg"), []byte("s"), 0o644)
	h.r.out = map[string]string{"snapshots": snapshotsJSON("media", snapPath)}
	h.r.restore = restoreTree(t, snapPath)
	r = h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromBackup: LocalTarget, Replace: true})
	if !r.OK || !slices.Contains(h.rsync.all()[0], "--delete") {
		t.Fatalf("replace restore = %+v, rsync %q", r, h.rsync.all())
	}

	// A snapshot of more than one directory is not a volume backup.
	h = newImportHarness(t)
	h.mediaSource(t)
	h.r.out = map[string]string{"snapshots": strings.ReplaceAll(snapshotsJSON("media", snapPath), `"paths":[`, `"paths":["/etc",`)}
	r = h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromBackup: LocalTarget})
	if r.OK || !strings.Contains(r.Error, "2 paths") || len(h.r.sub("restore")) != 0 {
		t.Fatalf("restore of a two-path snapshot = %+v", r)
	}

	// A snapshot that restores nothing at its path fails.
	h = newImportHarness(t)
	h.mediaSource(t)
	h.r.out = map[string]string{"snapshots": snapshotsJSON("media", snapPath)}
	r = h.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromBackup: LocalTarget})
	if r.OK || !strings.Contains(r.Error, "did not restore") || len(h.rsync.all()) != 0 {
		t.Fatalf("empty restore = %+v", r)
	}
	noScratchLeft(t, h)
}

func TestRestoreSpecValidate(t *testing.T) {
	for _, im := range []ImportSpec{
		{Kind: ImportPostgres, FromBackup: "b2"},
		{Kind: ImportVolume, FromBackup: LocalTarget, Snapshot: "abcdef12", Replace: true},
	} {
		if err := im.Validate(); err != nil {
			t.Errorf("%+v: %v", im, err)
		}
	}
	bad := map[string]ImportSpec{
		"kind":        {Kind: "mysql", FromBackup: "b2"},
		"from_path":   {Kind: ImportVolume, FromBackup: "b2", FromPath: "/data"},
		"takes no":    {Kind: ImportPostgres, FromBackup: "b2", FromContainer: srcContainer},
		"from_backup": {Kind: ImportPostgres, FromBackup: "../b2"},
		"needs":       {Kind: ImportPostgres, Snapshot: "abcdef12"},
		"snapshot":    {Kind: ImportPostgres, FromBackup: "b2", Snapshot: "latest"},
	}
	bad["needs"] = ImportSpec{Kind: ImportPostgres, Snapshot: "abcdef12"}
	for want, im := range bad {
		if want == "needs" {
			want = "from_backup"
		}
		if err := im.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want an error saying %q", im, err, want)
		}
	}
}
