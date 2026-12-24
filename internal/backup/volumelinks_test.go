package backup

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// What root's tools do in a live volume runs where no link inside the
// volume is followed: restic's backup reads the volume so, and the rsync of
// an import and of a restore writes it so. Every other command (a dump's
// backup, the repository's own commands) is run as before.
func TestVolumeToolsRunWhereNoLinkIsFollowed(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	dir := filepath.Join(h.root, "volumes", "default", "galerie", "media")
	if rs := h.s.Backup(ctx, volJob(localTarget, offboxTarget)); len(rs) != 2 || !rs[0].OK || !rs[1].OK {
		t.Fatalf("volume backup = %+v", rs)
	}
	if rs := h.s.Backup(ctx, pgJob()); len(rs) != 1 || !rs[0].OK {
		t.Fatalf("dump backup = %+v", rs)
	}
	var reads int
	for _, c := range h.r.all() {
		isVolume := c.args[0] == "backup" && slices.Contains(c.args, dir)
		switch {
		case isVolume && c.volume != dir:
			t.Errorf("restic %q reads the volume with %q, want it read where no link in %s is followed", c.args, c.volume, dir)
		case !isVolume && c.volume != "":
			t.Errorf("restic %q runs on the volume %q", c.args, c.volume)
		case isVolume:
			reads++
		}
	}
	if reads != 2 {
		t.Errorf("%d backups of the volume, want 2 (one per target)", reads)
	}

	im := newImportHarness(t)
	src, dst := im.mediaSource(t)
	if r := im.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromPath: src}); !r.OK {
		t.Fatalf("volume import failed: %+v", r)
	}
	if want := []string{"write:" + dst}; !slices.Equal(im.rsync.volumes, want) {
		t.Errorf("the import's rsync runs on %q, want %q", im.rsync.volumes, want)
	}

	rs := newImportHarness(t)
	_, dst = rs.mediaSource(t)
	snapPath := otherBoxPath("/srv/old-box/volumes/default/galerie/media")
	rs.r.out = map[string]string{"snapshots": snapshotsJSON("media", snapPath)}
	rs.r.restore = restoreTree(t, snapPath)
	if r := rs.run(t, []model.BackupJob{ownedVolJob()}, "media", ImportSpec{Kind: ImportVolume, FromBackup: LocalTarget}); !r.OK {
		t.Fatalf("restore = %+v", r)
	}
	if want := []string{"write:" + dst}; !slices.Equal(rs.rsync.volumes, want) {
		t.Errorf("the restore's rsync runs on %q, want %q", rs.rsync.volumes, want)
	}
	for _, c := range rs.r.all() {
		if c.volume != "" {
			t.Errorf("restic %q of the restore runs on the volume %q: it restores into its scratch directory", c.args, c.volume)
		}
	}
}
