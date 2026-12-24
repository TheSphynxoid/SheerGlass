package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// An upgrade run again in the same second as one that was stopped (whose
// backup, whole or begun, is there) makes a backup of its own, and the
// newest is found by name, among folders of older releases too.
func TestTwoUpgradesInOneSecond(t *testing.T) {
	b := newBox(t)
	now := time.Date(2026, 12, 17, 13, 57, 46, 0, time.UTC)
	second := now.Format("20060102T150405Z")
	b.fakeBackup("20261216T100000Z", false) // an older release's, a day before
	b.fakeBackup(second, false)             // the stopped run's, whole
	u := b.upgrader(true, false)
	u.Now = func() time.Time { return now }
	must(t, u.Run(context.Background()))
	got := b.backups()
	if !slices.Contains(got, second+"-0002") {
		t.Fatalf("backups %v", got)
	}
	rp, err := b.upgrader(true, false).PlanRollback("", true, false)
	must(t, err)
	if filepath.Base(rp.Dir) != second+"-0002" {
		t.Errorf("the rollback picks %s", rp.Dir)
	}
	// A folder begun by another run is never shared: the next number.
	must(t, os.MkdirAll(filepath.Join(b.paths.Backups, ".new-"+second+"-0003"), 0o700))
	final, dir, err := u.newBackupDir(now)
	must(t, err)
	if filepath.Base(final) != second+"-0004" || filepath.Base(dir) != ".new-"+second+"-0004" {
		t.Errorf("made %s, %s", final, dir)
	}
	// Order by name is order by time: a later second sorts after every
	// folder of an earlier one.
	names := []string{"20261217T135747Z", second + "-0010", second, "20261216T100000Z", second + "-0002"}
	slices.Sort(names)
	if want := []string{"20261216T100000Z", second, second + "-0002", second + "-0010", "20261217T135747Z"}; !slices.Equal(names, want) {
		t.Errorf("sorted %v", names)
	}
	for _, n := range names {
		if !backupDirRe.MatchString(n) {
			t.Errorf("%s is no backup folder's name", n)
		}
	}
}
