//go:build !windows

package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// readOnly takes the right to write in folder away until the test ends.
func readOnly(t *testing.T, folder string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root may write anywhere")
	}
	if err := os.Chmod(folder, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(folder, 0o755) })
}

type ownedBy struct {
	fs.FileInfo
	uid uint32
}

func (o ownedBy) Sys() any { return &syscall.Stat_t{Uid: o.uid} }

// Where others may make files too, a working folder that somebody else made
// is not used; one of this user's own is closed to them first.
func TestStageOnlyFromThisUser(t *testing.T) {
	dir := filepath.Join(t.TempDir(), stageName)
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := stageIsMine(dir, ownedBy{fi, uint32(os.Geteuid()) + 1}); ok || err != nil {
		t.Errorf("another user's folder: %v, %v", ok, err)
	}
	st, err := takeStage(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.close()
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
}
