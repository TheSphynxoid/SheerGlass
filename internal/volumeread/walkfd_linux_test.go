package volumeread

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Every descriptor a walk holds of a volume's directories is close-on-exec:
// a command the agent starts meanwhile, for this volume or another, never
// inherits one.
func TestWalkHoldsOnlyCloseOnExecDescriptors(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a", "b", "c"), 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	checked := 0
	_, err = Walk(context.Background(), root, func(e WalkEntry) error {
		if e.Path() != "a/b/c" {
			return nil
		}
		ents, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			return err
		}
		for _, ent := range ents {
			fd, _ := strconv.Atoi(ent.Name())
			target, err := os.Readlink("/proc/self/fd/" + ent.Name())
			if err != nil || !strings.HasPrefix(target, dir) {
				continue
			}
			flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
			if err != nil {
				continue // the descriptor ReadDir itself used, closed since
			}
			checked++
			if flags&unix.FD_CLOEXEC == 0 {
				t.Errorf("descriptor %d of %s is not close-on-exec", fd, target)
			}
		}
		return nil
	})
	if err != nil || checked < 3 {
		t.Errorf("walk: %v; checked %d descriptors, want the root's and each level's", err, checked)
	}
}
