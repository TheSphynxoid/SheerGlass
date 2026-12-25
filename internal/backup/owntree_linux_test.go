//go:build linux

package backup

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// inodeKey names an inode by device and number.
type inodeKey struct{ dev, ino uint64 }

// inodeRecorder is a chown for ownTreeWith that records the inode each
// descriptor holds instead of changing it, so these tests need no root.
type inodeRecorder struct {
	mu   sync.Mutex
	seen map[inodeKey]bool
}

func newInodeRecorder() *inodeRecorder { return &inodeRecorder{seen: map[inodeKey]bool{}} }

func (r *inodeRecorder) chown(fd, _, _ int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen[inodeKey{st.Dev, st.Ino}] = true
	return nil
}

// inodesUnder is the inode of dir and of everything under it, symlinks
// not followed.
func inodesUnder(t *testing.T, dir string) map[inodeKey]string {
	t.Helper()
	out := map[inodeKey]string{}
	err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		out[inodeKey{st.Dev, st.Ino}] = p
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// raceTree makes a volume holding a/ (with files and a deeper directory)
// and a host directory beside it holding files the volume must never
// reach.
func raceTree(t *testing.T) (vol, host string) {
	t.Helper()
	base := t.TempDir()
	vol, host = filepath.Join(base, "vol"), filepath.Join(base, "host")
	for _, d := range []string{filepath.Join(vol, "a", "deep"), filepath.Join(host, "sub")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{
		filepath.Join(vol, "top.jpg"), filepath.Join(vol, "a", "f.jpg"), filepath.Join(vol, "a", "deep", "g.jpg"),
		filepath.Join(host, "shadow"), filepath.Join(host, "sub", "key"),
	} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return vol, host
}

// setOwnTreeHook sets ownTreeHook for the test.
func setOwnTreeHook(t *testing.T, hook func(string)) {
	t.Helper()
	ownTreeHook = hook
	t.Cleanup(func() { ownTreeHook = nil })
}

// noHostInode fails the test for every host inode rec was given.
func noHostInode(t *testing.T, rec *inodeRecorder, host map[inodeKey]string) {
	t.Helper()
	for k, p := range host {
		if rec.seen[k] {
			t.Errorf("host path %s was given to the volume's owner", p)
		}
	}
}

// ownTree reaches every entry of the volume (directories, files, a FIFO,
// a symlink itself) and nothing a symlink in it points to.
func TestOwnTreeGivesEveryEntryAndFollowsNoSymlink(t *testing.T) {
	vol, host := raceTree(t)
	if err := os.Symlink(host, filepath.Join(vol, "a", "out")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(host, "shadow"), filepath.Join(vol, "shadow")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(vol, "a", "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := newInodeRecorder()
	if err := ownTreeWith(context.Background(), vol, 10001, 10001, rec.chown); err != nil {
		t.Fatal(err)
	}
	for k, p := range inodesUnder(t, vol) {
		if !rec.seen[k] {
			t.Errorf("%s was not given to the volume's owner", p)
		}
	}
	noHostInode(t, rec, inodesUnder(t, host))
}

// A container swaps a directory for a symlink to the host after the walk
// listed it. The old walk (filepath.WalkDir and Lchown by path) then
// listed the host directory and changed its files' owner: Lchown follows
// a symlink on the way to the last name. ownTree gives the symlink itself
// to the owner and goes no further.
func TestOwnTreeRaceSymlinkSwappedForADirectory(t *testing.T) {
	vol, host := raceTree(t)
	a := filepath.Join(vol, "a")
	setOwnTreeHook(t, func(p string) {
		if p == a {
			swapForSymlink(t, a, host)
		}
	})
	rec := newInodeRecorder()
	if err := ownTreeWith(context.Background(), vol, 10001, 10001, rec.chown); err != nil {
		t.Fatal(err)
	}
	noHostInode(t, rec, inodesUnder(t, host))
	fi, err := os.Lstat(a)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	if fi.Mode()&fs.ModeSymlink == 0 || !rec.seen[inodeKey{st.Dev, st.Ino}] {
		t.Errorf("the swapped-in symlink itself was not given to the owner")
	}
}

// A container swaps a directory the walk is already inside for a symlink
// to the host, between two of its entries: the next entry is still
// reached through the directory the walk holds open, never through the
// path, which now leads to the host.
func TestOwnTreeRaceSymlinkSwappedForTheParent(t *testing.T) {
	vol, host := raceTree(t)
	a := filepath.Join(vol, "a")
	setOwnTreeHook(t, func(p string) {
		if filepath.Dir(p) == a {
			if fi, err := os.Lstat(a); err == nil && fi.IsDir() {
				swapForSymlink(t, a, host)
			}
		}
	})
	rec := newInodeRecorder()
	if err := ownTreeWith(context.Background(), vol, 10001, 10001, rec.chown); err != nil {
		t.Fatal(err)
	}
	noHostInode(t, rec, inodesUnder(t, host))
	// The moved directory's files were still reached, by descriptor.
	for k, p := range inodesUnder(t, a+".moved") {
		if !rec.seen[k] {
			t.Errorf("%s (moved during the walk) was not given to the owner", p)
		}
	}
}

// swapForSymlink moves directory dir aside (to dir.moved) and puts a
// symlink to target in its place, as a container in the volume could.
func swapForSymlink(t *testing.T, dir, target string) {
	t.Helper()
	if err := os.Rename(dir, dir+".moved"); err != nil {
		t.Error(err)
		return
	}
	if err := os.Symlink(target, dir); err != nil {
		t.Error(err)
	}
}

// A container swaps a directory and a symlink to the host back and forth
// as fast as it can while the walk runs, many times over: the host is
// never reached, whichever way each race falls.
func TestOwnTreeRaceConcurrentSwapper(t *testing.T) {
	vol, host := raceTree(t)
	hostInodes := inodesUnder(t, host)
	a, aside := filepath.Join(vol, "a"), filepath.Join(vol, "a.real")
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			// a is the directory, then a symlink to the host, then the
			// directory again; errors (a walk holding nothing) are fine.
			os.Rename(a, aside)
			os.Symlink(host, a)
			os.Remove(a)
			os.Rename(aside, a)
		}
	}()
	rec := newInodeRecorder()
	for range 500 {
		if err := ownTreeWith(context.Background(), vol, 10001, 10001, rec.chown); err != nil {
			t.Error(err)
			break
		}
	}
	close(stop)
	<-done
	noHostInode(t, rec, hostInodes)
}

// As root, the import's chown (a Scheduler with no OwnTree) really gives
// the volume to its owner, a symlink itself included, and leaves a host
// file swapped in mid-walk with its owner.
func TestOwnTreeAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing a file's owner to another user needs root")
	}
	vol, host := raceTree(t)
	if err := os.Symlink(filepath.Join(host, "shadow"), filepath.Join(vol, "shadow")); err != nil {
		t.Fatal(err)
	}
	a := filepath.Join(vol, "a")
	setOwnTreeHook(t, func(p string) {
		if p == a {
			swapForSymlink(t, a, host)
		}
	})
	if err := (&Scheduler{}).chownTree(context.Background(), vol, 10001, 10002); err != nil {
		t.Fatal(err)
	}
	owner := func(p string) (uint32, uint32) {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		return st.Uid, st.Gid
	}
	for _, p := range []string{vol, filepath.Join(vol, "top.jpg"), filepath.Join(vol, "shadow"), a} {
		if u, g := owner(p); u != 10001 || g != 10002 {
			t.Errorf("%s owned by %d:%d, want 10001:10002", p, u, g)
		}
	}
	for _, p := range inodesUnder(t, host) {
		if u, g := owner(p); u != 0 || g != 0 {
			t.Errorf("host path %s owned by %d:%d, want 0:0", p, u, g)
		}
	}
}
