package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockState takes the state folder for this process until release is called:
// the server has it while it runs, and scrub needs it to itself. The lock is
// the open file's, so a process that dies holds nothing. errStateInUse means
// that another process has it; any other error, that it can't be told, as on a
// file system without locks.
func lockState(stateDir string) (release func(), err error) {
	path := filepath.Join(stateDir, "serve.lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	// Made by root (scrub or clear-setting on a bound box): the server's.
	if err := ownLikeFolder(f, stateDir); err != nil {
		f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		f.Close()
		return nil, errStateInUse
	} else if err != nil {
		f.Close()
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return func() { f.Close() }, nil
}

// ownState refuses a command that isn't run by the state folder's owner: files
// of the database that root makes would keep the server out.
func ownState(stateDir string) error {
	fi, err := os.Stat(stateDir)
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s belongs to another user: run this as its owner, the server's user (sudo -u sheerglass)", stateDir)
	}
	return nil
}

// owners is the owner of each entry of stateDir, by name.
func owners(stateDir string) map[string]int {
	out := map[string]int{}
	ents, err := os.ReadDir(stateDir)
	if err != nil {
		return out
	}
	for _, e := range ents {
		if fi, err := os.Lstat(filepath.Join(stateDir, e.Name())); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				out[e.Name()] = int(st.Uid)
			}
		}
	}
	return out
}

// syscallNoFollow refuses to open a link.
const syscallNoFollow = syscall.O_NOFOLLOW

// givenBack are the names in the state folder that scrub and clear-setting
// make, the only ones giveBack changes.
var givenBack = []string{clearedNote, clearedNote + ".tmp", "serve.lock", stateDB + "-wal", stateDB + "-shm", stateDB + "-journal"}

// giveBack gives the state folder's owner each entry of givenBack that root
// made or replaced since before (owners, taken before the command): what
// root leaves there would keep the server out. Only a regular file with one
// link is changed, never through a link; an entry that was root's before
// stays root's.
func giveBack(stateDir string, before map[string]int) error {
	uid, gid, ok := folderOwner(stateDir)
	if !ok {
		return nil
	}
	var errs []error
	for _, name := range givenBack {
		p := filepath.Join(stateDir, name)
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		st, sok := fi.Sys().(*syscall.Stat_t)
		was, existed := before[name]
		if !sok || st.Uid != 0 || existed && was == 0 || !fi.Mode().IsRegular() || st.Nlink != 1 {
			continue
		}
		if err := os.Lchown(p, uid, gid); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// folderOwner is the owner of dir.
func folderOwner(dir string) (uid, gid int, ok bool) {
	fi, err := os.Stat(dir)
	if err != nil {
		return 0, 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// ownLikeFolder gives an open file that root just made the folder's owner,
// before anything is in it: a kill leaves no file of root's.
func ownLikeFolder(f *os.File, dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	uid, gid, ok := folderOwner(dir)
	if !ok || uid == 0 {
		return nil
	}
	return f.Chown(uid, gid)
}
