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

// giveBack gives the state folder's owner every entry of it that root made
// or replaced since before (owners, taken before the command): what root
// leaves there would keep the server out. An entry that was root's before
// stays root's; a link is changed itself, never followed.
func giveBack(stateDir string, before map[string]int) error {
	fi, err := os.Stat(stateDir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	var errs []error
	for name, uid := range owners(stateDir) {
		was, existed := before[name]
		if uid != 0 || existed && was == 0 {
			continue
		}
		if err := os.Lchown(filepath.Join(stateDir, name), int(st.Uid), int(st.Gid)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
