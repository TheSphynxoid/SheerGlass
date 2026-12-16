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
// the open file's, so a process that dies holds nothing. Only the folder's
// owner may: files of the database made by root would keep the server out.
func lockState(stateDir string) (release func(), err error) {
	fi, err := os.Stat(stateDir)
	if err != nil {
		return nil, err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s belongs to another user: run this as the server's, with sudo -u sheerglass", stateDir)
	}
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
