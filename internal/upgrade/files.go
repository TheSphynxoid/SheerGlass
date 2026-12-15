package upgrade

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// copyIfExists copies src to dst (mode kept) and reports whether src existed.
func copyIfExists(src, dst string) (bool, error) {
	fi, err := os.Stat(src)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, copyFile(src, dst, fi.Mode().Perm())
}

// copyFile copies src over dst atomically (a temp file in dst's directory,
// then a rename), with mode.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return writeFrom(dst, in, mode)
}

// linkBinary makes dst a symlink to target, atomically: a new link renamed
// over dst. Whatever dst was (a file, or a link to another release) is
// replaced, never written through, and a running process keeps its file.
func linkBinary(target, dst string) error {
	tmp := filepath.Join(filepath.Dir(dst), "."+filepath.Base(dst)+".link")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(dst))
}

// WriteAtomic writes data to p atomically with mode (a temp file in p's
// directory, then a rename).
func WriteAtomic(p string, data []byte, mode os.FileMode) error { return writeAtomic(p, data, mode) }

func writeAtomic(p string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".new-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	return finish(tmp, p, mode, err)
}

func writeFrom(p string, r io.Reader, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".new-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(tmp, r)
	return finish(tmp, p, mode, err)
}

func finish(tmp *os.File, p string, mode os.FileMode, err error) error {
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), mode)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), p)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return syncDir(filepath.Dir(p))
}

// restoreDB puts the snapshot snap back as db. The snapshot is first
// copied next to db; only then are db's -wal and -shm removed (they belong
// to the database being replaced) and the copy renamed over db, so a failed
// copy leaves the current database whole. The result gets db's owner.
func restoreDB(snap, db string) error {
	ref := db
	if !fileExists(ref) {
		ref = filepath.Dir(db)
	}
	owner, err := ownerOf(ref)
	if err != nil {
		return err
	}
	in, err := os.Open(snap)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(db), "."+filepath.Base(db)+".restore-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(tmp, in)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), 0o600)
	}
	if err == nil {
		err = owner.apply(tmp.Name())
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	for _, p := range []string{db + "-wal", db + "-shm"} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			os.Remove(tmp.Name())
			return err
		}
	}
	if err := os.Rename(tmp.Name(), db); err != nil {
		return err
	}
	return syncDir(filepath.Dir(db))
}

// syncFile flushes p to disk (VACUUM INTO does not).
func syncFile(p string) error {
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// syncDir flushes a directory's entries (a rename) to disk; a no-op where
// directories cannot be opened for that (Windows, in tests).
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer d.Close()
	_ = d.Sync()
	return nil
}

// chownLike gives each existing path the owner of ref.
func chownLike(ref string, paths ...string) error {
	owner, err := ownerOf(ref)
	if err != nil {
		return err
	}
	for _, p := range paths {
		if !fileExists(p) {
			continue
		}
		if err := owner.apply(p); err != nil {
			return err
		}
	}
	return nil
}

// agentAccessSince is the first release with agent_access.
const agentAccessSince = "v0.21.0"

// crossesAgentAccess reports whether a rollback that leaves release left
// for release target must end every agent's access: a release before
// agentAccessSince reads agent_grants, which the newer releases emptied
// and no longer keep in step. It holds unless both are known to be on the
// same side; a version that is not valid semver ("dev", "") counts as on
// the far side, so an unknown rollback fails closed. A pre-release of
// agentAccessSince counts as newer when left and as older when the target.
func crossesAgentAccess(left, target string) bool {
	if semver.IsValid(target) && semver.Compare(target, agentAccessSince) >= 0 {
		return false // the target keeps agent_access itself
	}
	if semver.IsValid(left) {
		core := semver.Canonical(left)
		if pre := semver.Prerelease(core); pre != "" {
			core = strings.TrimSuffix(core, pre)
		}
		if semver.Compare(core, agentAccessSince) < 0 {
			return false // both before agent access: both read agent_grants
		}
	}
	return true
}

// failCloseAgents empties agent_grants, refresh_tokens and api_tokens of
// kind 'agent' in the SQLite file db, in one transaction, and gives any
// -wal or -shm file it leaves db's owner. It never logs row contents.
func failCloseAgents(db string) error {
	if err := store.FailCloseAgents(context.Background(), db); err != nil {
		return err
	}
	owner, err := ownerOf(db)
	if err != nil {
		return err
	}
	for _, p := range []string{db + "-wal", db + "-shm"} {
		if fileExists(p) {
			if err := owner.apply(p); err != nil {
				return err
			}
		}
	}
	return nil
}
