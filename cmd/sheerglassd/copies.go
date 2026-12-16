package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
)

// Whole copies of the state database that can be left in its folder, each made
// by something that removes it when it ends, and didn't because it was killed.
var (
	// The folder of the server's own state backup.
	selfCopyName = regexp.MustCompile(`^` + regexp.QuoteMeta(backup.SelfCopyPrefix) + `[0-9]+$`)
	// What a rollback copies beside the database before it takes its place
	// (restoreDB in internal/upgrade/files.go).
	rollbackCopyName = regexp.MustCompile(`^\.` + regexp.QuoteMeta(stateDB) + `\.restore-[0-9]+$`)
	// What sheerglassd restore writes.
	restoreCopyName = backup.RestoreTemp(stateDB)
)

// inUseFor is how long after its last write a rollback's copy may still be in
// use: a rollback is root's and takes no lock. It renames the copy right after
// it wrote it.
const inUseFor = time.Minute

// removeCopies removes those copies from stateDir and returns the names of what
// it removed. Its error names what is left. The caller has the folder to itself
// (lockState) and a database in it, so no state backup is running, and a restore
// that is still writing looks for its file before it uses it.
//
// Only a folder of the first name and regular files of the others are removed.
// A link is neither, and none is followed, in the folder either.
func removeCopies(stateDir string, now time.Time) (gone []string, err error) {
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return nil, err
	}
	var left []error
	for _, name := range names {
		folder, rollback := selfCopyName.MatchString(name), rollbackCopyName.MatchString(name)
		if !folder && !rollback && name != restoreCopyName {
			continue
		}
		path := filepath.Join(stateDir, name)
		fi, err := root.Lstat(name)
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
		case folder && !fi.IsDir(), !folder && !fi.Mode().IsRegular():
			continue // nothing that SheerGlass made
		case rollback && now.Sub(fi.ModTime()) < inUseFor:
			err = errors.New("a rollback may be using it")
		case folder:
			err = root.RemoveAll(name)
		default:
			err = root.Remove(name)
		}
		if err != nil {
			left = append(left, fmt.Errorf("%s: %w", path, err))
			continue
		}
		gone = append(gone, name)
	}
	return gone, errors.Join(left...)
}
