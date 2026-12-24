package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// SQLite writes temporary files with pages of the database in them: the
// migration to encrypted columns one with the old plain text, and VACUUM
// another. It deletes each while it is open, so none stays by name, but the
// disk keeps its blocks. By default they go to /var/tmp. They belong in the
// state folder, on the disk where the database is anyway.
//
// SQLite reads the folder from the environment once, at its first use in the
// process.
const tempDirEnv = "SQLITE_TMPDIR"

var tempDir struct {
	sync.Mutex
	set, used bool
}

// SetTempDir has SQLite put its temporary files in dir, for the life of the
// process. It works once, and only before the process first opens a database:
// later SQLite wouldn't look, so it is an error then. Without it, the folder of
// the first database that is opened is taken.
func SetTempDir(dir string) error {
	if fi, err := os.Stat(dir); err != nil {
		return fmt.Errorf("store: the folder for temporary files: %w", err)
	} else if !fi.IsDir() || !filepath.IsAbs(dir) {
		return fmt.Errorf("store: %s can't be the folder for temporary files: it must be a folder, given from the root", dir)
	}
	tempDir.Lock()
	defer tempDir.Unlock()
	if tempDir.used || tempDir.set {
		return errors.New("store: the folder for temporary files is set too late: this process has a database open already, or had one")
	}
	if err := os.Setenv(tempDirEnv, dir); err != nil {
		return fmt.Errorf("store: the folder for temporary files: %w", err)
	}
	tempDir.set = true
	return nil
}

// useTempDir is called before any database is opened, with its absolute path.
func useTempDir(path string) error {
	tempDir.Lock()
	defer tempDir.Unlock()
	if tempDir.used {
		return nil
	}
	if !tempDir.set {
		if err := os.Setenv(tempDirEnv, filepath.Dir(path)); err != nil {
			return fmt.Errorf("store: the folder for temporary files: %w", err)
		}
	}
	tempDir.used = true
	return nil
}
