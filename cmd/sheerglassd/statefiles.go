package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/TheSphynxoid/sheerglass/internal/safefile"
)

// Root acts on the state folder, which the server's user owns, only through
// the folder's descriptor (package safefile): never through a link put there.

// readStateFile reads the regular file p of a folder, at most max bytes; a
// link is refused.
func readStateFile(p string, max int64) ([]byte, error) {
	d, err := safefile.OpenDir(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.ReadFile(filepath.Base(p), max)
}

// renameInFolder renames old to new, two names of one folder; neither is
// followed.
func renameInFolder(old, new string) error {
	if filepath.Dir(old) != filepath.Dir(new) {
		return fmt.Errorf("rename %s: %s is in another folder", old, new)
	}
	d, err := safefile.OpenDir(filepath.Dir(old))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Rename(filepath.Base(old), filepath.Base(new))
}

// openStateFile opens the regular file p of a folder for reading; a link is
// refused.
func openStateFile(p string) (*os.File, error) {
	d, err := safefile.OpenDir(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.Open(filepath.Base(p))
}

// removeAllInFolder removes p, an entry of its folder, and all it holds; a link
// is removed, never followed.
func removeAllInFolder(p string) error {
	d, err := safefile.OpenDir(filepath.Dir(p))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.RemoveAll(filepath.Base(p))
}
