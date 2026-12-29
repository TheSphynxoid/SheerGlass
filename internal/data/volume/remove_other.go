//go:build !linux

package volume

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// RemoveDir is remove_linux.go's, after OpenDir's checks of the way to it
// (volumes are Linux's; this serves tests and development elsewhere).
func RemoveDir(dataRoot, dir string) (removed bool, err error) {
	parent, _, err := OpenDir(dataRoot, filepath.Dir(dir), false)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	parent.Close()
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.IsDir() {
		return true, os.Remove(dir)
	}
	return true, os.RemoveAll(dir)
}
