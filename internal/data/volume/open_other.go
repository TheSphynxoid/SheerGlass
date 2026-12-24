//go:build !linux

package volume

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// OpenDir is open_linux.go's, checked with Lstat one step at a time (volumes
// are Linux's; this serves tests and development elsewhere).
func OpenDir(dataRoot, dir string, create bool) (f *os.File, created bool, err error) {
	base := filepath.Clean(filepath.Join(dataRoot, "volumes"))
	rel, err := filepath.Rel(base, filepath.Clean(dir))
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, false, fmt.Errorf("%s is not inside %s", dir, base)
	}
	if create {
		if err := os.MkdirAll(base, 0o755); err != nil {
			return nil, false, err
		}
	}
	at := base
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		at = filepath.Join(at, part)
		created = false
		fi, err := os.Lstat(at)
		if errors.Is(err, fs.ErrNotExist) && create {
			if err := os.Mkdir(at, 0o750); err != nil {
				return nil, false, err
			}
			created = true
			continue
		}
		if err != nil {
			return nil, false, err
		}
		if !fi.IsDir() {
			return nil, false, fmt.Errorf("%s is a link or not a directory; a volume's path never goes through one", at)
		}
	}
	f, err = os.Open(dir)
	return f, created, err
}
