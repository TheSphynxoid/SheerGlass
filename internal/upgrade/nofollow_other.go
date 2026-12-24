//go:build !unix

package upgrade

import (
	"fmt"
	"os"
)

// openNoFollow refuses a symbolic link. Off Unix (tests only) it checks
// with Lstat, then makes sure the file opened is the one checked.
func openNoFollow(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s %w", path, errSymlink)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, fmt.Errorf("%s changed while it was opened", path)
	}
	return f, nil
}

// openNoBlock opens path for reading (tests only off Unix).
func openNoBlock(path string) (*os.File, error) { return os.Open(path) }
