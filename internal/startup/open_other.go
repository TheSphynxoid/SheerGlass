//go:build !unix

package startup

import (
	"errors"
	"os"
)

// openNoFollow opens path for reading, refusing a link at its end. SheerGlass
// runs on Linux; this is for the tests.
func openNoFollow(path string) (*os.File, error) {
	if fi, err := os.Lstat(path); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, errors.New("the progress file is not a regular file")
	}
	return os.Open(path)
}
