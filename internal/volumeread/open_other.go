//go:build !linux

package volumeread

import (
	"io/fs"
	"os"
)

// openRegular opens name in root for reading and refuses anything but a
// regular file. Copy-out runs on Linux agents; this path keeps the package
// building and testable elsewhere (see open_linux.go for the real one).
func openRegular(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	f, err := root.OpenFile(name, readFlag, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, nil, errNotRegular
	}
	return f, st, nil
}
