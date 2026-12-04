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

// openDir opens name in root and refuses anything but a directory
// (readFlag: on other unix systems O_NONBLOCK|O_NOCTTY keep a FIFO or a
// terminal from blocking or attaching).
func openDir(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	d, err := root.OpenFile(name, readFlag, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := d.Stat()
	if err != nil || !st.IsDir() {
		d.Close()
		return nil, nil, errNotDir
	}
	return d, st, nil
}
