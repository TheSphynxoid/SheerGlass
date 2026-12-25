//go:build !linux

package volumeread

import (
	"io/fs"
	"os"
	"path/filepath"
)

// dirHandle is a directory of root by its path: agents walk volumes on
// Linux (walk_linux.go); this keeps the package building and testable
// elsewhere.
type dirHandle struct {
	root *os.Root
	name string
}

func openTop(root *os.Root) (dirHandle, error) {
	d, _, err := openDir(root, ".")
	if err != nil {
		return dirHandle{}, err
	}
	d.Close()
	return dirHandle{root, "."}, nil
}

func (h dirHandle) list() ([]string, error) {
	d, _, err := openDir(h.root, h.name)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.Readdirnames(-1)
}

func (h dirHandle) open(name string) (*dirHandle, fs.FileInfo, error) {
	p := filepath.Join(h.name, name)
	info, err := h.root.Lstat(p)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		return nil, info, nil
	}
	return &dirHandle{h.root, p}, info, nil
}

func (h dirHandle) close() {}
