//go:build !unix

package store

import (
	"database/sql"
	"fmt"
	"os"
)

// pinned is a check of the file's mode alone off Unix (tests only).
type pinned struct{ size int64 }

func pinPlain(path string) (*pinned, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return &pinned{size: fi.Size()}, nil
}

func (p *pinned) Close() error { return nil }

func (p *pinned) openedBy(*sql.Conn, string) error { return nil }

func checkpointsOnClose(*sql.Conn, bool) error { return nil }

func sidecarsOpened(string, *pinned, *pinned) error { return nil }
