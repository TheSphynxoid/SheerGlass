//go:build !unix

package store

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"os"
)

// pinned is a no-op off Unix (tests only): the check is the file's mode.
type pinned struct{}

func pinPlain(path string) (*pinned, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return &pinned{}, nil
}

func (p *pinned) Close() error { return nil }

func plainInfo(fi fs.FileInfo) bool { return fi.Mode().IsRegular() }

func (p *pinned) openedBy(context.Context, *sql.DB) error { return nil }
