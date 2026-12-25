package volumeread

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Walk calls fn for every entry under root, each directory's entries in the
// order of their names and each before what is under it, with its path
// (slash-separated, relative to root) and its entry as the directory's
// listing gave it; root's own directory is opened, not given to fn. It is
// for a live volume, which the app's containers change while it walks:
// each directory is opened as a directory only (openDir), so a FIFO, a
// device or a link standing where a directory was listed is never opened,
// nor walked, and neither is one gone meanwhile. Names need not be UTF-8.
// ctx is looked at before each entry: its end ends the walk with its
// error, as does fn's error or a directory that can't be read.
func Walk(ctx context.Context, root *os.Root, fn func(p string, d fs.DirEntry) error) error {
	d, _, err := openDir(root, ".")
	if err != nil {
		return err
	}
	return walkDir(ctx, root, ".", d, fn)
}

// walkDir walks the entries of d, the directory name of root, which it
// closes once they are listed: a deep tree holds one descriptor at a time.
func walkDir(ctx context.Context, root *os.Root, name string, d *os.File, fn func(p string, d fs.DirEntry) error) error {
	ents, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return &fs.PathError{Op: "readdir", Path: name, Err: unwrapPath(err)}
	}
	slices.SortFunc(ents, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, e := range ents {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := path.Join(name, e.Name())
		if err := fn(p, e); err != nil {
			return err
		}
		if !e.IsDir() {
			continue
		}
		sub, _, err := openDir(root, filepath.FromSlash(p))
		if errors.Is(err, errNotDir) || errors.Is(err, fs.ErrNotExist) {
			continue // changed or removed since it was listed
		}
		if err != nil {
			return err
		}
		if err := walkDir(ctx, root, p, sub, fn); err != nil {
			return err
		}
	}
	return nil
}

// unwrapPath is the error a *fs.PathError holds, so that a path that is
// only a descriptor's is not given on.
func unwrapPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
