package volumeread

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
)

// MaxWalkDepth is how deep Walk goes: a directory MaxWalkDepth levels below
// the root is listed, and its entries are given to fn, but a directory
// among them is not walked; Walk counts each such one.
var MaxWalkDepth = 4096

// WalkEntry is one entry Walk gives fn: its own name, its depth (1 in the
// root's own directory), and its lstat, taken through its directory's
// descriptor (Info.Sys is the system's own). Path builds its path,
// slash-separated, relative to the root; it is valid during fn only.
type WalkEntry struct {
	Name  string
	Depth int
	Info  fs.FileInfo
	stack []string
}

// Path is e's path relative to the root, built when asked for.
func (e WalkEntry) Path() string { return path.Join(append(slices.Clone(e.stack), e.Name)...) }

// Walk calls fn for every entry under root, each directory's entries in the
// order of their names and each before what is under it; root's own
// directory is opened, not given to fn. It is for a live volume, which the
// app's containers change while it walks: each directory is reached from
// the one that listed it, by its name relative to that directory's
// descriptor (on Linux; through the root elsewhere), never by its path
// again, and is opened as a directory only (O_PATH|O_NOFOLLOW, fstat, then
// "." with O_DIRECTORY|O_NONBLOCK), so a FIFO, a device or a link standing
// where a directory was listed is never opened, nor walked, and a
// directory swapped for a link above the walk leads it nowhere. One gone
// meanwhile is passed over. Names need not be UTF-8. A walk holds one
// descriptor a level, and goes no deeper than MaxWalkDepth: skipped is how
// many directories it did not walk for that. ctx is looked at before each
// entry: its end ends the walk with its error, as does fn's error or a
// directory that can't be read.
func Walk(ctx context.Context, root *os.Root, fn func(e WalkEntry) error) (skipped int, err error) {
	top, err := openTop(root)
	if err != nil {
		return 0, err
	}
	defer top.close()
	w := &walker{ctx: ctx, fn: fn}
	err = w.dir(top, ".", 0)
	return w.skipped, err
}

type walker struct {
	ctx     context.Context
	fn      func(WalkEntry) error
	stack   []string
	skipped int
}

// dir walks the entries of the directory h (at name, for errors), depth
// levels below the root.
func (w *walker) dir(h dirHandle, name string, depth int) error {
	ents, err := h.list()
	if err != nil {
		return &fs.PathError{Op: "readdir", Path: name, Err: unwrapPath(err)}
	}
	slices.SortFunc(ents, func(a, b string) int { return strings.Compare(a, b) })
	for _, n := range ents {
		if err := w.ctx.Err(); err != nil {
			return err
		}
		child, info, err := h.open(n)
		if errors.Is(err, fs.ErrNotExist) {
			continue // removed since it was listed
		}
		if err != nil {
			return &fs.PathError{Op: "open", Path: n, Err: unwrapPath(err)}
		}
		err = w.fn(WalkEntry{Name: n, Depth: depth + 1, Info: info, stack: w.stack})
		if err == nil && child != nil {
			if depth+1 > MaxWalkDepth {
				w.skipped++
			} else {
				w.stack = append(w.stack, n)
				err = w.dir(*child, n, depth+1)
				w.stack = w.stack[:len(w.stack)-1]
			}
		}
		if child != nil {
			child.close()
		}
		if err != nil {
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
