// Package volumeread reads files out of an app's volume for copy-out. The
// agent runs it as root over directories that app containers can write, so
// nothing it does may leave the volume: every path is checked before it is
// opened, and every open goes through an os.Root on the volume directory,
// so a symlink on the way to a path is followed only while it stays inside
// the volume. A symlink named by the path is refused, and one inside a
// copied directory is never followed (a tar writes it as a symlink entry
// with its literal target). FIFOs, sockets and devices are refused or skipped, and
// never opened for reading: on Linux a file is first opened O_PATH (which
// opens nothing), checked to be regular, and only then reopened through
// that descriptor (openRegular), so a container that swaps a device node
// in after a check cannot make the root agent open it. It only reads; it never writes to the
// volume. Its errors name paths inside the volume, never the host path.
package volumeread

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Kinds of entries.
const (
	KindFile = "file" // one regular file, sent as is
	KindTar  = "tar"  // a directory, sent as a tar stream
)

// errNotRegular is openRegular's refusal of anything but a regular file.
var errNotRegular = errors.New("not a regular file")

// ErrTooLarge is the error of a read that would pass its max.
var ErrTooLarge = errors.New("over the copy's max")

// Entry is what Open found: a regular file (File, Size, Mode) or a
// directory (Dir, to give WriteTar with Root). Close it.
type Entry struct {
	Kind string
	Size int64
	Mode fs.FileMode
	File *os.File // KindFile only
	Root *os.Root // the volume's root
	Dir  string   // KindTar only: the directory, slash-separated, "." for the whole volume
}

// Close closes the entry's file and root.
func (e Entry) Close() error {
	var err error
	if e.File != nil {
		err = e.File.Close()
	}
	if e.Root != nil {
		err = errors.Join(err, e.Root.Close())
	}
	return err
}

// CleanPath checks p, a slash-separated path inside a volume, and returns
// it with "" as ".". It refuses NUL bytes, backslashes, absolute paths
// (Unix or Windows), any ".." element and a path that is not already clean
// ("a//b", "./a", "a/").
func CleanPath(p string) (string, error) {
	if p == "" {
		return ".", nil
	}
	switch {
	case strings.ContainsRune(p, 0):
		return "", errors.New("path holds a NUL byte")
	case strings.Contains(p, `\`):
		return "", fmt.Errorf("path %q holds a backslash; use / between names", p)
	case strings.HasPrefix(p, "/") || filepath.IsAbs(p) || filepath.VolumeName(p) != "" || hasDrive(p):
		return "", fmt.Errorf("path %q must be relative to the volume", p)
	}
	for _, el := range strings.Split(p, "/") {
		if el == ".." {
			return "", fmt.Errorf("path %q must not hold ..", p)
		}
	}
	if path.Clean(p) != p {
		return "", fmt.Errorf("path %q is not clean (try %q)", p, path.Clean(p))
	}
	return p, nil
}

// hasDrive reports whether p starts like a Windows drive ("C:"), which is
// refused on every system so a path means the same everywhere.
func hasDrive(p string) bool {
	return len(p) >= 2 && p[1] == ':' && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z')
}

// Open opens path p inside volumeDir: a regular file or a directory. A
// symlink named by p is refused, as is any path that a symlink on the way
// would take out of the volume (os.Root), and anything that is neither a
// regular file nor a directory.
func Open(volumeDir, p string) (Entry, error) {
	p, err := CleanPath(p)
	if err != nil {
		return Entry{}, err
	}
	root, err := os.OpenRoot(volumeDir)
	if err != nil {
		return Entry{}, errors.New("the volume's directory cannot be opened on the node")
	}
	e, err := open(root, p)
	if err != nil {
		root.Close()
		return Entry{}, err
	}
	return e, nil
}

func open(root *os.Root, p string) (Entry, error) {
	name := filepath.FromSlash(p)
	fi, err := root.Lstat(name)
	if err != nil {
		return Entry{}, describe(p, err)
	}
	switch m := fi.Mode(); {
	case m&fs.ModeSymlink != 0:
		return Entry{}, fmt.Errorf("%s is a symbolic link; copy what it points to by its own path", p)
	case m.IsDir():
		return Entry{Kind: KindTar, Mode: m, Root: root, Dir: p}, nil
	case !m.IsRegular():
		return Entry{}, fmt.Errorf("%s is not a regular file or a directory", p)
	}
	f, st, err := openRegular(root, name)
	if errors.Is(err, errNotRegular) {
		// It changed between the check and the open.
		return Entry{}, fmt.Errorf("%s is not a regular file", p)
	}
	if err != nil {
		return Entry{}, describe(p, err)
	}
	return Entry{Kind: KindFile, Size: st.Size(), Mode: st.Mode(), File: f, Root: root}, nil
}

// describe is err about volume path p without the host path.
func describe(p string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s: no such file or directory", p)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("%s: permission denied", p)
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s: %v", p, pe.Err)
	}
	return fmt.Errorf("%s cannot be read", p)
}

// capWriter passes writes to w until max bytes in all; a write that would
// pass it writes nothing and fails with ErrTooLarge.
type capWriter struct {
	w      io.Writer
	n, max int64
}

func (c *capWriter) Write(p []byte) (int, error) {
	if c.n+int64(len(p)) > c.max {
		return 0, fmt.Errorf("%w of %d bytes", ErrTooLarge, c.max)
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// WriteTar writes directory dir of root (slash-separated, "." for the
// root) to w as a tar stream whose names are relative to dir:
// directories, regular files and symlinks (as symlink entries with their
// literal target, never followed). Other types are skipped. Modes keep
// their permission bits only; owners are not written. It fails with
// ErrTooLarge rather than write more than max bytes in all, and with an
// error when a file shrinks while it is read: a stream that fails must
// not be taken as whole.
func WriteTar(w io.Writer, root *os.Root, dir string, max int64) error {
	dir, err := CleanPath(dir)
	if err != nil {
		return err
	}
	cw := &capWriter{w: w, max: max}
	tw := tar.NewWriter(cw)
	if err := writeDir(tw, root, dir, ".", true); err != nil {
		if errors.Is(err, errNotDir) {
			return fmt.Errorf("%s is not a directory", dir)
		}
		return err
	}
	return tw.Close()
}

// errNotDir is openDir's refusal of anything but a directory.
var errNotDir = errors.New("not a directory")

// writeDir writes directory name (rel in the tar; "." and no header of its
// own for the top) and everything under it. The directory is opened as a
// directory only (openDir): a FIFO or device node standing where a
// directory was listed is never opened for reading, and is skipped (or,
// for the top, refused). Its entries are listed and the directory closed
// before they are visited, so deep trees do not hold descriptors.
func writeDir(tw *tar.Writer, root *os.Root, name, rel string, top bool) error {
	d, st, err := openDir(root, filepath.FromSlash(name))
	if !top && (errors.Is(err, errNotDir) || errors.Is(err, fs.ErrNotExist)) {
		return nil // changed or removed since it was listed
	}
	if err != nil {
		if errors.Is(err, errNotDir) {
			return err
		}
		return describe(name, err)
	}
	ents, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return describe(name, err)
	}
	if !top {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: rel + "/", Mode: int64(st.Mode().Perm()), ModTime: st.ModTime()}); err != nil {
			return err
		}
	}
	slices.SortFunc(ents, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, e := range ents {
		child, childRel := path.Join(name, e.Name()), path.Join(rel, e.Name())
		var err error
		switch t := e.Type(); {
		case t&fs.ModeSymlink != 0:
			target, rerr := root.Readlink(filepath.FromSlash(child))
			if errors.Is(rerr, fs.ErrNotExist) {
				continue
			}
			if rerr != nil {
				return describe(child, rerr)
			}
			err = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeSymlink, Name: childRel, Linkname: filepath.ToSlash(target), Mode: 0o777})
		case t.IsDir():
			err = writeDir(tw, root, child, childRel, false)
		case t.IsRegular():
			err = writeFile(tw, root, child, childRel)
		default:
			continue // devices, FIFOs, sockets: skipped
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// writeFile writes regular file name (rel in the tar). A file that is no
// longer regular when opened is skipped.
func writeFile(tw *tar.Writer, root *os.Root, name, rel string) error {
	f, st, err := openRegular(root, filepath.FromSlash(name))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errNotRegular) {
		return nil // removed, or no longer a regular file
	}
	if err != nil {
		return describe(name, err)
	}
	defer f.Close()
	h := &tar.Header{Typeflag: tar.TypeReg, Name: rel, Size: st.Size(), Mode: int64(st.Mode().Perm()), ModTime: st.ModTime()}
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	if _, err := io.CopyN(tw, f, st.Size()); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%s shrank while it was read", name)
		}
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return describe(name, err)
		}
		return err
	}
	return nil
}

// OpenRegular opens name inside root for reading and refuses anything but
// a regular file: a symlink (at the end or leaving root), a FIFO, a device
// or a socket is never opened, so nothing in a live volume can make the
// caller block or read outside it. The FileInfo is the open file's own.
func OpenRegular(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	return openRegular(root, name)
}
