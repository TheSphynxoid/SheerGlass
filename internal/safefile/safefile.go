// Package safefile is how root acts on files in a folder that a less trusted
// user can write, the server's state folder above all: every name is opened,
// made, changed or removed relative to the folder, never through a link, and a
// file is changed only through the descriptor it was opened as. So the
// folder's owner can't make root write, empty, chmod or remove a file
// elsewhere by planting a link where root will act (internal/upgrade's
// TestRootActsOnUserFoldersOnlyThroughSafefile keeps root code to it).
//
// It also erases: a file that held plain text or a key is overwritten with
// zeros, flushed and only then removed (Erase), so that the plain blocks are
// not merely unlinked. On an SSD or a copy-on-write file system the old blocks
// may stay all the same; install.md says so.
package safefile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ErrNotRegular refuses a name that is a link, a folder, a FIFO or anything
// else than a regular file.
var ErrNotRegular = errors.New("not a regular file")

// ErrNotOverwritten is what Erase and EraseAll say of a file they removed
// without overwriting it first: one with another name (a hard link, whose
// other name would be emptied too), or one whose overwrite failed. Its blocks
// may hold what it held.
var ErrNotOverwritten = errors.New("removed without being overwritten first")

// ErrLinked refuses to change a file that has another name: a hard link that
// the folder's owner put there could name a file of root's elsewhere.
var ErrLinked = errors.New("the file has another name (a hard link)")

// Dir is a folder opened for root to act in.
type Dir struct {
	r    *os.Root
	path string
}

// OpenDir opens the folder path. The folder itself is named by its path, as
// its parents are root's; what is in it is reached only through it.
func OpenDir(path string) (*Dir, error) {
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return &Dir{r: r, path: path}, nil
}

// Close closes the folder.
func (d *Dir) Close() error { return d.r.Close() }

// Path is name's path in the folder, for messages.
func (d *Dir) Path(name string) string { return filepath.Join(d.path, name) }

// check refuses a name that is not one entry of the folder.
func check(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("safefile: %q is not a name in the folder", name)
	}
	return nil
}

// Lstat is the entry name, a link not followed.
func (d *Dir) Lstat(name string) (fs.FileInfo, error) {
	if err := check(name); err != nil {
		return nil, err
	}
	return d.r.Lstat(name)
}

// open opens the regular file name with flag, never through a link: it is
// checked before (Lstat) and the file opened is checked to be that one.
func (d *Dir) open(name string, flag int) (*os.File, error) {
	if err := check(name); err != nil {
		return nil, err
	}
	before, err := d.r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w", d.Path(name), ErrNotRegular)
	}
	f, err := d.r.OpenFile(name, flag|noBlock, 0)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, fmt.Errorf("%s changed while it was opened", d.Path(name))
	}
	return f, nil
}

// Open opens the regular file name for reading.
func (d *Dir) Open(name string) (*os.File, error) { return d.open(name, os.O_RDONLY) }

// ReadFile reads the regular file name, at most max bytes (a larger one is an
// error).
func (d *Dir) ReadFile(name string, max int64) ([]byte, error) {
	f, err := d.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", d.Path(name), max)
	}
	return b, nil
}

// Create makes the file name, which must not exist: no link there is ever
// opened. mode is set on the descriptor.
func (d *Dir) Create(name string, mode os.FileMode) (*os.File, error) {
	if err := check(name); err != nil {
		return nil, err
	}
	f, err := d.r.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		d.r.Remove(name)
		return nil, err
	}
	return f, nil
}

// CreateTemp makes a new file whose name begins with prefix, as Create does,
// and returns it with its name.
func (d *Dir) CreateTemp(prefix string, mode os.FileMode) (*os.File, string, error) {
	for range 10 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, "", err
		}
		name := prefix + hex.EncodeToString(b[:])
		f, err := d.Create(name, mode)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return f, name, err
	}
	return nil, "", fmt.Errorf("safefile: no free name for %s in %s", prefix, d.path)
}

// WriteFile puts data in the folder as name with mode: written to a new file
// beside it, given owner (nil: root's), flushed, and renamed over name, so a
// link at name is replaced, never followed.
func (d *Dir) WriteFile(name string, data []byte, mode os.FileMode, owner func(*os.File) error) error {
	return d.WriteFrom(name, bytesReader(data), mode, owner)
}

// WriteFrom is WriteFile with what r gives.
func (d *Dir) WriteFrom(name string, r io.Reader, mode os.FileMode, owner func(*os.File) error) error {
	if err := check(name); err != nil {
		return err
	}
	f, tmp, err := d.CreateTemp("."+name+".new-", mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if err == nil && owner != nil {
		err = owner(f)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = d.r.Rename(tmp, name)
	}
	if err != nil {
		d.r.Remove(tmp)
		return err
	}
	return d.Sync()
}

// Rename renames the entry old to new in the folder; neither is followed.
func (d *Dir) Rename(old, new string) error {
	if err := check(old); err != nil {
		return err
	}
	if err := check(new); err != nil {
		return err
	}
	return d.r.Rename(old, new)
}

// Remove removes the entry name (a link itself, never what it names); one that
// is not there is no error.
func (d *Dir) Remove(name string) error {
	if err := check(name); err != nil {
		return err
	}
	if err := d.r.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// RemoveAll removes the entry name and, for a folder, all it holds; a link
// is removed, never followed. One that is not there is no error.
func (d *Dir) RemoveAll(name string) error {
	if err := check(name); err != nil {
		return err
	}
	return d.r.RemoveAll(name)
}

// Erase overwrites the regular file name with zeros, flushes it, and removes
// it; a link or anything else is removed and nothing written. A file with
// another name (a hard link) is removed and not written either: the other
// name's file would be emptied. So is one whose overwrite fails: its name goes
// all the same. Both are ErrNotOverwritten, which says why. One that is not
// there is no error.
//
// Erase writes the file's whole size: it is for files whose size root made or
// trusts (its own folders). A file that another user can write (a key file set
// aside in the state folder) goes through EraseAtMost, so that a file planted
// with a huge size (sparse, taking no room) never has root fill the disk.
func (d *Dir) Erase(name string) error {
	return d.EraseAtMost(name, -1)
}

// EraseAtMost is Erase for a file that should hold at most max bytes: one that
// holds more is removed without being written, ErrNotOverwritten. A negative
// max is no bound.
func (d *Dir) EraseAtMost(name string, max int64) error {
	fi, err := d.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var kept error
	if fi.Mode().IsRegular() {
		kept = d.overwrite(name, max)
	}
	if err := d.Remove(name); err != nil {
		return errors.Join(err, kept)
	}
	return errors.Join(kept, d.Sync())
}

// overwrite zeroes the regular file name of the folder, unless it has another
// name or holds more than max bytes (max >= 0); what it didn't do is
// ErrNotOverwritten, with why.
func (d *Dir) overwrite(name string, max int64) error {
	f, err := d.open(name, os.O_WRONLY)
	if err != nil {
		return fmt.Errorf("%s: %w: %w", d.Path(name), ErrNotOverwritten, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("%s: %w: %w", d.Path(name), ErrNotOverwritten, err)
	}
	if n := links(fi); n > 1 {
		return fmt.Errorf("%s: %w: it has %d names (hard links), and the others would be emptied too", d.Path(name), ErrNotOverwritten, n)
	}
	if max >= 0 && fi.Size() > max {
		return fmt.Errorf("%s: %w: it has %d bytes, more than the %d it may hold, and is not written", d.Path(name), ErrNotOverwritten, fi.Size(), max)
	}
	if err := zero(f, fi.Size()); err != nil {
		return fmt.Errorf("%s: %w: %w", d.Path(name), ErrNotOverwritten, err)
	}
	return nil
}

// Chown gives the regular file name the owner uid and gid through its
// descriptor, never through a link; a file with another name (a hard link) is
// refused (ErrLinked).
func (d *Dir) Chown(name string, uid, gid int) error {
	f, err := d.open(name, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if links(fi) > 1 {
		return fmt.Errorf("%s: %w; its owner is left as it is", d.Path(name), ErrLinked)
	}
	return f.Chown(uid, gid)
}

// PlainFile refuses path unless it is a regular file with one name: not a link,
// a FIFO, a folder or a hard link. For a file that another program (SQLite)
// opens by its name after it: that program follows a link put there since,
// so it is for a read-only open only.
func PlainFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: %w", path, ErrNotRegular)
	}
	if links(fi) > 1 {
		return fmt.Errorf("%s: %w", path, ErrLinked)
	}
	return nil
}

// Chown is Dir.Chown of path in its folder.
func Chown(path string, uid, gid int) error {
	d, err := OpenDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Chown(filepath.Base(path), uid, gid)
}

// zero overwrites the first size bytes of f, its size as checked on the open
// descriptor, with zeros and flushes it: never more, however it grows meanwhile.
func zero(f *os.File, size int64) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	buf := make([]byte, 1<<20)
	for left := size; left > 0; {
		n := int64(len(buf))
		if left < n {
			n = left
		}
		w, err := f.Write(buf[:n])
		if err != nil {
			return err
		}
		left -= int64(w)
	}
	return f.Sync()
}

// Sync flushes the folder's entries (a rename, a removal) to disk; a no-op
// where a folder can't be opened for that (Windows, in tests).
func (d *Dir) Sync() error {
	f, err := d.r.Open(".")
	if err != nil {
		return nil
	}
	defer f.Close()
	_ = f.Sync()
	return nil
}

// Remove is Dir.Remove of path in its folder: the entry, never what a link
// there names. One that is not there is no error.
func Remove(path string) error {
	d, err := OpenDir(filepath.Dir(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Remove(filepath.Base(path))
}

// Erase is Dir.Erase of path in its folder.
func Erase(path string) error {
	d, err := OpenDir(filepath.Dir(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Erase(filepath.Base(path))
}

// EraseAll erases every regular file under the folder path, at any depth,
// and then removes it: what RemoveAll does, with the files overwritten first.
// A link in it is removed, never followed. One that is not there is no error.
// It is for root's own folders (the upgrade's backups and work copies). The
// folder is removed even where a file could not be overwritten (a full disk on
// a copy-on-write file system): a plain copy is not kept whole for that. The
// error then is ErrNotOverwritten, and says which.
func EraseAll(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return Erase(path)
	}
	d, err := OpenDir(path)
	if err != nil {
		return err
	}
	var errs []error
	walkErr := fs.WalkDir(d.r.FS(), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		if e.Type().IsRegular() {
			r, serr := d.r.OpenRoot(filepath.Dir(filepath.FromSlash(p)))
			if serr != nil {
				errs = append(errs, serr)
				return nil
			}
			sub := &Dir{r: r, path: filepath.Join(path, filepath.Dir(filepath.FromSlash(p)))}
			errs = append(errs, sub.Erase(e.Name()))
			sub.Close()
		}
		return nil
	})
	d.Close()
	errs = append(errs, walkErr)
	erased := errors.Join(errs...)
	if err := os.RemoveAll(path); err != nil {
		return errors.Join(err, erased)
	}
	if erased != nil && !errors.Is(erased, ErrNotOverwritten) {
		erased = fmt.Errorf("%s: %w: %w", path, ErrNotOverwritten, erased)
	}
	return erased
}

type byteReader struct {
	b []byte
}

func (r *byteReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

func bytesReader(b []byte) io.Reader { return &byteReader{b: b} }
