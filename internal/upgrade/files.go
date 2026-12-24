package upgrade

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/masterkey"
	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
)

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// copyIfExists copies src to dst (mode kept) and reports whether src existed.
func copyIfExists(src, dst string) (bool, error) {
	fi, err := os.Stat(src)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, copyFile(src, dst, fi.Mode().Perm())
}

// copyFile copies src over dst atomically (a temp file in dst's directory,
// then a rename), with mode.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return writeFrom(dst, in, mode)
}

// linkBinary makes dst a symlink to target, atomically: a new link renamed
// over dst. Whatever dst was (a file, or a link to another release) is
// replaced, never written through, and a running process keeps its file.
func linkBinary(target, dst string) error {
	tmp := filepath.Join(filepath.Dir(dst), "."+filepath.Base(dst)+".link")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(dst))
}

// WriteAtomic writes data to p atomically with mode (a temp file in p's
// directory, then a rename).
func WriteAtomic(p string, data []byte, mode os.FileMode) error { return writeAtomic(p, data, mode) }

func writeAtomic(p string, data []byte, mode os.FileMode) error {
	return writeFrom(p, bytes.NewReader(data), mode)
}

// writeFrom writes what r gives to p atomically with mode, through the
// folder's descriptor (safefile): a new file is made beside p, its mode set
// on the descriptor, and it is renamed over p. A link at p, or put where the
// new file is, is never followed: the state folder is the server's user's.
func writeFrom(p string, r io.Reader, mode os.FileMode) error {
	d, err := safefile.OpenDir(filepath.Dir(p))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.WriteFrom(filepath.Base(p), r, mode, nil)
}

// syncDir flushes a directory's entries (a rename) to disk; a no-op where
// directories cannot be opened for that (Windows, in tests).
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer d.Close()
	_ = d.Sync()
	return nil
}

// FileOwnerLike gives a file the owner of ref through its descriptor: for a
// file root makes in a folder the server's user owns, before it is named
// (safefile.Dir.WriteFile).
func FileOwnerLike(ref string) (func(*os.File) error, error) {
	o, err := ownerOf(ref)
	if err != nil {
		return nil, err
	}
	return o.applyFile, nil
}

// chownLike gives each existing path the owner of ref: a regular file through
// its descriptor, never through a link, and never one with another name (a
// hard link, which could name a file of root's elsewhere).
func chownLike(ref string, paths ...string) error {
	owner, err := ownerOf(ref)
	if err != nil {
		return err
	}
	for _, p := range paths {
		if !fileExists(p) {
			continue
		}
		if err := owner.apply(p); err != nil {
			return err
		}
	}
	return nil
}

// KeyEnv is masterkey.System; tests replace it.
var KeyEnv = masterkey.System

// LoadMasterKey reads the master key at path, as root, from a folder that the
// server's user owns: only a regular file of the key's size is read, so that a
// FIFO or a huge file there can neither stop nor fill the reader. A link is
// refused: the server's user could point it at any file root can read, and so
// choose the key the upgrade's backups are encrypted with.
//
// A key bound to the TPM (masterkey.BoundFile beside path, and no file) is
// opened from its credential with systemd-creds.
func LoadMasterKey(path string) ([]byte, error) {
	f, err := openNoFollow(path)
	if errors.Is(err, os.ErrNotExist) && filepath.Base(path) == secrets.MasterKeyFile {
		if _, berr := os.Lstat(filepath.Join(filepath.Dir(path), masterkey.BoundFile)); berr == nil {
			env := KeyEnv()
			env.CredentialsDir = "" // root opens it itself
			k, err := env.Load(filepath.Dir(path))
			if err != nil {
				return nil, err
			}
			clear(k.Next)
			return k.Current, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("read the master key: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read the master key: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("the master key %s is not a regular file", path)
	}
	if fi.Size() != atrest.KeySize {
		return nil, fmt.Errorf("the master key %s has %d bytes, want %d", path, fi.Size(), atrest.KeySize)
	}
	b := make([]byte, atrest.KeySize+1)
	n, err := io.ReadFull(f, b)
	if !errors.Is(err, io.ErrUnexpectedEOF) || n != atrest.KeySize {
		return nil, fmt.Errorf("the master key %s changed while it was read", path)
	}
	if secrets.IsZeroKey(b[:n]) {
		return nil, fmt.Errorf("the master key %s holds only zero bytes, which a stopped overwrite leaves: remove it", path)
	}
	return b[:n], nil
}

// regularFile refuses anything at path but a regular file with one name: a
// link (SQLite follows it, and would act on the file it names as root), a FIFO
// (SQLite, as root, would wait for ever on it) or a hard link. The file can be
// swapped between this check and SQLite's open; only the server's own user
// can do that, and all it gains is a stopped upgrade, or root reading another
// database, as every such open but foldWAL's reads only.
func regularFile(path string) error {
	return safefile.PlainFile(path)
}
