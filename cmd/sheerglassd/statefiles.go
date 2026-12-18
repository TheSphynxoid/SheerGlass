package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// Root acts on the state folder, which the server's user owns, only through
// the folder's descriptor (package safefile): never through a link put there.

// readStateFile reads the regular file p of a folder, at most max bytes; a
// link is refused.
func readStateFile(p string, max int64) ([]byte, error) {
	d, err := safefile.OpenDir(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.ReadFile(filepath.Base(p), max)
}

// renameInFolder renames old to new, two names of one folder; neither is
// followed.
func renameInFolder(old, new string) error {
	if filepath.Dir(old) != filepath.Dir(new) {
		return fmt.Errorf("rename %s: %s is in another folder", old, new)
	}
	d, err := safefile.OpenDir(filepath.Dir(old))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Rename(filepath.Base(old), filepath.Base(new))
}

// openStateFile opens the regular file p of a folder for reading; a link is
// refused.
func openStateFile(p string) (*os.File, error) {
	d, err := safefile.OpenDir(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.Open(filepath.Base(p))
}

// readKeyFile is secrets.ReadMasterKey for root: the master key file at p, read
// through its folder (a link is refused, a FIFO isn't waited on), of the key's
// size and not all zeros.
func readKeyFile(p string) ([]byte, error) {
	b, err := readStateFile(p, secrets.KeySize)
	if err != nil {
		return nil, fmt.Errorf("read master key: %w", err)
	}
	if len(b) != secrets.KeySize {
		return nil, fmt.Errorf("master key file %s has %d bytes, want %d", p, len(b), secrets.KeySize)
	}
	if secrets.IsZeroKey(b) {
		return nil, fmt.Errorf("master key file %s holds only zero bytes: what an overwrite that was stopped leaves, never a key. "+
			"Remove it; if it was the only copy, put the key back from the recovery key", p)
	}
	return b, nil
}

// keyFileOwner gives a new key file the owner of the folder ref through its
// descriptor; tests replace it.
var keyFileOwner = upgrade.FileOwnerLike

// writeKeyLikeFolder writes key as the file name of dir, mode 0600: a new file
// beside it, given dir's owner through its descriptor, flushed and only then
// renamed to name, and the folder flushed. No name in the folder is chowned
// or written through.
func writeKeyLikeFolder(dir, name string, key []byte) error {
	own, err := keyFileOwner(dir)
	if err != nil {
		return err
	}
	d, err := safefile.OpenDir(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.WriteFile(name, key, 0o600, own); err != nil {
		return err
	}
	return d.Sync()
}

// removeAllInFolder removes p, an entry of its folder, and all it holds; a link
// is removed, never followed.
func removeAllInFolder(p string) error {
	d, err := safefile.OpenDir(filepath.Dir(p))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.RemoveAll(filepath.Base(p))
}
