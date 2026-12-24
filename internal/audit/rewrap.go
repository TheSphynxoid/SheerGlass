package audit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// RewrapKeyFiles encrypts the signing key's files in stateDir (audit.key, and
// audit.key.next if it is there) with the master key to, from whichever of
// to and from opens them: rotate-keys --master does it before the server runs
// with the new key alone, and again at its end. A file already encrypted with
// to is left as it is. Each is written whole beside, flushed and renamed over
// the old one, with the database's write lock held, as every change of these
// files is, so that no move of the key by the server is lost meanwhile. A
// file that none of the keys opens is left as it is, and named.
// ErrKeyFileUnopened is RewrapKeyFiles' error for a key file that none of the
// master keys opens: it was damaged or lost before, which the audit check
// reports; nothing was changed.
var ErrKeyFileUnopened = errors.New("audit: a key file opens with none of the master keys")

func RewrapKeyFiles(ctx context.Context, st *store.Store, stateDir string, to []byte, from ...[]byte) error {
	s := FileSigner(stateDir, to, from...).(*fileSigner)
	return st.Tx(ctx, func(*store.Store) error {
		var errs []error
		for _, name := range []string{KeyFile, NextKeyFile} {
			if err := s.rewrap(name); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	})
}

func (s *fileSigner) rewrap(name string) error {
	path := s.path(name)
	b, err := readKeyFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	k, primary, err := s.decode(b, path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrKeyFileUnopened, err)
	}
	defer clear(k.priv)
	if primary {
		return nil
	}
	enc, err := s.encode(k)
	if err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	tmp := path + ".rewrap"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(enc); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = chownLike(tmp, fi)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err == nil {
		err = syncFolder(s.dir)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("encrypt %s with the new master key: %w", path, err)
	}
	return nil
}
