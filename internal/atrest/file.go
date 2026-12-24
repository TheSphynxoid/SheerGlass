package atrest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// An encrypted file is
//
//	"SGF" 01 | the file's key, as a sealed value (71) | chunks
//
// The file's key is random, used for this file only, and sealed with the
// master key's wrapping key (MasterKey) for a place that holds the label:
// so the header names the master key by its id, and the label is bound in.
//
// Each chunk holds 64 KiB of text (the last one 1 byte to 64 KiB, or none
// in an empty file) and its tag, sealed with AES-256-GCM under the file's
// key. Its nonce is the chunk's number (11 bytes, big endian), then 1 for
// the last chunk and 0 for the others; the bound data is the 4 bytes the
// file starts with. A chunk cut, added, moved or taken from another file
// therefore doesn't open. This is the STREAM construction, as age uses it.
const chunkSize = 64 << 10

var fileMagic = []byte{'S', 'G', 'F', 1}

const (
	fileMagicSize  = 4
	fileHeaderSize = fileMagicSize + minCell + KeySize
)

// fileKeyPlace is what a file's wrapped key is bound to. No table has a
// name with a slash, so it is no column's place.
func fileKeyPlace(label string) Place {
	return Place{Table: "atrest/file", Column: "key", Row: []string{label}}
}

// EncryptFile encrypts src to dst under a new key that master wraps. label
// says what the file is (its folder's name and its own); DecryptFile needs
// the same one. After an error dst holds an incomplete file, which doesn't
// decrypt.
func EncryptFile(dst io.Writer, src io.Reader, master []byte, label string) error {
	wrapping, err := MasterKey(master)
	if err != nil {
		return err
	}
	_, secret, err := RandomKey()
	if err != nil {
		return err
	}
	aead, err := chunkAEAD(secret)
	if err != nil {
		return err
	}
	header, err := fileHeader(wrapping, secret, label)
	if err != nil {
		return err
	}
	if _, err := dst.Write(header); err != nil {
		return fmt.Errorf("atrest: write the encrypted file: %w", err)
	}
	err = eachChunk(src, chunkSize, func(n uint64, last bool, plain []byte) error {
		if _, err := dst.Write(aead.Seal(nil, chunkNonce(n, last), plain, fileMagic)); err != nil {
			return fmt.Errorf("atrest: write the encrypted file: %w", err)
		}
		return nil
	})
	return err
}

// DecryptFile decrypts src, which EncryptFile made with the same master
// key and label, to dst. Each chunk is written only once it is checked,
// but that the file is whole is known only at its end: after an error the
// caller must discard everything written to dst.
func DecryptFile(dst io.Writer, src io.Reader, master []byte, label string) error {
	wrapping, err := MasterKey(master)
	if err != nil {
		return err
	}
	secret, err := readFileKey(src, wrapping, label)
	if err != nil {
		return err
	}
	aead, err := chunkAEAD(secret)
	if err != nil {
		return err
	}
	return eachChunk(src, chunkSize+tagSize, func(n uint64, last bool, sealed []byte) error {
		plain, err := aead.Open(nil, chunkNonce(n, last), sealed, fileMagic)
		if err != nil {
			return fmt.Errorf("%w: the encrypted file, chunk %d", ErrCannotOpen, n)
		}
		if _, err := dst.Write(plain); err != nil {
			return fmt.Errorf("atrest: write the decrypted file: %w", err)
		}
		return nil
	})
}

// What RewrapFile does to the disk, as variables so that tests can watch
// the order and make each step fail.
var (
	rename   = os.Rename
	syncFile = (*os.File).Sync
	// syncDir flushes a folder's entries, so that a rename in it survives a
	// power loss. Windows can't do it.
	syncDir = func(dir string) error {
		if runtime.GOOS == "windows" {
			return nil
		}
		d, err := os.Open(dir)
		if err != nil {
			return err
		}
		err = d.Sync()
		if cerr := d.Close(); err == nil {
			err = cerr
		}
		return err
	}
	// lockDir takes the folder's lock, or fails at once when another holds
	// it. It returns the func that releases it, or nil where there are no
	// such locks.
	lockDir = lockFolder
)

// RewrapFile makes the encrypted file at path open with the master key
// next instead of old. Only the header changes, so nothing is decrypted.
// The new file is written beside the old one (path + ".rewrap-" and a
// random number), flushed, and renamed over it, and then the folder is
// flushed: whatever stops it, path is the old file or the new one, whole.
//
// Nil means that the file no longer needs old, also after a power loss
// (Windows can't promise that). After an error it may be under either key:
// run it again. A file already under next is left as it is, and only the
// folder is flushed, so an interrupted rotation can be run again.
//
// On Linux it holds the folder's lock (flock), and removes what a killed
// rewrap left. While anyone else holds that lock it fails at once with
// "another rewrap is running" and changes nothing. The file keeps its
// permission bits; its owner becomes the caller.
func RewrapFile(path string, old, next []byte, label string) error {
	oldKey, err := MasterKey(old)
	if err != nil {
		return err
	}
	nextKey, err := MasterKey(next)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmpPrefix := filepath.Base(path) + ".rewrap-"
	unlock, err := lockDir(dir)
	if err != nil {
		return fmt.Errorf("atrest: rewrap: %w", err)
	}
	if unlock != nil {
		defer unlock()
		if err := removeLeftovers(dir, tmpPrefix); err != nil {
			return fmt.Errorf("atrest: rewrap: %w", err)
		}
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("atrest: rewrap: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("atrest: rewrap %s: not a regular file", path)
	}
	src, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("atrest: rewrap: %w", err)
	}
	defer src.Close()
	header := make([]byte, fileHeaderSize)
	if n, err := readFull(src, header); err != nil {
		return fmt.Errorf("atrest: rewrap %s: %w", path, err)
	} else {
		header = header[:n]
	}
	if _, err := readFileKey(bytes.NewReader(header), nextKey, label); err == nil {
		// The run that did it may have stopped before its folder flush.
		return flushFolder(dir)
	}
	secret, err := readFileKey(bytes.NewReader(header), oldKey, label)
	if err != nil {
		return fmt.Errorf("rewrap %s: %w", path, err)
	}
	if header, err = fileHeader(nextKey, secret, label); err != nil {
		return err
	}

	tmp, err := writeSynced(dir, tmpPrefix, fi.Mode().Perm(), io.MultiReader(bytes.NewReader(header), src))
	if err != nil {
		return fmt.Errorf("atrest: rewrap %s: %w", path, err)
	}
	src.Close() // Windows renames over no open file
	if err := rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("atrest: rewrap: %w", err)
	}
	return flushFolder(dir)
}

func flushFolder(dir string) error {
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("atrest: rewrap: flush the folder: %w", err)
	}
	return nil
}

// removeLeftovers removes the temporary files of rewraps that were killed.
// Only the holder of the folder's lock may call it.
func removeLeftovers(dir, prefix string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) || e.IsDir() {
			continue // a rewrap leaves no folders
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// writeSynced writes src to a new file in dir, named prefix and a random
// number, flushes it to disk and returns its path. It leaves no file after
// an error.
func writeSynced(dir, prefix string, mode os.FileMode, src io.Reader) (path string, err error) {
	f, err := os.CreateTemp(dir, prefix+"*") // mode 0600, never an existing file
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			os.Remove(f.Name())
		}
	}()
	_, err = io.Copy(f, src)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return f.Name(), err
}

// fileHeader is an encrypted file's header: the magic bytes, then the
// file's key sealed with wrapping.
func fileHeader(wrapping Key, secret []byte, label string) ([]byte, error) {
	s, err := wrapping.Seal(fileKeyPlace(label), secret)
	if err != nil {
		return nil, err
	}
	return append(bytes.Clone(fileMagic), s.b...), nil
}

// readFileKey reads a file's header from src and opens the file's key.
func readFileKey(src io.Reader, wrapping Key, label string) ([]byte, error) {
	header := make([]byte, fileHeaderSize)
	n, err := readFull(src, header)
	if err != nil {
		return nil, fmt.Errorf("atrest: read the encrypted file: %w", err)
	}
	if isNewer(header[:n], fileMagic) {
		return nil, ErrNewerVersion
	}
	if n < fileHeaderSize || !bytes.HasPrefix(header, fileMagic) {
		return nil, fmt.Errorf("%w: it does not start as an encrypted file", ErrCannotOpen)
	}
	var s Sealed
	if err := s.Scan(header[fileMagicSize:]); errors.Is(err, ErrNewerVersion) {
		return nil, err
	} else if err != nil {
		return nil, fmt.Errorf("%w: its header is damaged", ErrCannotOpen)
	}
	return wrapping.Open(fileKeyPlace(label), s)
}

// chunkAEAD is AES-256-GCM with the nonces of chunkNonce.
func chunkAEAD(secret []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, fmt.Errorf("atrest: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("atrest: %w", err)
	}
	return aead, nil
}

// chunkNonce is the nonce of chunk n. Each is used once, because each file
// has its own key.
func chunkNonce(n uint64, last bool) []byte {
	b := make([]byte, nonceSize)
	binary.BigEndian.PutUint64(b[3:], n)
	if last {
		b[nonceSize-1] = 1
	}
	return b
}

// eachChunk calls fn with src's bytes in pieces of size, and says which is
// the last. An empty src is one empty piece; otherwise no piece is empty.
func eachChunk(src io.Reader, size int, fn func(n uint64, last bool, b []byte) error) error {
	cur, next := make([]byte, size), make([]byte, size)
	have, err := readFull(src, cur)
	for n := uint64(0); err == nil; n++ {
		more := 0
		if have == size {
			if more, err = readFull(src, next); err != nil {
				break
			}
		}
		if more == 0 {
			return fn(n, true, cur[:have])
		}
		if err := fn(n, false, cur); err != nil {
			return err
		}
		cur, next, have = next, cur, more
	}
	return fmt.Errorf("atrest: read: %w", err)
}

// readFull fills b from src and returns how much it read, less than b only
// at the end of src. Unlike io.ReadFull it doesn't use
// io.ErrUnexpectedEOF for that end: a src that fails with it (a cut
// download) would look complete.
func readFull(src io.Reader, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := src.Read(b[n:])
		n += m
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// FileKeyID is the id of the master key whose wrapping key the encrypted file
// src's key is sealed with: which master key opens it. It reads only the
// header.
func FileKeyID(src io.Reader) (KeyID, error) {
	header := make([]byte, fileHeaderSize)
	n, err := readFull(src, header)
	if err != nil {
		return KeyID{}, fmt.Errorf("atrest: read the encrypted file: %w", err)
	}
	if isNewer(header[:n], fileMagic) {
		return KeyID{}, ErrNewerVersion
	}
	if n < fileHeaderSize || !bytes.HasPrefix(header, fileMagic) {
		return KeyID{}, fmt.Errorf("%w: it does not start as an encrypted file", ErrCannotOpen)
	}
	var s Sealed
	if err := s.Scan(header[fileMagicSize:]); err != nil {
		return KeyID{}, fmt.Errorf("%w: its header is damaged", ErrCannotOpen)
	}
	id, _ := s.KeyID()
	return id, nil
}
