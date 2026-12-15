package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// KeySize is the length in bytes of the master key and of data keys.
const KeySize = 32

// syncDir flushes a folder's entries, so that a new file's name survives a
// power loss. Windows can't do it. Tests replace it.
var syncDir = func(dir string) error {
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

var recoveryEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// InitMasterKey writes a new random master key to path (mode 0600) and returns
// its recovery key: the same key base32-encoded in dash-separated groups of 4.
// The recovery key is returned only here. It refuses to overwrite an existing
// file.
func InitMasterKey(path string) (string, error) {
	key := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return "", fmt.Errorf("secrets: generate master key: %w", err)
	}
	// On disk before anything is encrypted with it.
	if err := WriteMasterKey(path, key); err != nil {
		return "", err
	}
	return recoveryString(key), nil
}

func recoveryString(key []byte) string {
	enc := recoveryEncoding.EncodeToString(key)
	var groups []string
	for len(enc) > 4 {
		groups = append(groups, enc[:4])
		enc = enc[4:]
	}
	groups = append(groups, enc)
	return strings.Join(groups, "-")
}

// WriteMasterKey writes key to path, mode 0600, and waits until it and its
// name in the folder are on disk: a new box's key (InitMasterKey), or a restored box's, from
// MasterKeyFromRecovery. It refuses to overwrite an existing file.
func WriteMasterKey(path string, key []byte) error {
	if len(key) != KeySize {
		return fmt.Errorf("secrets: master key has %d bytes, want %d", len(key), KeySize)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("secrets: create master key file: %w", err)
	}
	if _, err := f.Write(key); err != nil {
		f.Close()
		os.Remove(path)
		return fmt.Errorf("secrets: write master key file: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return fmt.Errorf("secrets: write master key file: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return fmt.Errorf("secrets: write master key file: %w", err)
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		os.Remove(path)
		return fmt.Errorf("secrets: write master key file: %w", err)
	}
	return nil
}

// LoadMasterKey reads the master key file at path.
func LoadMasterKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("secrets: read master key: %w", err)
	}
	if len(b) != KeySize {
		return nil, fmt.Errorf("secrets: master key file %s has %d bytes, want %d", path, len(b), KeySize)
	}
	return b, nil
}

// MasterKeyFromRecovery decodes a recovery key, with or without dashes and in
// any case, back to the master key.
func MasterKeyFromRecovery(s string) ([]byte, error) {
	s = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
	key, err := recoveryEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("secrets: recovery key is not valid base32")
	}
	if len(key) != KeySize {
		return nil, fmt.Errorf("secrets: recovery key decodes to %d bytes, want %d", len(key), KeySize)
	}
	return key, nil
}

// seal encrypts plaintext with AES-256-GCM under key, binding aad. The output
// is nonce || ciphertext.
func seal(key, plaintext, aad []byte) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, plaintext, aad), nil
}

// open reverses seal. Any failure is reported as ErrDecrypt without detail.
func open(key, sealed, aad []byte) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, ErrDecrypt
	}
	if len(sealed) < g.NonceSize() {
		return nil, ErrDecrypt
	}
	pt, err := g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("secrets: key has %d bytes, want %d", len(key), KeySize)
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}
