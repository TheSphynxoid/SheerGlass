package secrets

import (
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

// KeySize is the length in bytes of the master key.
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

// The master key's files in the state folder. While a rotation of the master
// key (sheerglassd rotate-keys --master) is unfinished, NextMasterKeyFile holds
// the new key, written before anything is wrapped with it; and once that has
// taken master.key's place, OldMasterKeyFile keeps the old key, encrypted with
// the new one, until no upgrade backup on the box needs it.
const (
	MasterKeyFile     = "master.key"
	NextMasterKeyFile = "master.key.next"
	OldMasterKeyFile  = "master.key.old.enc"
)

// ReadMasterKey reads the master key file at path.
func ReadMasterKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("secrets: read master key: %w", err)
	}
	if len(b) != KeySize {
		return nil, fmt.Errorf("secrets: master key file %s has %d bytes, want %d", path, len(b), KeySize)
	}
	if IsZeroKey(b) {
		return nil, fmt.Errorf("secrets: master key file %s holds only zero bytes: what an overwrite that was stopped leaves, never a key. "+
			"Remove it; if it was the only copy, put the key back from the recovery key", path)
	}
	return b, nil
}

// IsZeroKey reports whether key is all zero bytes: what a stopped overwrite
// leaves, never a key.
func IsZeroKey(key []byte) bool {
	for _, c := range key {
		if c != 0 {
			return false
		}
	}
	return true
}

// LoadMasterKey reads the master key in stateDir and, while a rotation of it
// is unfinished, the next one (NextMasterKeyFile): the database's keys may be
// wrapped by either, and both open them. next is nil when there is none.
func LoadMasterKey(stateDir string) (current, next []byte, err error) {
	current, err = ReadMasterKey(filepath.Join(stateDir, MasterKeyFile))
	if err != nil {
		return nil, nil, err
	}
	p := filepath.Join(stateDir, NextMasterKeyFile)
	next, err = ReadMasterKey(p)
	if errors.Is(err, os.ErrNotExist) {
		return current, nil, nil
	}
	if err != nil {
		clear(current)
		return nil, nil, fmt.Errorf("%w; a rotation of the master key wrote it and isn't finished: run `sudo sheerglassd rotate-keys --master` to finish it", err)
	}
	return current, next, nil
}

// WriteNextMasterKey writes key to stateDir's NextMasterKeyFile, mode 0600,
// so that the name never holds part of a key: a temporary file is written,
// flushed, given its owner by own (unless nil), and renamed, and the folder
// flushed. It refuses to overwrite one. Any error leaves no file.
func WriteNextMasterKey(stateDir string, key []byte, own func(path string) error) error {
	if len(key) != KeySize {
		return fmt.Errorf("secrets: master key has %d bytes, want %d", len(key), KeySize)
	}
	p := filepath.Join(stateDir, NextMasterKeyFile)
	if _, err := os.Lstat(p); err == nil {
		return fmt.Errorf("secrets: %s is there already", p)
	}
	tmp := p + ".tmp"
	os.Remove(tmp) // a killed run's
	if err := WriteMasterKey(tmp, key); err != nil {
		return err
	}
	if own != nil {
		if err := own(tmp); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("secrets: give the next master key its owner: %w", err)
		}
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("secrets: write the next master key: %w", err)
	}
	return syncDir(stateDir)
}

// NewMasterKey is a new random master key and its recovery key.
func NewMasterKey() (key []byte, recovery string, err error) {
	key = make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, "", fmt.Errorf("secrets: generate master key: %w", err)
	}
	return key, recoveryString(key), nil
}

// RecoveryKey is the recovery key of key.
func RecoveryKey(key []byte) string { return recoveryString(key) }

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
