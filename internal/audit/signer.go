package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// KeyFile is the signing key in the state folder, and NextKeyFile the one that
// is about to replace it. They are never in the database: each backup of it
// could then sign another history.
const (
	KeyFile     = "audit.key"
	NextKeyFile = KeyFile + ".next"
)

// ErrNoKey is every reason why the server can't sign. It never stops an entry:
// that one is written without a signature, and the check reports it.
var ErrNoKey = errors.New("audit: the log can't be signed")

// errOtherKey is a key that isn't the one of the database's newest period: an
// older database was put back, or the periods were changed.
var errOtherKey = fmt.Errorf("%w: the signing key doesn't belong to this database", ErrNoKey)

// ErrNotErased is a move of the key that is done, but for the old key, which
// could not be overwritten before it was replaced: its blocks may still be on
// the disk. The log is signed as it should be.
var ErrNotErased = errors.New("audit: the signing key moved on, but the old one could not be erased")

// Run is an unbroken row of signing keys.
type Run struct {
	LogID string // the fingerprint of its first public key
	First int64  // its first period
}

// Signer holds the private key. Everything that needs it goes through here,
// so that another process can keep it later.
type Signer interface {
	// SignHead signs next inside the transaction that appends it, with the
	// key of the newest period. It is ErrNoKey when it doesn't hold that one.
	// next.LogID is the signer's own to say and is not read.
	SignHead(ctx context.Context, w *store.Scoped, next Head) (sig []byte, epoch int64, err error)
	// Holds is the run of p, if the signer has p's key and made it for exactly
	// this row of audit_epochs; else ErrNoKey.
	Holds(p store.AuditPeriod) (Run, error)
	// Made reports whether there is a signing key at all, for any period.
	Made() (bool, error)
	// NewPeriod makes the key of the next period and keeps it beside the
	// present one. It returns p with its public key and its signature: by's
	// key signs it, or its own when by is nil, which begins a new run.
	NewPeriod(p store.AuditPeriod, by *store.AuditPeriod) (store.AuditPeriod, error)
	// Settle keeps p's key alone and erases every other one. When it holds no
	// key for p it changes nothing and returns ErrNoKey.
	Settle(p store.AuditPeriod) error
	// Present is the public key that is there, and its run, whatever the
	// database says. SignKept signs with it what is kept beside it (keep.go).
	Present() (pub []byte, run Run, err error)
	SignKept(text []byte) (pub, sig []byte, err error)
	// SignNext is SignKept with the key that NewPeriod just made.
	SignNext(text []byte) (pub, sig []byte, err error)
	// Folder is the state folder.
	Folder() string
}

// heldKey is an opened key file.
//
// Beside the key it has the hash of the period's row, which covers every row
// before it, and the log id. Somebody who can write the database, and no
// more, could otherwise make all periods again with keys of their own, keep
// only the newest public key, and have every signature fit.
type heldKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	row  [sha256.Size]byte // of periodText
	run  Run
}

// fileSigner is a Signer over the files of a state folder. Whoever changes
// them holds the database's write lock, so no two processes do at once.
type fileSigner struct {
	dir string
	// A func: fmt prints one as an address, also in a struct's unexported
	// field, where it can call no method.
	master func() []byte
	// more are other master keys a file may be sealed with, while a rotation
	// of the master key is unfinished (rotate-keys --master); none seals.
	more func() [][]byte

	mu   sync.Mutex
	held func() *heldKey // the last one that fit, or nil
}

// FileSigner signs with the key in stateDir, which is encrypted with master.
// A file encrypted with one of more (another master key of an unfinished
// rotation) is opened too; what is written is encrypted with master.
func FileSigner(stateDir string, master []byte, more ...[]byte) Signer {
	master = bytes.Clone(master)
	var others [][]byte
	for _, m := range more {
		if len(m) > 0 && !bytes.Equal(m, master) {
			others = append(others, bytes.Clone(m))
		}
	}
	return &fileSigner{dir: stateDir, master: func() []byte { return master }, more: func() [][]byte { return others }}
}

func (s *fileSigner) path(name string) string { return filepath.Join(s.dir, name) }

// A key file is
//
//	"SGAK" 01 | public key (32) | sealed value
//
// The sealed value is the key's seed (32), the period's row (32), the log id
// (32) and the run's first period (8, big endian). It is bound to the public
// key, and not to the file's name, because audit.key.next is renamed.
var keyMagic = []byte{'S', 'G', 'A', 'K', 1}

const (
	keySecretSize = ed25519.SeedSize + 2*sha256.Size + 8
	keyHeadSize   = 5 + ed25519.PublicKeySize
)

func keyPlace(pub []byte) (atrest.Place, error) {
	row, err := store.RowKey(hex.EncodeToString(pub))
	return atrest.Place{Table: "file", Column: KeyFile, Row: row}, err
}

func (s *fileSigner) encode(k *heldKey) ([]byte, error) {
	master, err := atrest.MasterKey(s.master())
	if err != nil {
		return nil, err
	}
	id, err := hex.DecodeString(k.run.LogID)
	if err != nil || len(id) != sha256.Size {
		return nil, errors.New("audit: a malformed log id")
	}
	secret := make([]byte, 0, keySecretSize)
	defer func() { clear(secret) }()
	secret = append(append(append(secret, k.priv.Seed()...), k.row[:]...), id...)
	for shift := 56; shift >= 0; shift -= 8 {
		secret = append(secret, byte(k.run.First>>shift))
	}
	place, err := keyPlace(k.pub)
	if err != nil {
		return nil, err
	}
	sealed, err := master.Seal(place, secret)
	if err != nil {
		return nil, err
	}
	v, err := sealed.Value()
	if err != nil {
		return nil, err
	}
	b, ok := v.([]byte)
	if !ok {
		return nil, errors.New("audit: the key was not encrypted")
	}
	return append(append(bytes.Clone(keyMagic), k.pub...), b...), nil
}

// read opens a key file. Every error but fs.ErrNotExist says what is wrong
// with the file, never what is in it.
func (s *fileSigner) read(name string) (*heldKey, error) {
	b, err := readKeyFile(s.path(name))
	if err != nil {
		return nil, err
	}
	if len(b) < keyHeadSize || !bytes.HasPrefix(b, keyMagic) {
		return nil, fmt.Errorf("%s is not a key file, or damaged", s.path(name))
	}
	k, _, err := s.decode(b, s.path(name))
	return k, err
}

// decode opens the bytes of a key file at path with any of the signer's master
// keys; primary says whether it was the one that seals.
func (s *fileSigner) decode(b []byte, path string) (k *heldKey, primary bool, err error) {
	if len(b) < keyHeadSize || !bytes.HasPrefix(b, keyMagic) {
		return nil, false, fmt.Errorf("%s is not a key file, or damaged", path)
	}
	pub := ed25519.PublicKey(bytes.Clone(b[len(keyMagic):keyHeadSize]))
	place, err := keyPlace(pub)
	if err != nil {
		return nil, false, err
	}
	var v atrest.Sealed
	if err := v.Scan(b[keyHeadSize:]); err != nil {
		return nil, false, fmt.Errorf("%s is damaged", path)
	}
	var secret []byte
	var more [][]byte
	if s.more != nil {
		more = s.more()
	}
	for i, m := range append([][]byte{s.master()}, more...) {
		master, err := atrest.MasterKey(m)
		if err != nil {
			return nil, false, err
		}
		if secret, err = master.Open(place, v); err == nil {
			primary = i == 0
			break
		}
	}
	if secret == nil {
		return nil, false, fmt.Errorf("%s can't be opened: it is damaged, or encrypted with another master key", path)
	}
	defer clear(secret)
	if len(secret) != keySecretSize {
		return nil, false, fmt.Errorf("%s is damaged", path)
	}
	k = &heldKey{pub: pub, priv: ed25519.NewKeyFromSeed(secret[:ed25519.SeedSize])}
	rest := secret[ed25519.SeedSize:]
	copy(k.row[:], rest)
	k.run.LogID = hex.EncodeToString(rest[sha256.Size : 2*sha256.Size])
	for _, c := range rest[2*sha256.Size:] {
		k.run.First = k.run.First<<8 | int64(c)
	}
	if !bytes.Equal(k.priv.Public().(ed25519.PublicKey), pub) {
		return nil, false, fmt.Errorf("%s is damaged", path)
	}
	return k, primary, nil
}

// maxKeyFile is more than a key file ever has.
const maxKeyFile = 1 << 10

func readKeyFile(path string) ([]byte, error) { return readSmallFile(path, maxKeyFile) }

// readSmallFile reads a file of the state folder: a regular one that is no link,
// and no more than limit of it. A command that runs as root reads it too, in a folder that
// belongs to the server's user, and must not wait or run out of memory there.
func readSmallFile(path string, limit int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, fmt.Errorf("%s is not a file that SheerGlass made: it is too large, or no regular file", path)
	}
	f, err := openKeyFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// What was opened may be another file by now.
	if now, err := f.Stat(); err != nil || !os.SameFile(fi, now) || !now.Mode().IsRegular() {
		return nil, fmt.Errorf("%s changed while it was read", path)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

func (k *heldKey) fits(p store.AuditPeriod) bool {
	return bytes.Equal(k.pub, p.PublicKey) && k.row == sha256.Sum256(periodText(p))
}

// key is the key of p, which the caller read in its transaction. s.mu is held.
func (s *fileSigner) key(p store.AuditPeriod) (*heldKey, error) {
	if s.held != nil && s.held().fits(p) {
		return s.held(), nil
	}
	var wrong error
	for _, name := range []string{KeyFile, NextKeyFile} {
		k, err := s.read(name)
		switch {
		case err == nil && k.fits(p):
			s.hold(k)
			return k, nil
		case err == nil:
			clear(k.priv)
			if name == KeyFile {
				wrong = errOtherKey
			}
		case name == KeyFile && errors.Is(err, fs.ErrNotExist):
			wrong = fmt.Errorf("%w: %s is missing", ErrNoKey, s.path(name))
		case name == KeyFile:
			wrong = fmt.Errorf("%w: %v", ErrNoKey, err)
		}
	}
	return nil, wrong
}

// hold keeps k in memory and wipes the one before it.
func (s *fileSigner) hold(k *heldKey) {
	if s.held != nil && s.held() != k {
		clear(s.held().priv)
	}
	s.held = func() *heldKey { return k }
}

func (s *fileSigner) SignHead(ctx context.Context, w *store.Scoped, next Head) ([]byte, int64, error) {
	p, ok, err := w.AuditPeriod(ctx, 0)
	if err != nil {
		return nil, 0, err
	}
	if !ok {
		return nil, 0, fmt.Errorf("%w: no signing key was ever made for this database", ErrNoKey)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(p)
	if err != nil {
		return nil, 0, err
	}
	next.LogID = k.run.LogID
	return ed25519.Sign(k.priv, headText(p.Number, next)), p.Number, nil
}

func (s *fileSigner) Holds(p store.AuditPeriod) (Run, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.key(p)
	if err != nil {
		return Run{}, err
	}
	return k.run, nil
}

func (s *fileSigner) Folder() string { return s.dir }

// present is the last key that fit a database, else the one in the files. s.mu
// is held.
func (s *fileSigner) present() (*heldKey, error) {
	if s.held != nil {
		return s.held(), nil
	}
	k, err := s.read(KeyFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// Stopped between erasing the old key and putting the next in its
		// place.
		if next, err := s.read(NextKeyFile); err == nil {
			return next, nil
		}
	}
	return k, err
}

func (s *fileSigner) Present() ([]byte, Run, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.present()
	if err != nil {
		return nil, Run{}, fmt.Errorf("%w: %w", ErrNoKey, err)
	}
	return k.pub, k.run, nil
}

func (s *fileSigner) SignKept(text []byte) (pub, sig []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.present()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrNoKey, err)
	}
	return k.pub, ed25519.Sign(k.priv, text), nil
}

func (s *fileSigner) SignNext(text []byte) (pub, sig []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := s.read(NextKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrNoKey, err)
	}
	defer clear(k.priv)
	return k.pub, ed25519.Sign(k.priv, text), nil
}

// Made doesn't count audit.key.next: alone, it is what a first start left that
// was stopped before it committed.
func (s *fileSigner) Made() (bool, error) {
	_, err := os.Lstat(s.path(KeyFile))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (s *fileSigner) NewPeriod(p store.AuditPeriod, by *store.AuditPeriod) (store.AuditPeriod, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return p, fmt.Errorf("audit: make a signing key: %w", err)
	}
	next := &heldKey{pub: pub, priv: priv, run: Run{LogID: logID(pub), First: p.Number}}
	defer clear(priv)
	signing := next
	if by != nil {
		if signing, err = s.key(*by); err != nil {
			return p, err
		}
		next.run = signing.run
	}
	p.PublicKey = pub
	text := periodText(p)
	next.row = sha256.Sum256(text)
	p.Signature = ed25519.Sign(signing.priv, text)
	b, err := s.encode(next)
	if err != nil {
		return p, err
	}
	if err := s.writeNext(b); err != nil {
		return p, fmt.Errorf("audit: store the next signing key: %w", err)
	}
	return p, nil
}

// Seams of the key files, for tests that stop after a step.
var (
	afterStep = func(step string) error { return nil }
	renameKey = os.Rename
)

func (s *fileSigner) writeNext(b []byte) error {
	if err := s.erase(NextKeyFile); err != nil {
		return err
	}
	f, err := os.OpenFile(s.path(NextKeyFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncFolder(s.dir)
	}
	if err == nil {
		err = afterStep("next written")
	}
	return err
}

// erase overwrites a key file, flushes it and removes it.
func (s *fileSigner) erase(name string) error {
	if err := s.overwrite(name); err != nil {
		return err
	}
	if err := os.Remove(s.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// overwrite puts random bytes where the key was, in the same blocks of the
// file. An SSD, a copy-on-write file system or a snapshot of the disk can
// still have the old ones (docs/install.md says so).
func (s *fileSigner) overwrite(name string) error {
	fi, err := os.Lstat(s.path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", s.path(name))
	}
	f, err := os.OpenFile(s.path(name), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	junk := make([]byte, fi.Size())
	if _, err = rand.Read(junk); err == nil {
		_, err = f.Write(junk)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (s *fileSigner) Settle(p store.AuditPeriod) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, err := s.read(NextKeyFile); err == nil && k.fits(p) {
		// One that can't be written to is replaced all the same: the key must
		// not stop moving for it.
		notErased := s.overwrite(KeyFile)
		if err := afterStep("old erased"); err != nil {
			return err
		}
		if err := renameKey(s.path(NextKeyFile), s.path(KeyFile)); err != nil {
			return fmt.Errorf("audit: put the new signing key in place: %w", err)
		}
		if err := syncFolder(s.dir); err != nil {
			return fmt.Errorf("audit: put the new signing key in place: %w", err)
		}
		s.hold(k)
		if err := afterStep("renamed"); err != nil {
			return err
		}
		if notErased != nil {
			return fmt.Errorf("%w: %v", ErrNotErased, notErased)
		}
		return nil
	}
	if _, err := s.key(p); err != nil {
		return err
	}
	if err := s.erase(NextKeyFile); err != nil {
		return fmt.Errorf("audit: erase a signing key that was never used: %w", err)
	}
	return nil
}

// syncFolder flushes a folder's entries, so that a new name survives a power
// cut. Windows can't do it.
func syncFolder(dir string) error {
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
