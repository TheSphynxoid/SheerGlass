// Package atrest encrypts what SheerGlass keeps: a value in a database
// column (Key.Seal), a whole file (EncryptFile), and guessable hashes
// (Key.Hash, keyed so that a short secret can't be guessed from one). It
// knows nothing of the rest of SheerGlass; internal/store holds the keys.
//
// Nothing is invented here: AES-256-GCM with a random nonce, HMAC-SHA256
// and HKDF-SHA256, all from the standard library.
//
// A value is bound to its place (table, column, organisation and the rest
// of its row's primary key), so one copied to any other place doesn't
// open. Binding doesn't stop someone who can write to the database from
// putting an older value of the same place back.
//
// A stored value is
//
//	53 47 01 | key id (8) | nonce (12) | ciphertext | tag (16)
//
// where 53 47 is "SG" and 01 the version. The bound data is the version
// byte, then the table, the column, the organisation and each row key,
// each preceded by its length (8 bytes, big endian).
//
// Errors name the place and key ids, never a value or a key.
package atrest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// KeySize is the length in bytes of the master key and of every other key.
const KeySize = 32

const (
	cellVersion = 1
	nonceSize   = 12
	tagSize     = 16
	keyIDEnd    = 3 + len(KeyID{})
	// minCell is the length of a sealed empty value. The schema's CHECK
	// on every encrypted column says the same number, 39.
	minCell = keyIDEnd + nonceSize + tagSize
)

// cellHeader starts every stored value. The schema's CHECK says the same
// bytes.
var cellHeader = []byte{0x53, 0x47, cellVersion}

// What is derived from a master key, each with its own HKDF info.
const (
	infoMasterKey   = "sheerglass/at-rest/master-wrapping-key/v1"
	infoMasterKeyID = "sheerglass/at-rest/master-key-id/v1"
	infoDerived     = "sheerglass/at-rest/derived/v1/"
)

// ErrCannotOpen is returned for everything that doesn't open: a value or a
// file that was altered, cut, moved from another place, or encrypted with
// another key, and a value that is NULL.
var ErrCannotOpen = errors.New("atrest: cannot be opened: altered, moved, or encrypted with another key")

// KeyID names a key. It isn't secret.
type KeyID [8]byte

// String is the id as 16 hex characters.
func (id KeyID) String() string { return hex.EncodeToString(id[:]) }

// ParseKeyID reads what String wrote.
func ParseKeyID(s string) (KeyID, error) {
	var id KeyID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(id) || hex.EncodeToString(b) != s {
		return KeyID{}, errors.New("atrest: a key id is 16 lowercase hex characters")
	}
	copy(id[:], b)
	return id, nil
}

// Key is a key and its id. It prints as "[key]", also as JSON. The zero
// Key is no key: Seal and Open return an error, Hash and HashMatches panic.
type Key struct {
	// A func, not the data or a pointer to it: fmt can't call the methods
	// of a Key in another type's unexported field, and prints a func there
	// as an address.
	data func() *keyData
}

type keyData struct {
	id     KeyID
	secret [KeySize]byte
	aead   cipher.AEAD
}

// NewKey returns the key with the given id and secret bytes, KeySize of
// them. It keeps a copy of secret.
func NewKey(id KeyID, secret []byte) (Key, error) {
	if len(secret) != KeySize {
		return Key{}, fmt.Errorf("atrest: a key has %d bytes, want %d", len(secret), KeySize)
	}
	d := &keyData{id: id}
	copy(d.secret[:], secret)
	block, err := aes.NewCipher(d.secret[:])
	if err != nil {
		return Key{}, fmt.Errorf("atrest: %w", err)
	}
	if d.aead, err = cipher.NewGCMWithRandomNonce(block); err != nil {
		return Key{}, fmt.Errorf("atrest: %w", err)
	}
	return Key{func() *keyData { return d }}, nil
}

// RandomKey returns a new random key with a random id, and its secret
// bytes, for the caller to store wrapped by another key.
func RandomKey() (Key, []byte, error) {
	var id KeyID
	if _, err := rand.Read(id[:]); err != nil {
		return Key{}, nil, fmt.Errorf("atrest: %w", err)
	}
	secret := make([]byte, KeySize)
	if _, err := rand.Read(secret); err != nil {
		return Key{}, nil, fmt.Errorf("atrest: %w", err)
	}
	k, err := NewKey(id, secret)
	if err != nil {
		return Key{}, nil, err
	}
	return k, secret, nil
}

// MasterKey returns the key that wraps other keys. It and its id are
// derived from master (HKDF), so the master key itself encrypts nothing
// and its id tells nothing about it.
func MasterKey(master []byte) (Key, error) {
	secret, err := derive(master, infoMasterKey, KeySize)
	if err != nil {
		return Key{}, err
	}
	idBytes, err := derive(master, infoMasterKeyID, len(KeyID{}))
	if err != nil {
		return Key{}, err
	}
	return NewKey(KeyID(idBytes), secret)
}

// Derive returns KeySize secret bytes derived from master (HKDF) for one
// purpose. Two purposes give unrelated bytes, as do MasterKey's own.
func Derive(master []byte, purpose string) ([]byte, error) {
	if purpose == "" {
		return nil, errors.New("atrest: a derived key needs a purpose")
	}
	return derive(master, infoDerived+purpose, KeySize)
}

func derive(master []byte, info string, n int) ([]byte, error) {
	if len(master) != KeySize {
		return nil, fmt.Errorf("atrest: the master key has %d bytes, want %d", len(master), KeySize)
	}
	b, err := hkdf.Key(sha256.New, master, nil, info, n)
	if err != nil {
		return nil, fmt.Errorf("atrest: derive a key: %w", err)
	}
	return b, nil
}

// ID is the key's id. The zero Key has the zero id.
func (k Key) ID() KeyID {
	if k.data == nil {
		return KeyID{}
	}
	return k.data().id
}

func (Key) String() string               { return "[key]" }
func (Key) GoString() string             { return "[key]" }
func (Key) MarshalJSON() ([]byte, error) { return []byte(`"[key]"`), nil }

// Format prints "[key]" for every verb: fmt doesn't ask String for %d.
func (k Key) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(k.String())) }

// Place is where a value is stored. Org is "" for a row of no
// organisation; Row is the rest of the row's primary key, in order.
type Place struct {
	Table, Column, Org string
	Row                []string
}

// String names the place, for errors.
func (p Place) String() string {
	return fmt.Sprintf("%s.%s, organisation %q, row %q", p.Table, p.Column, p.Org, p.Row)
}

// boundData is what a value is bound to. Each part follows its length, so
// no two places give the same bytes.
func (p Place) boundData() []byte {
	b := []byte{cellVersion}
	for _, s := range append([]string{p.Table, p.Column, p.Org}, p.Row...) {
		b = appendSized(b, s)
	}
	return b
}

func appendSized(b []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint64(b, uint64(len(s))), s...)
}

// Sealed is an encrypted value as a column holds it. The zero Sealed is
// NULL. Only Key.Seal and Scan make another, so a plain value can't be
// stored as one by mistake. It prints as "[sealed]", also as JSON.
type Sealed struct{ b []byte }

// Seal encrypts plain for p. An empty plain is sealed like any other
// value; storing it as NULL instead is the caller's choice.
func (k Key) Seal(p Place, plain []byte) (Sealed, error) {
	if k.data == nil {
		return Sealed{}, fmt.Errorf("atrest: seal %v: no key", p)
	}
	d := k.data()
	b := make([]byte, 0, minCell+len(plain))
	b = append(append(b, cellHeader...), d.id[:]...)
	// The AEAD puts a fresh random nonce before the ciphertext.
	return Sealed{d.aead.Seal(b, nil, plain, p.boundData())}, nil
}

// Open decrypts s, which must have been sealed with this key for p. It
// returns an error that wraps ErrCannotOpen otherwise, and for NULL: a
// caller for whom NULL means something asks IsZero first.
func (k Key) Open(p Place, s Sealed) ([]byte, error) {
	if k.data == nil {
		return nil, fmt.Errorf("atrest: open %v: no key", p)
	}
	d := k.data()
	id, ok := s.KeyID()
	if !ok {
		return nil, fmt.Errorf("%w: %v: it is NULL", ErrCannotOpen, p)
	}
	if id != d.id {
		return nil, fmt.Errorf("%w: %v: it names the key %v, not %v", ErrCannotOpen, p, id, d.id)
	}
	// Not nil, also when empty: a nil []byte is stored as NULL.
	plain, err := d.aead.Open([]byte{}, nil, s.b[keyIDEnd:], p.boundData())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCannotOpen, p)
	}
	return plain, nil
}

// KeyID is the id of the key s was sealed with; false for NULL.
func (s Sealed) KeyID() (KeyID, bool) {
	if s.IsZero() {
		return KeyID{}, false
	}
	return KeyID(s.b[len(cellHeader):keyIDEnd]), true
}

// IsZero reports whether s is NULL.
func (s Sealed) IsZero() bool { return len(s.b) == 0 }

// Value implements driver.Valuer.
func (s Sealed) Value() (driver.Value, error) {
	if s.IsZero() {
		return nil, nil
	}
	return bytes.Clone(s.b), nil
}

// Scan implements sql.Scanner. It takes NULL and a blob in the format, and
// refuses everything else, a plain value above all.
func (s *Sealed) Scan(src any) error {
	*s = Sealed{}
	switch v := src.(type) {
	case nil:
		return nil
	case []byte:
		if len(v) < minCell || !bytes.HasPrefix(v, cellHeader) {
			return errors.New("atrest: the column holds a blob that is not an encrypted value")
		}
		s.b = bytes.Clone(v)
		return nil
	}
	return fmt.Errorf("atrest: the column holds a %T, not an encrypted value", src)
}

func (Sealed) String() string               { return "[sealed]" }
func (Sealed) GoString() string             { return "[sealed]" }
func (Sealed) MarshalJSON() ([]byte, error) { return []byte(`"[sealed]"`), nil }

// Format prints "[sealed]" for every verb.
func (s Sealed) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(s.String())) }
