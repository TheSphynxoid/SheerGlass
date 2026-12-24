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
// each preceded by its length (8 bytes, big endian). Every version starts
// with "SG" and its number, 1 to 31, and takes at least 39 bytes.
//
// Every encrypted column x of the schema has this CHECK. It refuses plain
// text but takes later versions, because SQLite can't change a CHECK:
//
//	CHECK (x IS NULL OR (typeof(x)='blob' AND length(x)>=39 AND substr(x,1,2)=x'5347' AND substr(x,3,1) BETWEEN x'01' AND x'1f'))
//
// One key may seal at most 2^32 values, the limit for random nonces: at one
// a second, 136 years. Rotating the key (rotate-keys) starts the count
// again. A vault key kept from before this format counts its old values
// too. A file has its own key and counts its chunks, so it has no such
// limit; a master key counts the keys and files it wraps.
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
	// maxVersion is the last number a later version may have. It ends
	// below the space, so that text starting with "SG" is no version.
	maxVersion = 0x1f
	keyIDEnd   = 3 + len(KeyID{})
	// minCell is the length of a sealed empty value, 39. The schema's
	// CHECK (above) has the same number, so no version may be shorter.
	minCell = keyIDEnd + nonceSize + tagSize
	// MaxPlain is the longest value Seal takes, 64 MiB: far more than any
	// value SheerGlass stores (a request body is at most a few MiB, a run's
	// output 256 KiB, and a node's assignment, the largest, its apps'
	// fragments together), and far below any length whose sealed value's
	// would overflow.
	MaxPlain = 64 << 20
)

// cellHeader starts every value this version stores. The schema's CHECK
// fixes only its first two bytes and takes later versions.
var cellHeader = []byte{0x53, 0x47, cellVersion}

// The HKDF info of everything derived: the first three from a master key,
// the last from a Key's own secret.
const (
	infoMasterKey   = "sheerglass/at-rest/master-wrapping-key/v1"
	infoMasterKeyID = "sheerglass/at-rest/master-key-id/v1"
	infoDerived     = "sheerglass/at-rest/derived/v1/"
	infoHashKey     = "sheerglass/at-rest/hash-key/v1"
)

// ErrCannotOpen is returned for everything that doesn't open: a value or a
// file that was altered, cut, moved from another place, or encrypted with
// another key, and a value that is NULL.
var ErrCannotOpen = errors.New("atrest: cannot be opened: altered, moved, or encrypted with another key")

// ErrNewerVersion is returned for a value or a file whose version byte is
// a later one's. Either a newer SheerGlass wrote it or the byte is damaged;
// the two can't be told apart. It isn't an ErrCannotOpen.
//
// The rule for callers: a value that gives this error doesn't open. Never
// skip it as someone else's, and never delete a key after it.
//
// Every new format version comes with a migration. An older build then
// refuses the whole database (store.Open) before it meets such a value, so
// in a database this error nearly always means damage.
var ErrNewerVersion = errors.New("atrest: in a later format, or damaged")

// ErrTooLarge is returned by Seal for a value longer than MaxPlain.
var ErrTooLarge = errors.New("atrest: the value is too large to seal")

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
// Key is no key: Seal and Open return an error, the hash methods panic.
type Key struct {
	// A func, not the data or a pointer to it: fmt can't call the methods
	// of a Key in another type's unexported field, and prints a func there
	// as an address.
	data func() *keyData
}

type keyData struct {
	id   KeyID
	aead cipher.AEAD // keyed with the secret itself
	// hashKey is derived from the secret, so that the AES key is never the
	// HMAC key as well.
	hashKey []byte
}

// NewKey returns the key with the given id and secret bytes, KeySize of
// them. It doesn't keep secret.
func NewKey(id KeyID, secret []byte) (Key, error) {
	if len(secret) != KeySize {
		return Key{}, fmt.Errorf("atrest: a key has %d bytes, want %d", len(secret), KeySize)
	}
	d := &keyData{id: id}
	block, err := aes.NewCipher(secret)
	if err != nil {
		return Key{}, fmt.Errorf("atrest: %w", err)
	}
	if d.aead, err = cipher.NewGCMWithRandomNonce(block); err != nil {
		return Key{}, fmt.Errorf("atrest: %w", err)
	}
	if d.hashKey, err = derive(secret, infoHashKey, KeySize); err != nil {
		return Key{}, err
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

func derive(secret []byte, info string, n int) ([]byte, error) {
	if len(secret) != KeySize {
		return nil, fmt.Errorf("atrest: the key to derive from has %d bytes, want %d", len(secret), KeySize)
	}
	b, err := hkdf.Key(sha256.New, secret, nil, info, n)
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
	if len(plain) > MaxPlain {
		return Sealed{}, fmt.Errorf("%w: %v: %d bytes, at most %d", ErrTooLarge, p, len(plain), MaxPlain)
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
// refuses everything else, a plain value above all. A later version of the
// format is ErrNewerVersion.
func (s *Sealed) Scan(src any) error {
	*s = Sealed{}
	switch v := src.(type) {
	case nil:
		return nil
	case []byte:
		if len(v) >= minCell && isNewer(v, cellHeader) {
			return ErrNewerVersion
		}
		if len(v) < minCell || !bytes.HasPrefix(v, cellHeader) {
			return errors.New("atrest: the column holds a blob that is not an encrypted value")
		}
		s.b = bytes.Clone(v)
		return nil
	}
	return fmt.Errorf("atrest: the column holds a %T, not an encrypted value", src)
}

// isNewer reports whether b starts as header does but for its last byte,
// the version, which is a later one.
func isNewer(b, header []byte) bool {
	n := len(header) - 1
	return len(b) > n && bytes.Equal(b[:n], header[:n]) && b[n] > header[n] && b[n] <= maxVersion
}

func (Sealed) String() string               { return "[sealed]" }
func (Sealed) GoString() string             { return "[sealed]" }
func (Sealed) MarshalJSON() ([]byte, error) { return []byte(`"[sealed]"`), nil }

// Format prints "[sealed]" for every verb.
func (s Sealed) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(s.String())) }
