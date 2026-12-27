// Package seal seals secret values to a node's public key, so a value that
// crosses the network or rests in a database is readable only by the node it
// is for.
//
// The construction is NaCl anonymous sealed boxes (golang.org/x/crypto/nacl/
// box SealAnonymous: an ephemeral X25519 key, XSalsa20-Poly1305). Nothing is
// invented here. The sender holds no key; each value uses a fresh ephemeral
// key, so two seals of one value differ.
//
// The plaintext is container + NUL + name + NUL + value. Open checks the
// embedded container and name against where the value was found, so a sealed
// value cannot be moved to another variable or another container by anything
// that lacks the node's public key.
//
// Wire form: sgs1.<keyid>.<base64.RawURLEncoding(ciphertext)>, where keyid is
// the first 8 bytes of SHA-256 of the public key, in hex.
//
// Errors never carry a value, a name's value, a ciphertext or key bytes.
package seal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

// Prefix starts every sealed value.
const Prefix = "sgs1."

// maxSealed bounds what Open will parse.
const maxSealed = 256 << 10

// Fixed binding names for values that are not container env, shared by the
// server (which seals) and the agent (which opens).
const (
	RegistryContainer    = "registry-login"
	RegistryPasswordName = "registry-password"
	BackupContainer      = "backup-target"
	BackupPasswordName   = "backup-password"
)

// BackupBinding is the container a backup target's password is bound to: the
// shared constant and the target's name, so a password sealed for one target
// does not open as another's.
func BackupBinding(target string) string { return BackupContainer + "/" + target }

// Fixed binding for a key-rotation challenge: the server seals a random
// nonce to the node's current key, bound to the node, and the agent opens it
// to prove it holds that key.
const (
	ChallengeContainer = "key-challenge"
	ChallengeName      = "challenge"
)

// Fixed binding for the verifier's HMAC key (model.VerifyTable.Key): the
// server seals it to the ingress node, and only the agent's verifier opens
// it.
const (
	VerifierBinding = "verifier"
	VerifierKeyName = "key"
)

// ChallengeBinding is the container a node's rotation challenge is bound to.
func ChallengeBinding(nodeID string) string { return ChallengeContainer + "/" + nodeID }

var b64 = base64.RawURLEncoding.Strict()

// fixedScalar is any valid X25519 scalar; multiplying by it fails for
// low-order points.
var fixedScalar = [32]byte{1: 1, 31: 64}

// ErrCannotOpen is returned for every value Open refuses: malformed, sealed to
// another key, bound to another name, or altered. The reasons are not told
// apart, and the error never holds the value.
var ErrCannotOpen = errors.New("sealed value cannot be opened with this node's keys")

// PublicKey is an X25519 public key.
type PublicKey [32]byte

// KeyPair is a node's key pair. The private half is not exported.
type KeyPair struct {
	Public  PublicKey
	private [32]byte
}

// GenerateKey makes a key pair from crypto/rand.
func GenerateKey() (*KeyPair, error) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("seal: generate key failed")
	}
	return &KeyPair{Public: *pub, private: *priv}, nil
}

// KeyID names the key pair's public key.
func (k *KeyPair) KeyID() string { return KeyID(k.Public) }

// KeyID is the first 8 bytes of SHA-256 of the public key, in hex.
func KeyID(pub PublicKey) string {
	sum := sha256.Sum256(pub[:])
	return hex.EncodeToString(sum[:8])
}

// EncodePublic is the wire form of a public key: base64 (standard) of its 32
// bytes.
func EncodePublic(pub PublicKey) string { return base64.StdEncoding.EncodeToString(pub[:]) }

// DecodePublic reads the wire form. It refuses anything but 32 bytes of a
// key an honest node could hold (see checkPublic).
func DecodePublic(s string) (PublicKey, error) {
	var pub PublicKey
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != len(pub) {
		return pub, errors.New("seal: public key is not 32 bytes of base64")
	}
	copy(pub[:], b)
	if err := checkPublic(pub); err != nil {
		return PublicKey{}, err
	}
	return pub, nil
}

// checkPublic refuses a key no honest node holds: all zero, a non-canonical
// encoding (top bit set, or u >= p: the same point under another key id, which
// the node could not open values for), or a low-order point. Seal and
// DecodePublic both run it, so a key that did not come from DecodePublic is
// still never sealed to.
func checkPublic(pub PublicKey) error {
	if isZero(pub[:]) {
		return errors.New("seal: public key is all zero")
	}
	if pub[31]&0x80 != 0 || geP(pub[:]) {
		return errors.New("seal: public key is not canonically encoded")
	}
	if _, err := curve25519.X25519(fixedScalar[:], pub[:]); err != nil {
		return errors.New("seal: public key is a low-order point")
	}
	return nil
}

// geP reports whether the little-endian number b (top bit clear) is >= p =
// 2^255-19.
func geP(b []byte) bool {
	if b[31] != 0x7f {
		return false
	}
	for i := 30; i >= 1; i-- {
		if b[i] != 0xff {
			return false
		}
	}
	return b[0] >= 0xed
}

func isZero(b []byte) bool {
	var acc byte
	for _, c := range b {
		acc |= c
	}
	return acc == 0
}

// Seal seals value to pub, bound to container and name. Neither may contain
// NUL.
func Seal(pub PublicKey, container, name, value string) (string, error) {
	if err := checkPublic(pub); err != nil {
		return "", err
	}
	if strings.IndexByte(name, 0) >= 0 || strings.IndexByte(container, 0) >= 0 {
		return "", errors.New("seal: container or name holds a NUL byte")
	}
	pt := make([]byte, 0, len(container)+len(name)+2+len(value))
	pt = append(pt, container...)
	pt = append(pt, 0)
	pt = append(pt, name...)
	pt = append(pt, 0)
	pt = append(pt, value...)
	p := [32]byte(pub)
	ct, err := box.SealAnonymous(nil, pt, &p, rand.Reader)
	clear(pt)
	if err != nil {
		return "", errors.New("seal: sealing failed")
	}
	return Prefix + KeyID(pub) + "." + b64.EncodeToString(ct), nil
}

// SealedLen is the length of Seal's answer for a value of n bytes bound to
// container and name: the wire form's prefix, key id and dot, and the
// ciphertext (the value, the binding and box's overhead) in base64. Its
// characters are never escaped in JSON.
func SealedLen(container, name string, n int) int {
	return len(Prefix) + 2*8 + 1 + b64.EncodedLen(len(container)+len(name)+2+n+box.AnonymousOverhead)
}

// IsSealed reports whether v has the sealed wire form's prefix. It does not
// check that v is well formed.
func IsSealed(v string) bool { return strings.HasPrefix(v, Prefix) }

// KeyRing holds the keys a node opens values with: the current key, the key
// staged by a rotation (Next) and the retired one (Prev). Any may be nil.
type KeyRing struct {
	Current, Next, Prev *KeyPair
}

// Open opens a sealed value found in container under name. It picks the key by key id; a
// value sealed to no key in the ring, bound to another name, or altered in any
// way returns ErrCannotOpen.
func (r *KeyRing) Open(container, name, sealed string) (string, error) {
	if len(sealed) > maxSealed || strings.IndexByte(name, 0) >= 0 || strings.IndexByte(container, 0) >= 0 {
		return "", ErrCannotOpen
	}
	rest, ok := strings.CutPrefix(sealed, Prefix)
	if !ok {
		return "", ErrCannotOpen
	}
	id, enc, ok := strings.Cut(rest, ".")
	if !ok {
		return "", ErrCannotOpen
	}
	if !validKeyID(id) {
		return "", ErrCannotOpen
	}
	var key *KeyPair
	for _, k := range []*KeyPair{r.Current, r.Next, r.Prev} {
		if k != nil && k.KeyID() == id {
			key = k
			break
		}
	}
	if key == nil {
		return "", ErrCannotOpen
	}
	ct, err := b64.DecodeString(enc)
	if err != nil {
		return "", ErrCannotOpen
	}
	pub, priv := [32]byte(key.Public), key.private
	pt, ok := box.OpenAnonymous(nil, ct, &pub, &priv)
	if !ok {
		return "", ErrCannotOpen
	}
	defer clear(pt)
	c, rest2, ok := bytes.Cut(pt, []byte{0})
	if !ok {
		return "", ErrCannotOpen
	}
	n, v, ok := bytes.Cut(rest2, []byte{0})
	if !ok {
		return "", ErrCannotOpen
	}
	// Both comparisons always run.
	good := subtle.ConstantTimeCompare(c, []byte(container)) & subtle.ConstantTimeCompare(n, []byte(name))
	if good != 1 {
		return "", ErrCannotOpen
	}
	return string(v), nil
}

// validKeyID reports whether id is exactly 16 lowercase hex characters.
func validKeyID(id string) bool {
	if len(id) != 16 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Load reads a private key file: exactly 32 raw bytes. Where the platform has
// unix modes, a file readable by group or others is refused. Errors name the
// path (and mode) only, never the bytes.
func Load(path string) (*KeyPair, error) {
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("key file %s has mode %04o; it must not be accessible by group or others", path, st.Mode().Perm())
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("key file %s: %w", path, os.ErrNotExist)
		}
		return nil, fmt.Errorf("key file %s: unreadable", path)
	}
	defer clear(b)
	if len(b) != 32 || isZero(b) {
		return nil, fmt.Errorf("key file %s is not a 32-byte key", path)
	}
	var k KeyPair
	copy(k.private[:], b)
	pub, err := curve25519.X25519(k.private[:], curve25519.Basepoint)
	if err != nil {
		return nil, fmt.Errorf("key file %s is not a usable key", path)
	}
	copy(k.Public[:], pub)
	return &k, nil
}

// Save writes the private key to path, mode 0600, atomically (temp file in the
// same directory, sync, rename); the directory is created with mode 0700.
func Save(path string, k *KeyPair) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("key file %s: cannot create directory", dir)
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("key file %s: cannot write", path)
	}
	tmp := f.Name()
	done := false
	defer func() {
		if !done {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		return fmt.Errorf("key file %s: cannot set mode", path)
	}
	if _, err := f.Write(k.private[:]); err != nil {
		return fmt.Errorf("key file %s: cannot write", path)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("key file %s: cannot write", path)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("key file %s: cannot write", path)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("key file %s: cannot replace", path)
	}
	done = true
	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			d.Sync()
			d.Close()
		}
	}
	return nil
}

// LoadOrCreate loads the key at path, or makes and saves one if the file does
// not exist. A file that exists but is not a key is an error, never replaced.
func LoadOrCreate(path string) (k *KeyPair, created bool, err error) {
	k, err = Load(path)
	if err == nil {
		return k, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	if k, err = GenerateKey(); err != nil {
		return nil, false, err
	}
	if err := Save(path, k); err != nil {
		return nil, false, err
	}
	return k, true, nil
}
