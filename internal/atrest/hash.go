package atrest

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
)

// hashPrefix starts every keyed hash; the number is its version.
const hashPrefix = "h1."

// Hash is the keyed hash of text for one purpose, "h1.<key id>.<hex>": an
// HMAC-SHA256 over the purpose, preceded by its length, and the text.
// Without the key nobody can tell which text it is of, or try guesses. It
// panics on the zero Key, whose hashes anyone could compute.
func (k Key) Hash(purpose, text string) string {
	if k.data == nil {
		panic("atrest: Hash with no key")
	}
	d := k.data()
	m := hmac.New(sha256.New, d.secret[:])
	m.Write(appendSized(nil, purpose))
	m.Write([]byte(text))
	return hashPrefix + d.id.String() + "." + hex.EncodeToString(m.Sum(nil))
}

// HashMatches reports whether stored is text itself or its Hash. The plain
// form is for hashes stored before they were keyed, so text must be a hash
// the server computed, never a string taken from a request: whoever knows
// stored could otherwise send it back and match. The comparison takes the
// same time wherever the two differ.
func (k Key) HashMatches(purpose, stored, text string) bool {
	plain := subtle.ConstantTimeCompare([]byte(stored), []byte(text))
	keyed := subtle.ConstantTimeCompare([]byte(stored), []byte(k.Hash(purpose, text)))
	return plain|keyed == 1
}
