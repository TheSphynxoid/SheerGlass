package atrest

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

// hashPrefix starts every keyed hash; the number is its version.
const hashPrefix = "h1."

// Hash is the keyed hash of text for one purpose, "h1.<key id>.<hex>": an
// HMAC-SHA256 over the purpose, preceded by its length, and the text, with
// a key derived from k's secret. Without the key nobody can tell which text
// it is of, or try guesses. It panics on the zero Key, whose hashes anyone
// could compute.
func (k Key) Hash(purpose, text string) string {
	if k.data == nil {
		panic("atrest: Hash with no key")
	}
	d := k.data()
	m := hmac.New(sha256.New, d.hashKey)
	m.Write(appendSized(nil, purpose))
	m.Write([]byte(text))
	return hashPrefix + d.id.String() + "." + hex.EncodeToString(m.Sum(nil))
}

// IsKeyed reports whether stored has the form of a Hash, of whatever key.
func IsKeyed(stored string) bool { return strings.HasPrefix(stored, hashPrefix) }

// HashMatches reports whether stored is the Hash of text, and nothing else:
// a stored hash sent back as text doesn't match. The comparison takes the
// same time wherever the two differ.
func (k Key) HashMatches(purpose, stored, text string) bool {
	return subtle.ConstantTimeCompare([]byte(stored), []byte(k.Hash(purpose, text))) == 1
}

// OldHash is an unkeyed hash, as SheerGlass stored them before v0.19.0,
// that the server has just computed itself from the full content. Only
// NewOldHash makes one: no conversion, constant, JSON or database row can.
// The zero OldHash matches nothing.
type OldHash struct{ text string }

// NewOldHash says that the server has just computed the hash text itself.
// Never give it a string that came from a request, a node or a database.
// TestOldHashCallersListed lists its callers, each with its reason.
func NewOldHash(text string) OldHash { return OldHash{text} }

// MatchesOldOrKeyed reports whether stored is computed itself, or its Hash.
// It is only for a stored hash that can't be converted to the keyed form
// in place, because something outside the database still holds the old one:
// a container's config hash, which is also its label. Everything else is
// converted by the migration and uses HashMatches.
//
// Whoever knows an old stored hash could send it back and match, so no
// request may choose computed (see NewOldHash). An empty or a keyed
// computed never matches.
func (k Key) MatchesOldOrKeyed(purpose, stored string, computed OldHash) bool {
	keyed := k.HashMatches(purpose, stored, computed.text)
	if computed.text == "" || IsKeyed(computed.text) {
		return false
	}
	return keyed || subtle.ConstantTimeCompare([]byte(stored), []byte(computed.text)) == 1
}
