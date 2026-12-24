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

// OldHash is an unkeyed hash, as SheerGlass stored them before v0.20.0,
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

// HashKeys is every hash key a database has: the one new hashes are made with
// first, then those that rotations of the master key replaced, which older
// hashes name. A rotation never makes a stored hash wrong: each is checked with
// the key its id names.
type HashKeys []Key

// Hash is the active key's Hash. It panics with no key, as Key.Hash does.
func (ks HashKeys) Hash(purpose, text string) string {
	if len(ks) == 0 {
		panic("atrest: Hash with no key")
	}
	return ks[0].Hash(purpose, text)
}

// of is the key whose id stored names, if it is one of ks.
func (ks HashKeys) of(stored string) (Key, bool) {
	rest, ok := strings.CutPrefix(stored, hashPrefix)
	if !ok {
		return Key{}, false
	}
	raw, _, ok := strings.Cut(rest, ".")
	if !ok {
		return Key{}, false
	}
	id, err := ParseKeyID(raw)
	if err != nil {
		return Key{}, false
	}
	for _, k := range ks {
		if k.ID() == id {
			return k, true
		}
	}
	return Key{}, false
}

// HashMatches is Key.HashMatches with the key stored names; a hash of a key
// that isn't among ks matches nothing.
func (ks HashKeys) HashMatches(purpose, stored, text string) bool {
	k, ok := ks.of(stored)
	return ok && k.HashMatches(purpose, stored, text)
}

// MatchesOldOrKeyed is Key.MatchesOldOrKeyed with the key stored names, or
// with the active key for a stored hash that is unkeyed.
func (ks HashKeys) MatchesOldOrKeyed(purpose, stored string, computed OldHash) bool {
	k, ok := ks.of(stored)
	if !ok {
		if len(ks) == 0 {
			return false
		}
		k = ks[0]
	}
	return k.MatchesOldOrKeyed(purpose, stored, computed)
}

// All is the Hash of text under each key, active first: what a stored hash
// of text may be, to look it up.
func (ks HashKeys) All(purpose, text string) []string {
	out := make([]string, len(ks))
	for i, k := range ks {
		out[i] = k.Hash(purpose, text)
	}
	return out
}
