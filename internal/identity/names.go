package identity

import (
	"crypto/rand"
	"fmt"
	"regexp"
)

var slugRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)

// ValidSlug reports whether s is an acceptable organisation slug.
func ValidSlug(s string) bool { return slugRE.MatchString(s) }

const (
	prefixAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	prefixLen      = 6
)

// NewPrefix returns a random 6-character [a-z0-9] organisation prefix.
func NewPrefix() (string, error) {
	out := make([]byte, 0, prefixLen)
	buf := make([]byte, 16)
	// Rejection sampling keeps every character equally likely.
	const limit = 256 - 256%len(prefixAlphabet)
	for len(out) < prefixLen {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("identity: prefix: %w", err)
		}
		for _, b := range buf {
			if int(b) < limit && len(out) < prefixLen {
				out = append(out, prefixAlphabet[int(b)%len(prefixAlphabet)])
			}
		}
	}
	return string(out), nil
}
