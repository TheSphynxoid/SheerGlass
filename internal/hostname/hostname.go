// Package hostname holds the one form a hostname is stored and compared
// in. DNS, Cloudflare and Caddy match hosts without regard to case, and a
// trailing dot names the same host, so two spellings of one host must
// never pass for two hosts.
package hostname

import (
	"regexp"
	"strings"
)

// Canonical is h lowercased, without a trailing dot.
func Canonical(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// hostRe is a lowercase DNS host name with at least two labels: letters,
// digits and inner hyphens only, so no wildcard label and no placeholder.
var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Valid reports whether h, in Canonical form, is one plain host name: at
// most 253 bytes, at least two labels, no wildcard and no placeholder. A
// name that is not Valid could match more hosts than its own in Caddy or
// Cloudflare, so it is never routed.
func Valid(h string) bool {
	return len(h) <= 253 && hostRe.MatchString(h)
}
