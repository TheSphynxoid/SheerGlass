// Package hostname holds the one form a hostname is stored and compared
// in. DNS, Cloudflare and Caddy match hosts without regard to case, and a
// trailing dot names the same host, so two spellings of one host must
// never pass for two hosts.
package hostname

import "strings"

// Canonical is h lowercased, without a trailing dot.
func Canonical(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}
