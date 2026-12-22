// Package textcap bounds an error's text where it is made for an answer or an
// audit entry. Such a text can quote what was sent (a name, a key, a value),
// and what was sent can be as large as a request: unbounded, one request could
// make an answer, or an audit entry kept for good, of any size.
package textcap

import "unicode/utf8"

// Error is the most an error's text holds in an answer or an audit entry.
const Error = 4 << 10

// Marker ends a text that was cut.
const Marker = " … (cut)"

// Cut is s cut to at most Error bytes on a rune boundary, Marker ending what
// was cut.
func Cut(s string) string {
	if len(s) <= Error {
		return s
	}
	n := Error - len(Marker)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + Marker
}
