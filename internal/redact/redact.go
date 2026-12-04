// Package redact removes secret values from text that should carry names
// only (errors, logs): the one rule the control plane and the agent share.
package redact

import (
	"slices"
	"strings"
)

// Marker replaces each redacted span.
const Marker = "[redacted]"

// Env replaces every non-empty value of env in s; see Values.
func Env(s string, env map[string]string) string {
	vals := make([]string, 0, len(env))
	for _, v := range env {
		vals = append(vals, v)
	}
	return Values(s, vals...)
}

// Values finds every occurrence of every non-empty value in s (overlapping
// ones included), merges occurrences that overlap or touch into spans, and
// replaces each span with one Marker: no byte of any value is left, even
// where two values overlap.
func Values(s string, values ...string) string {
	type span struct{ from, to int }
	var spans []span
	for _, v := range values {
		if v == "" {
			continue
		}
		for i := 0; i+len(v) <= len(s); {
			j := strings.Index(s[i:], v)
			if j < 0 {
				break
			}
			spans = append(spans, span{i + j, i + j + len(v)})
			i += j + 1
		}
	}
	if len(spans) == 0 {
		return s
	}
	slices.SortFunc(spans, func(a, b span) int { return a.from - b.from })
	var b strings.Builder
	at := 0
	cur := spans[0]
	flush := func() {
		b.WriteString(s[at:cur.from])
		b.WriteString(Marker)
		at = cur.to
	}
	for _, sp := range spans[1:] {
		if sp.from <= cur.to {
			cur.to = max(cur.to, sp.to)
			continue
		}
		flush()
		cur = sp
	}
	flush()
	b.WriteString(s[at:])
	return b.String()
}
