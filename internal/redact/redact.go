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

// MinLen is the shortest value ValuesMin redacts: a shorter one (a port,
// a flag, "true") would blank ordinary text, and hides little.
const MinLen = 8

// ValuesMin is Values with every value shorter than MinLen left out.
func ValuesMin(s string, values ...string) string {
	return Values(s, Long(values)...)
}

// Lines returns values with, after each value that spans lines, each of
// its lines: a reader that redacts line by line finds a multi-line value
// (a key in PEM) only by its lines.
func Lines(values []string) []string {
	var out []string
	for _, v := range values {
		out = append(out, v)
		if strings.ContainsAny(v, "\r\n") {
			for _, l := range strings.FieldsFunc(v, func(r rune) bool { return r == '\n' || r == '\r' }) {
				out = append(out, l)
			}
		}
	}
	return out
}

// Long returns the values of at least MinLen bytes.
func Long(values []string) []string {
	var out []string
	for _, v := range values {
		if len(v) >= MinLen {
			out = append(out, v)
		}
	}
	return out
}

// Values finds every occurrence of every non-empty value in s (overlapping
// ones included), merges occurrences that overlap or touch into spans, and
// replaces each span with one Marker: no byte of any value is left, even
// where two values overlap.
func Values(s string, values ...string) string {
	return render(s, 0, spans(s, values))
}

// Window is Values of s[from:] with s[:from] read in front of it: a value
// that begins before from and ends after it leaves a Marker in place of
// its part at or after from. It lets a reader that already has s[:from]
// redact what follows without a value's tail slipping through.
func Window(s string, from int, values ...string) string {
	return render(s, from, spans(s, values))
}

// Span is one stretch of s that Spans found: s[From:To].
type Span struct{ From, To int }

// Spans is every occurrence of every non-empty value in s, sorted, with
// those that overlap or touch merged.
func Spans(s string, values []string) []Span {
	sps := spans(s, values)
	out := make([]Span, len(sps))
	for i, sp := range sps {
		out[i] = Span{sp.from, sp.to}
	}
	return out
}

type span struct{ from, to int }

// spans is every occurrence of every non-empty value in s, sorted, with
// those that overlap or touch merged.
func spans(s string, values []string) []span {
	var all []span
	for _, v := range values {
		if v == "" {
			continue
		}
		for i := 0; i+len(v) <= len(s); {
			j := strings.Index(s[i:], v)
			if j < 0 {
				break
			}
			all = append(all, span{i + j, i + j + len(v)})
			i += j + 1
		}
	}
	if len(all) == 0 {
		return nil
	}
	slices.SortFunc(all, func(a, b span) int { return a.from - b.from })
	out := []span{all[0]}
	for _, sp := range all[1:] {
		cur := &out[len(out)-1]
		if sp.from <= cur.to {
			cur.to = max(cur.to, sp.to)
			continue
		}
		out = append(out, sp)
	}
	return out
}

// render writes s[from:] with each span that reaches past from replaced by
// one Marker.
func render(s string, from int, sps []span) string {
	if len(sps) == 0 {
		return s[from:]
	}
	var b strings.Builder
	at := from
	for _, sp := range sps {
		if sp.to <= from {
			continue
		}
		b.WriteString(s[at:max(sp.from, at)])
		b.WriteString(Marker)
		at = sp.to
	}
	b.WriteString(s[at:])
	return b.String()
}
