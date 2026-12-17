// Package redact removes secret values from text that should carry names
// only (errors, logs): the one rule the control plane and the agent share.
package redact

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Marker replaces each redacted span.
const Marker = "[redacted]"

// Env replaces every non-empty value of env in s, in every form (Secrets).
func Env(s string, env map[string]string) string {
	vals := make([]string, 0, len(env))
	for _, v := range env {
		vals = append(vals, v)
	}
	return Secrets(s, vals...)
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

// Form is one way a value can be written in a text: its name and its text.
type Form struct {
	Name, Text string
}

// Forms is every form of v a tool or a program may write it in: as it is;
// base64, standard and URL, at each of the three alignments it can have
// inside a longer value (the characters that hold only v's bits); hex in
// both cases; URL-encoded, as a query and as a path; JSON-escaped. A form
// shorter than 4 bytes, or one equal to a form before, is left out. The
// marked-secret sweep looks for these, and Secrets takes them out.
func Forms(v string) []Form {
	var out []Form
	add := func(name, text string) {
		if len(text) < 4 || slices.ContainsFunc(out, func(f Form) bool { return f.Text == text }) {
			return
		}
		out = append(out, Form{name, text})
	}
	add("as it is", v)
	for _, enc := range []struct {
		name string
		e    *base64.Encoding
	}{{"base64", base64.StdEncoding}, {"base64url", base64.URLEncoding}} {
		for k := range 3 {
			s := enc.e.EncodeToString(append(make([]byte, k), v...))
			from := (4*k + 2) / 3
			if k == 0 {
				from = 0
			}
			if to := len(s) - 4; to > from {
				add(fmt.Sprintf("%s, aligned %d", enc.name, k), s[from:to])
			}
		}
	}
	add("hex", hex.EncodeToString([]byte(v)))
	add("HEX", strings.ToUpper(hex.EncodeToString([]byte(v))))
	add("URL-encoded", url.QueryEscape(v))
	add("URL path-encoded", url.PathEscape(v))
	if j, err := json.Marshal(v); err == nil {
		add("JSON-escaped", string(j[1:len(j)-1]))
	}
	return out
}

// Secrets is s without any form (Forms) of any non-empty value: what is
// done to text from Docker or another tool before it is logged, stored or
// sent, by the agent and the server alike.
func Secrets(s string, values ...string) string {
	var all []string
	for _, v := range values {
		if v == "" {
			continue
		}
		for _, f := range Forms(v) {
			all = append(all, f.Text)
		}
		all = append(all, v) // a value shorter than a form is taken out as it is
	}
	return Values(s, all...)
}
