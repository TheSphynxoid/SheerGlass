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
	"strconv"
	"strings"
)

// Marker replaces each redacted span.
const Marker = "[redacted]"

// MinPlain is the length from which a value that is not secret is taken out
// (Env): a shorter one ("1", "on") is too often ordinary text, and taking it
// out would only make the text useless.
const MinPlain = 4

// MinCut is the length from which the start of a secret value, cut by a
// tool's own length limit at the end of a text, is taken out.
const MinCut = 8

// Env is s without the values of env: a value whose name is in secret in
// every form whatever its length (New), any other one of at least MinPlain
// bytes.
func Env(s string, env map[string]string, secret []string) string { return EnvSet(env, secret).Text(s) }

// EnvSet is the Set of Env, for many texts.
func EnvSet(env map[string]string, secret []string) *Set {
	var secrets, plain []string
	for name, v := range env {
		if slices.Contains(secret, name) {
			secrets = append(secrets, v)
		} else {
			plain = append(plain, v)
		}
	}
	set := New(secrets...)
	set.AddPlain(plain...)
	return set
}

// Values finds every occurrence of every non-empty value in s (overlapping
// ones included), merges occurrences that overlap or touch into spans, and
// replaces each span with one Marker: no byte of any value is left, even
// where two values overlap.
func Values(s string, values ...string) string { return replaceSpans(s, find(s, values)) }

// span is a range of a text's bytes to take out.
type span struct{ from, to int }

// find is every occurrence of every non-empty value in s.
func find(s string, values []string) []span {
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
	return spans
}

// replaceSpans merges the spans that overlap or touch and replaces each with
// one Marker.
func replaceSpans(s string, spans []span) string {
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
// both cases; Go-quoted (%q, %+q, without the quotes); URL-encoded, as a
// query and as a path; JSON-escaped, with and without HTML escaping. A form
// shorter than 4 bytes, or one equal to a form before, is left out. The
// marked-secret sweep looks for these, and Secrets takes them out.
//
// Not covered: a value split across lines, hex in mixed case, base64 wrapped
// in lines (MIME), a value holding a single quote inside a shell's quotes,
// and a value cut anywhere but at the end of a text (Set.Text).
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
	q := strconv.Quote(v)
	add("Go-quoted", q[1:len(q)-1])
	q = strconv.QuoteToASCII(v)
	add("Go-quoted ASCII", q[1:len(q)-1])
	add("URL-encoded", url.QueryEscape(v))
	add("URL path-encoded", url.PathEscape(v))
	if j, err := json.Marshal(v); err == nil {
		add("JSON-escaped", string(j[1:len(j)-1]))
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) == nil {
		j := strings.TrimSuffix(b.String(), "\n")
		add("JSON-escaped, HTML as it is", j[1:len(j)-1])
	}
	return out
}

// Secrets is s without any form (Forms) of any non-empty value: what is
// done to text from Docker or another tool before it is logged, stored or
// sent, by the agent and the server alike. New computes the forms once for
// many texts.
func Secrets(s string, values ...string) string { return New(values...).Text(s) }

// Set is every form of some values, computed once: what is taken out of the
// texts of one apply, one run or one tool's error.
type Set struct {
	patterns []string // taken out wherever they are
	cut      []string // forms of secret values whose start, at a text's end, is taken out too
}

// New is the set of the secret values' forms. Each value is taken out as it
// is whatever its length, its other forms from 4 bytes (Forms), and the
// start of any of them, of MinCut bytes or more, that ends a text.
func New(secrets ...string) *Set {
	s := &Set{}
	for _, v := range secrets {
		if v == "" {
			continue
		}
		for _, f := range Forms(v) {
			s.patterns = append(s.patterns, f.Text)
			if len(f.Text) > MinCut {
				s.cut = append(s.cut, f.Text)
			}
		}
		s.patterns = append(s.patterns, v) // a value shorter than a form is taken out as it is
	}
	return s
}

// AddPlain adds values that are not secret but are kept out of the text too,
// in every form, when they are at least MinPlain bytes long.
func (s *Set) AddPlain(values ...string) {
	for _, v := range values {
		if len(v) < MinPlain {
			continue
		}
		for _, f := range Forms(v) {
			s.patterns = append(s.patterns, f.Text)
		}
	}
}

// Empty says whether s takes nothing out.
func (s *Set) Empty() bool { return s == nil || len(s.patterns) == 0 }

// Text is t without any of s's forms, nor the cut start of one at its end.
func (s *Set) Text(t string) string {
	if s.Empty() {
		return t
	}
	spans := find(t, s.patterns)
	if from, to := s.cutAt(t); from < to {
		spans = append(spans, span{from, to})
	}
	return replaceSpans(t, spans)
}

// cutAt is the span of t's end, before trailing space and an ellipsis, that
// is the start (MinCut bytes or more, not the whole) of a form of a secret;
// from == to when there is none. The longest one wins.
func (s *Set) cutAt(t string) (from, to int) {
	end := strings.TrimRight(t, " \t\r\n")
	for _, e := range []string{"...", "…"} {
		if trimmed, ok := strings.CutSuffix(end, e); ok {
			end = trimmed
			break
		}
	}
	to = len(end)
	from = to
	for _, p := range s.cut {
		// p's start can begin no earlier than len(p)-1 bytes before to, and
		// holds at least its first MinCut bytes.
		for i := max(0, to-(len(p)-1)); i+MinCut <= to; i++ {
			k := strings.Index(end[i:to], p[:MinCut])
			if k < 0 {
				break
			}
			if i += k; strings.HasPrefix(p, end[i:to]) {
				from = min(from, i)
				break
			}
		}
	}
	return from, to
}
