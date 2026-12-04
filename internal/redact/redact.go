// Package redact removes secret values from text that should carry names
// only (errors, logs): the one rule the control plane and the agent share.
package redact

import (
	"cmp"
	"slices"
	"strings"
)

// Marker replaces each value.
const Marker = "[redacted]"

// Env replaces every non-empty value of env in s with Marker, in one pass
// that tries the longest values first, so a value that contains another
// is replaced whole and no part of it is left behind.
func Env(s string, env map[string]string) string {
	vals := make([]string, 0, len(env))
	for _, v := range env {
		if v != "" {
			vals = append(vals, v)
		}
	}
	return Values(s, vals...)
}

// Values is Env for a list of values.
func Values(s string, values ...string) string {
	vals := slices.Clone(values)
	vals = slices.DeleteFunc(vals, func(v string) bool { return v == "" })
	if len(vals) == 0 {
		return s
	}
	slices.SortFunc(vals, func(a, b string) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	vals = slices.Compact(vals)
	pairs := make([]string, 0, 2*len(vals))
	for _, v := range vals {
		pairs = append(pairs, v, Marker)
	}
	return strings.NewReplacer(pairs...).Replace(s)
}
