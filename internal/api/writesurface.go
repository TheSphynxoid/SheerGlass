package api

import (
	"slices"
	"strings"
)

// WriteSurface is everything that can write: each route of routeTable that
// isn't a GET ("route POST /v1/apps/{app}/deploy"), and each method of
// methodTable that isn't declared a read ("method Deploy"), sorted. The
// marked-secret sweep (internal/sweep) calls each, or says why not.
func WriteSurface() []string {
	var out []string
	for _, rt := range routeTable {
		if !strings.HasPrefix(rt.pattern, "GET ") {
			out = append(out, "route "+rt.pattern)
		}
	}
	for name, m := range methodTable {
		if !m.reads {
			out = append(out, "method "+name)
		}
	}
	slices.Sort(out)
	return out
}
