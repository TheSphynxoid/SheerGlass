package api

import (
	"slices"
	"strings"
)

// WriteSurface is everything of the API that can write: each route of
// routeTable that isn't a GET ("route POST /v1/apps/{app}/deploy"), each GET
// flagged as one that writes (a node's poll), and each method of methodTable
// that isn't declared a read ("method Deploy"), sorted. The marked-secret
// sweep (internal/sweep) calls each, or says why not.
//
// It leaves out what writes outside the API: the box commands of sheerglassd
// (claim-owner, box-token, join-token, revoke-legacy-tokens, rotate-keys,
// scrub, bind-key, clear-setting, audit-accept, restore, decrypt-backup, and
// the import of an old state file at a start), the agent's own files, the
// upgrader, and the UI's form posts, which reach the same methods.
func WriteSurface() []string {
	var out []string
	for _, rt := range routeTable {
		if !strings.HasPrefix(rt.pattern, "GET ") || rt.writes {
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
