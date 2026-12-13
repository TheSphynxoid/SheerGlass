package api

import (
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
)

// zoneFor is the managed zone that holds host: the longest zone name equal
// to host or a suffix of it after a dot. Case and a trailing dot on host
// are ignored.
func zoneFor(zones []config.ZoneConf, host string) (config.ZoneConf, bool) {
	host = hostname.Canonical(host)
	var best config.ZoneConf
	found := false
	for _, z := range zones {
		if z.Name == "" || (host != z.Name && !strings.HasSuffix(host, "."+z.Name)) {
			continue
		}
		if !found || len(z.Name) > len(best.Name) {
			best, found = z, true
		}
	}
	return best, found
}
