package spec

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/hostname"
)

var refRe = regexp.MustCompile(`\$\{(resources|secrets|expose)\.([^.}]+)(?:\.([^}]*))?\}`)

// Names become container names, DNS labels, paths and crypto AAD.
var (
	nameRe       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	secretNameRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	EnvNameRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// PlatformPrefix begins the name of every Docker object SheerGlass makes:
// its own containers and networks (sg-otel, sg-victorialogs, sg-caddy,
// sg-edge, ...) and every app's (sg-<prefix>-<app>-<rest>).
const PlatformPrefix = "sg-"

// IsPlatformName reports whether n is in SheerGlass's own namespace. A
// service's or resource's name is its alias on the app's networks, and a
// platform container on that network (sg-otel, sg-caddy) is answered by
// whichever network's name sorts first: an app that took a platform name,
// or another app's container's name, would draw what is sent to it.
func IsPlatformName(n string) bool { return strings.HasPrefix(n, PlatformPrefix) }

var postgresFields = []string{"url", "host", "port", "user", "database"}

// Validate checks the spec against the known size names. It reports every
// problem found, not just the first.
func (a *App) Validate(sizes []string) error {
	var errs []string
	more := 0
	add := func(format string, args ...any) {
		// Bounded whatever the spec holds: a name or value as long as the
		// request, repeated in every problem, would make an error of the
		// square of its size.
		if len(errs) == maxProblems {
			more++
			return
		}
		for i, v := range args {
			switch v := v.(type) {
			case string:
				args[i] = cutText(v, maxQuoted)
			case error:
				args[i] = cutText(v.Error(), maxQuoted)
			}
		}
		errs = append(errs, fmt.Sprintf(format, args...))
	}

	if a.Name == "" {
		add("name is required")
	} else if !nameRe.MatchString(a.Name) {
		add("app name %q must match %s", a.Name, nameRe)
	}
	for _, n := range sortedKeys(a.Services) {
		if !nameRe.MatchString(n) {
			add("service name %q must match %s", n, nameRe)
		} else if IsPlatformName(n) {
			add("service name %q: a name beginning with %q is SheerGlass's own", n, PlatformPrefix)
		}
	}
	for _, n := range sortedKeys(a.Resources) {
		if !nameRe.MatchString(n) {
			add("resource name %q must match %s", n, nameRe)
		} else if IsPlatformName(n) {
			add("resource name %q: a name beginning with %q is SheerGlass's own", n, PlatformPrefix)
		}
	}
	for _, n := range sortedKeys(a.Networks) {
		if !nameRe.MatchString(n) {
			add("network name %q must match %s", n, nameRe)
		}
		nw := a.Networks[n]
		for _, sub := range []struct {
			s  string
			v6 bool
		}{{nw.IPv4Subnet, false}, {nw.IPv6Subnet, true}} {
			if sub.s == "" {
				continue
			}
			if why := checkSubnet(sub.s, sub.v6); why != "" {
				add("network %q: %s", n, why)
			}
		}
	}
	if a.Source != "" && a.Source != SourceFile && a.Source != SourceDashboardOnly {
		add("source %q must be %q or %q", a.Source, SourceFile, SourceDashboardOnly)
	}

	for _, rn := range sortedKeys(a.Resources) {
		r := a.Resources[rn]
		if r.Backup != nil && r.Backup.Schedule != "" {
			if _, err := ParseBackupSchedule(r.Backup.Schedule); err != nil {
				add("resource %q: backup schedule %q is not a cron expression like %q: %v", rn, r.Backup.Schedule, DefaultBackupCron, err)
			}
		}
		if (r.Postgres != "") == (r.Volume != nil) {
			add("resource %q must have exactly one of postgres or volume", rn)
		}
	}

	// Each list of secrets as a set: looked up for every env name, a list
	// would cost the product of the two.
	secretSets := make(map[string]map[string]bool, len(a.Services))
	for sn, s := range a.Services {
		set := make(map[string]bool, len(s.Secrets))
		for _, sec := range s.Secrets {
			set[sec] = true
		}
		secretSets[sn] = set
	}
	domains := map[string]string{}
	for _, sn := range sortedKeys(a.Services) {
		s := a.Services[sn]
		if s.Kind != "" && s.Kind != KindService {
			if s.Kind == "job" {
				add("service %q: kind \"job\" is not supported; declare scheduled work under jobs:", sn)
			} else {
				add("service %q: kind %q must be \"service\"", sn, s.Kind)
			}
		}
		if (s.Image != "") == (s.Build != nil) {
			add("service %q must have exactly one of image or build", sn)
		}
		if s.Build != nil && s.Build.Dockerfile != "" && s.Build.DockerfileInline != "" {
			add("service %q: build takes dockerfile or dockerfile_inline, not both", sn)
		}
		if s.Size != "" && !slices.Contains(sizes, s.Size) {
			add("service %q: unknown size %q (known: %s)", sn, s.Size, strings.Join(sizes, ", "))
		}
		if l := s.Limits; l != nil {
			if l.CPUs < 0 || l.MemoryMB < 0 || (l.CPUs == 0 && l.MemoryMB == 0) {
				add("service %q: limits cpus and memory_mb must be > 0 when set", sn)
			}
		}
		if h := s.Health; h != nil {
			if (len(h.Cmd) > 0) == (h.Path != "") {
				add("service %q: health needs exactly one of cmd or path", sn)
			}
			for _, d := range [][2]string{{"interval", h.Interval}, {"timeout", h.Timeout}} {
				if d[1] == "" {
					continue
				}
				if dur, err := time.ParseDuration(d[1]); err != nil || dur <= 0 {
					add("service %q: health %s %q is not a positive duration", sn, d[0], d[1])
				}
			}
		}
		switch s.Update {
		case "", "stop-first":
		case "start-first":
			if s.Health == nil {
				add("service %q: update start-first needs a health check", sn)
			}
		default:
			add("service %q: update %q must be \"start-first\" or \"stop-first\"", sn, s.Update)
		}
		if s.StopGrace != "" {
			if d, err := time.ParseDuration(s.StopGrace); err != nil || d < time.Second || d > MaxStopGrace {
				add("service %q: stop_grace %q must be a duration between 1s and 10m", sn, s.StopGrace)
			}
		}
		if s.Placement.Arch != "" && s.Placement.Arch != "amd64" && s.Placement.Arch != "arm64" {
			add("service %q: placement arch %q must be amd64 or arm64", sn, s.Placement.Arch)
		}
		if s.Network != "" && s.Network != "default" {
			if _, ok := a.Networks[s.Network]; !ok {
				add("service %q: unknown network %q", sn, s.Network)
			}
		}
		for _, sec := range s.Secrets {
			if !secretNameRe.MatchString(sec) {
				add("service %q: secret name %q must match %s", sn, sec, secretNameRe)
			}
		}
		for _, d := range s.DependsOn {
			if _, ok := a.Services[d]; !ok {
				add("service %q depends on unknown service %q", sn, d)
			} else if d == sn {
				add("service %q depends on itself", sn)
			}
		}
		for _, p := range sortedKeys(s.Mounts) {
			rn := s.Mounts[p]
			if r, ok := a.Resources[rn]; !ok {
				add("service %q mounts unknown resource %q", sn, rn)
			} else if r.Volume == nil {
				add("service %q mounts %q, which is not a volume", sn, rn)
			}
		}
		for _, k := range sortedKeys(s.Env) {
			if secretSets[sn][k] {
				add("service %q: %s is listed in secrets and in env; secrets are set with `sheerglass secret set`, not in the file", sn, k)
			}
			for _, m := range refRe.FindAllStringSubmatch(s.Env[k], -1) {
				switch m[1] {
				case "resources":
					r, ok := a.Resources[m[2]]
					switch {
					case !ok:
						add("service %q: env %s references unknown resource %q", sn, k, m[2])
					case m[3] == "":
						add("service %q: env %s: reference to %q needs a field", sn, k, m[2])
					case r.Postgres != "" && !slices.Contains(postgresFields, m[3]):
						add("service %q: env %s: postgres resource %q has no field %q", sn, k, m[2], m[3])
					}
				case "secrets":
					if !secretSets[sn][m[2]] {
						add("service %q: env %s references secret %q, which is not listed in secrets", sn, k, m[2])
					}
				case "expose":
					if m[3] != "" || (m[2] != "url" && m[2] != "host") {
						add("service %q: env %s: %s is not a reference; use ${expose.url} or ${expose.host}", sn, k, m[0])
					}
				}
			}
		}
		if e := s.Expose; e != nil {
			if e.Port < 1 || e.Port > 65535 {
				add("service %q: expose port %d out of range", sn, e.Port)
			}
			if e.Domain != "" {
				// A domain is one plain host: a wildcard or a placeholder
				// would match other hosts in Caddy and Cloudflare.
				if !hostname.Valid(hostname.Canonical(e.Domain)) {
					add("service %q: expose domain %q is not a host name: use a name like app.example.com, without * or { }", sn, e.Domain)
				}
				// One host in two spellings (case, a trailing dot) is one host.
				if other, ok := domains[hostname.Canonical(e.Domain)]; ok {
					add("services %q and %q are both exposed on domain %q", other, sn, e.Domain)
				} else {
					domains[hostname.Canonical(e.Domain)] = sn
				}
			}
		}
	}

	for _, jn := range sortedKeys(a.Jobs) {
		a.validateJob(jn, a.Jobs[jn], secretSets, add)
	}

	if c := a.dependencyCycle(); c != nil {
		add("dependency cycle: %s", strings.Join(c, " -> "))
	}

	if len(errs) == 0 {
		return nil
	}
	if more > 0 {
		errs = append(errs, fmt.Sprintf("and %d more", more))
	}
	return errors.New("spec: " + strings.Join(errs, "; "))
}

// maxProblems is how many problems Validate names, maxQuoted how much of a
// name or value one quotes.
const (
	maxProblems = 25
	maxQuoted   = 128
)

// cutText is s cut to at most n bytes on a rune boundary, "…" marking a cut.
func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

// dependencyCycle returns the first depends_on cycle found (services visited
// in name order), as a path that starts and ends with the same service, or
// nil. Self-dependencies and unknown services are reported elsewhere.
func (a *App) dependencyCycle() []string {
	const (
		unvisited = iota
		active
		done
	)
	state := map[string]int{}
	var stack []string
	var visit func(n string) []string
	visit = func(n string) []string {
		state[n] = active
		stack = append(stack, n)
		deps := slices.Clone(a.Services[n].DependsOn)
		sort.Strings(deps)
		for _, d := range deps {
			if _, ok := a.Services[d]; !ok || d == n {
				continue
			}
			switch state[d] {
			case active:
				i := slices.Index(stack, d)
				return append(slices.Clone(stack[i:]), d)
			case unvisited:
				if c := visit(d); c != nil {
					return c
				}
			}
		}
		stack = stack[:len(stack)-1]
		state[n] = done
		return nil
	}
	for _, n := range sortedKeys(a.Services) {
		if state[n] == unvisited {
			if c := visit(n); c != nil {
				return c
			}
		}
	}
	return nil
}
