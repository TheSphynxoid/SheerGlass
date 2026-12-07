package resolve

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// SecretEnvNames returns the env names of service that Resolve would mark
// secret (SecretEnv) under app and overrides, without reading a value:
// the service's secrets, and every file or override entry that references
// a secret or a resource output that secretOut reports secret. Both the
// file's entry and an override of it count, so the names are a superset
// of Resolve's when an override replaces a secret file entry with a plain
// value. It is for a container stored before SecretEnv was recorded, whose
// overrides at deploy time are not known. Sorted.
func SecretEnvNames(app *spec.App, overrides []store.Override, service string, secretOut func(resource, output string) (bool, error)) ([]string, error) {
	s, ok := app.Services[service]
	if !ok {
		return nil, fmt.Errorf("service %q is not in the spec", service)
	}
	out := map[string]bool{}
	for _, n := range s.Secrets {
		out[n] = true
	}
	check := func(k, raw string) error {
		for _, m := range refRe.FindAllStringSubmatch(raw, -1) {
			switch m[1] {
			case "secrets":
				out[k] = true
			case "resources":
				sec, err := secretOut(m[2], m[3])
				if err != nil {
					return fmt.Errorf("env %s: %w", k, err)
				}
				if sec {
					out[k] = true
				}
			}
		}
		return nil
	}
	for k, raw := range s.Env {
		if err := check(k, raw); err != nil {
			return nil, err
		}
	}
	for _, o := range overrides {
		sn, name, ok := strings.Cut(o.Path, ".env.")
		if !ok || sn != service || name == "" {
			continue
		}
		if err := check(name, o.Value); err != nil {
			return nil, err
		}
	}
	names := make([]string, 0, len(out))
	for n := range out {
		names = append(names, n)
	}
	sort.Strings(names)
	return slices.Clip(names), nil
}
