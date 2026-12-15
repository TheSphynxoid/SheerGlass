package spec

import (
	"slices"
	"strings"
)

// Change is one structural difference between two specs: the field's
// path (services.web.image), its kind (added, removed or changed) and its
// old and new values as Fields prints them ("" on the side it is missing).
type Change struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	Old  string `json:"old,omitempty"`
	New  string `json:"new,omitempty"`
}

// Change kinds.
const (
	ChangeAdded   = "added"
	ChangeRemoved = "removed"
	ChangeChanged = "changed"
)

// hiddenEnv stands for an env value the reader may not see.
const hiddenEnv = "(changed)"

// Diff lists the changes from old to new, by path. A service, resource,
// job or network added or removed as a whole is one change at its own path
// (services.worker), with no values. Env values appear only when showEnv;
// otherwise the side that has a value reads "(changed)". A spec names
// secrets only (services.web.secrets is a list of names), so no secret
// value can appear. A nil spec has no fields.
func Diff(old, new *App, showEnv bool) []Change {
	var out []Change
	whole := map[string]bool{} // the paths of entries added or removed whole
	for _, sec := range []struct {
		name     string
		old, new []string
	}{
		{"services", serviceNames(old), serviceNames(new)},
		{"resources", resourceNames(old), resourceNames(new)},
		{"jobs", jobNames(old), jobNames(new)},
		{"networks", networkNames(old), networkNames(new)},
	} {
		for _, n := range sec.old {
			if !slices.Contains(sec.new, n) {
				whole[sec.name+"."+n] = true
				out = append(out, Change{Path: sec.name + "." + n, Kind: ChangeRemoved})
			}
		}
		for _, n := range sec.new {
			if !slices.Contains(sec.old, n) {
				whole[sec.name+"."+n] = true
				out = append(out, Change{Path: sec.name + "." + n, Kind: ChangeAdded})
			}
		}
	}
	inWhole := func(path string) bool {
		for p := range whole {
			if strings.HasPrefix(path, p+".") {
				return true
			}
		}
		return false
	}
	ov, nv := fieldMap(old), fieldMap(new)
	paths := map[string]string{} // path -> key
	for p, f := range ov {
		paths[p] = f.Key
	}
	for p, f := range nv {
		paths[p] = f.Key
	}
	for _, p := range slices.Sorted(func(yield func(string) bool) {
		for p := range paths {
			if !yield(p) {
				return
			}
		}
	}) {
		if inWhole(p) {
			continue
		}
		o, inOld := ov[p]
		n, inNew := nv[p]
		c := Change{Path: p, Old: o.Value, New: n.Value}
		switch {
		case inOld && !inNew:
			c.Kind = ChangeRemoved
		case !inOld && inNew:
			c.Kind = ChangeAdded
		case o.Value != n.Value:
			c.Kind = ChangeChanged
		default:
			continue
		}
		if !showEnv && isEnvKey(paths[p]) {
			if c.Old != "" {
				c.Old = hiddenEnv
			}
			if c.New != "" {
				c.New = hiddenEnv
			}
		}
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b Change) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// isEnvKey says a field key is an env value (services.*.env.*).
func isEnvKey(key string) bool { return key == "services.*.env.*" }

func fieldMap(a *App) map[string]FieldValue {
	m := map[string]FieldValue{}
	if a == nil {
		return m
	}
	for _, f := range Fields(a) {
		m[f.Path] = f
	}
	return m
}

func serviceNames(a *App) []string {
	if a == nil {
		return nil
	}
	return keysOf(a.Services)
}

func resourceNames(a *App) []string {
	if a == nil {
		return nil
	}
	return keysOf(a.Resources)
}

func jobNames(a *App) []string {
	if a == nil {
		return nil
	}
	return keysOf(a.Jobs)
}

func networkNames(a *App) []string {
	if a == nil {
		return nil
	}
	return keysOf(a.Networks)
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
