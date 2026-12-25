package volume

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Dir is where a volume's data lives: VolumeSpec.Path, joined to
// <dataRoot>/volumes when relative (the volume's name when empty). The
// result must lie strictly inside <dataRoot>/volumes; the runtime creates
// volumes and the agent measures them only there.
//
// Nothing on the way from <dataRoot>/volumes to it may be a link or other than
// a directory, as far as it exists: a container writes inside its volume, and
// a link it put there must not make another volume's path reach outside.
// Code that acts on the directory as root opens it through OpenDir, which
// refuses a link at each step as it goes.
func Dir(dataRoot string, v model.VolumeSpec) (string, error) {
	base := filepath.Clean(filepath.Join(dataRoot, "volumes"))
	p := v.Path
	if p == "" {
		p = v.Name
	}
	// Each step is a plain name: none is ".", "..", or begins with ".."
	// (a name the checks that compare paths could read as leaving a folder).
	if !filepath.IsAbs(p) {
		for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == filepath.Separator }) {
			if part == "." || strings.HasPrefix(part, "..") {
				return "", fmt.Errorf("volume %s: path %q has a step that is . or begins with ..", v.Name, v.Path)
			}
		}
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	p = filepath.Clean(p)
	rel, err := filepath.Rel(base, p)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("volume %s: path %q is not inside %s", v.Name, v.Path, base)
	}
	// Two shapes, so that no volume's directory can lie inside another's:
	// <organisation>/<data name>/<resource>, as a server lays volumes out,
	// or a single name, a volume laid out before v0.16.0.
	parts := strings.Split(rel, string(filepath.Separator))
	if n := len(parts); n != 1 && n != 3 {
		return "", fmt.Errorf("volume %s: path %q is neither <organisation>/<data name>/<resource> nor a single name", v.Name, v.Path)
	}
	for _, part := range parts {
		if strings.HasPrefix(part, "..") {
			return "", fmt.Errorf("volume %s: path %q has a step that is . or begins with ..", v.Name, v.Path)
		}
	}
	at := base
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		at = filepath.Join(at, part)
		fi, err := os.Lstat(at)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("volume %s: %w", v.Name, err)
		}
		if !fi.IsDir() { // a link's Lstat is never a directory
			return "", fmt.Errorf("volume %s: %s is a link or not a directory; a volume's path never goes through one", v.Name, at)
		}
	}
	return p, nil
}

// Overlap refuses volume directories (name -> directory, from Dir) of which
// one lies inside another, or inside or around one of bound, the directories
// containers on the node bind already (whatever assignment or run made them):
// what a container writes in its volume must never be on the way to another
// volume's directory, which the engine binds by its path at every start. The
// error names the volume, never the other directory.
func Overlap(dirs map[string]string, bound []string) error {
	names := make([]string, 0, len(dirs))
	for n := range dirs {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, a := range names {
		for _, b := range names {
			if a != b && inside(dirs[b], dirs[a]) {
				return fmt.Errorf("volume %s: its directory lies inside volume %s's; no volume may lie inside another", b, a)
			}
		}
		for _, o := range bound {
			if inside(dirs[a], o) || inside(o, dirs[a]) {
				return fmt.Errorf("volume %s: its directory lies inside, or holds, a directory a container on this node binds; no volume may lie inside another", a)
			}
		}
	}
	return nil
}

// Overlaps is Overlap for each volume of dirs: why each that overlaps
// another, or one of bound, is refused, by name. Of two volumes of which
// one lies inside the other, one a container binds already (in bound) is
// not refused for it: the other is, as it would be made where a volume in
// use lies. Each error names the volume, and at most the other volume of
// dirs, never a directory.
func Overlaps(dirs map[string]string, bound []string) map[string]error {
	out := map[string]error{}
	refuse := func(name string, err error) {
		if _, ok := out[name]; !ok {
			out[name] = err
		}
	}
	isBound := func(dir string) bool {
		return slices.ContainsFunc(bound, func(o string) bool { return filepath.Clean(o) == filepath.Clean(dir) })
	}
	names := make([]string, 0, len(dirs))
	for n := range dirs {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, a := range names {
		for _, b := range names {
			if a == b || !inside(dirs[b], dirs[a]) {
				continue
			}
			if !isBound(dirs[b]) {
				refuse(b, fmt.Errorf("volume %s: its directory lies inside volume %s's; no volume may lie inside another", b, a))
			}
			if !isBound(dirs[a]) {
				refuse(a, fmt.Errorf("volume %s: its directory holds volume %s's; no volume may lie inside another", a, b))
			}
		}
		for _, o := range bound {
			if inside(dirs[a], o) || inside(o, dirs[a]) {
				refuse(a, fmt.Errorf("volume %s: its directory lies inside, or holds, a directory a container on this node binds; no volume may lie inside another", a))
			}
		}
	}
	return out
}

// Inside reports whether p lies strictly inside dir (a name that merely
// begins with ".." is inside).
func Inside(p, dir string) bool { return inside(p, dir) }

// inside reports whether p lies strictly inside dir.
func inside(p, dir string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(p))
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
