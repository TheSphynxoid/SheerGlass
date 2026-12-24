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
	if !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	p = filepath.Clean(p)
	rel, err := filepath.Rel(base, p)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("volume %s: path %q is not inside %s", v.Name, v.Path, base)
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

// Nested refuses volume directories (name -> directory, from Dir) of which
// one lies inside another: what a container writes in one volume must never
// be on the way to another's.
func Nested(dirs map[string]string) error {
	names := make([]string, 0, len(dirs))
	for n := range dirs {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, a := range names {
		for _, b := range names {
			rel, err := filepath.Rel(dirs[a], dirs[b])
			if a == b || err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				continue
			}
			return fmt.Errorf("volume %s: its directory lies inside volume %s's; no volume may lie inside another", b, a)
		}
	}
	return nil
}
