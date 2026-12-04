package volume

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Dir is where a volume's data lives: VolumeSpec.Path, joined to
// <dataRoot>/volumes when relative (the volume's name when empty). The
// result must lie strictly inside <dataRoot>/volumes; the runtime creates
// volumes and the agent measures them only there.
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
	return p, nil
}
