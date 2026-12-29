package docker

import (
	"context"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
)

// dropVolumes removes the directories of a's DropVolumes, after the apply:
// the tailnet pair's state of a control server the box left, never another
// volume. One is removed only when its name is a tailnet state's
// (names.IsTailnetState) and its directory is its platform app's
// (<org>/_platform/tailnetstate-<hash>, nothing else), it is none of a's
// volumes, and its directory is none of theirs and neither holds nor lies
// in one a container binds (read again now). It goes through
// volume.RemoveDir, never through a link. A failure is an event; the next
// apply tries again, and one already removed says nothing.
func (d *Driver) dropVolumes(ctx context.Context, a *model.Assignment, event func(string, ...any)) {
	if len(a.DropVolumes) == 0 {
		return
	}
	bound, err := d.boundVolumeDirs(ctx)
	if err != nil {
		event("volumes to drop were kept: the containers' binds could not be listed: %v", err)
		return
	}
	for _, v := range a.Volumes {
		if dir, err := volume.Dir(d.DataRoot, v); err == nil {
			bound = append(bound, dir)
		}
	}
	for _, v := range a.DropVolumes {
		if !names.IsTailnetState(v.Name) || slices.ContainsFunc(a.Volumes, func(w model.VolumeSpec) bool { return w.Name == v.Name }) {
			continue
		}
		parts := strings.Split(v.Path, "/")
		if len(parts) != 3 || parts[1] != "_platform" || parts[2] != strings.TrimPrefix(v.Name, "sg-") {
			continue
		}
		dir, err := volume.Dir(d.DataRoot, v)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(bound, func(b string) bool {
			return filepath.Clean(b) == dir || volume.Inside(b, dir) || volume.Inside(dir, b)
		}) {
			continue
		}
		removed, err := volume.RemoveDir(d.DataRoot, dir)
		if err != nil {
			event("volume %s was not dropped: %v", v.Name, err)
			continue
		}
		if !removed {
			continue
		}
		event("dropped volume %s (the tailnet's state of a control server the box left)", v.Name)
	}
}
