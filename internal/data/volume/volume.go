// Package volume measures volume usage against its cap. A volume without a
// cap grows; a cap is never preallocated: at 90% of it the volume is shown
// as a warning and at 100% new deploys of its app are refused.
package volume

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/TheSphynxoid/sheerglass/internal/volumeread"
)

// Levels of a volume's use of its cap.
const (
	OK   = "ok"
	Warn = "warn"
	Full = "full"
)

// Level says how full a volume is: Warn from 90% of capBytes, Full from
// 100%. A volume without a cap (0) is always OK.
func Level(used, capBytes int64) string {
	switch {
	case capBytes <= 0:
		return OK
	case used >= capBytes:
		return Full
	case float64(used) >= 0.9*float64(capBytes):
		return Warn
	}
	return OK
}

// usageHook, set by tests, sees each entry Usage walks (its name, and
// whether it is a directory) before Usage counts it or walks it.
var usageHook func(name string, isDir bool)

// ErrTooDeep is wrapped by a Usage that left out directories deeper than
// volumeread.MaxWalkDepth: its total is what it counted.
var ErrTooDeep = errors.New("directories too deep to be walked were not counted")

// Usage sums the space used by the regular files under path: allocated
// blocks where the platform reports them (Linux), so a sparse file counts
// what it really takes, else the apparent size. Symlinks are not followed;
// a missing path uses nothing. It stops with ctx's error when ctx ends.
//
// The walk stays inside path (an os.Root), as the volume's containers can
// change it while root walks (volumeread.Walk): a directory swapped for a
// link, a FIFO or a device meanwhile is never opened and leads nowhere, and
// an entry that is gone or can't be reached without leaving path when the
// walk comes to it is not counted.
func Usage(ctx context.Context, path string) (int64, error) {
	root, err := os.OpenRoot(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("volume usage %s: %w", path, err)
	}
	defer root.Close()
	var total int64
	skipped, err := volumeread.Walk(ctx, root, func(e volumeread.WalkEntry) error {
		if usageHook != nil {
			usageHook(e.Name, e.Info.IsDir())
		}
		if e.Info.Mode().IsRegular() {
			total += fileBytes(e.Info)
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("volume usage %s: %w", path, err)
	}
	if skipped > 0 {
		return total, fmt.Errorf("volume usage %s: %d directories lie over %d levels deep: %w", path, skipped, volumeread.MaxWalkDepth, ErrTooDeep)
	}
	return total, nil
}

// Human formats n bytes in decimal units, as sizes are written in specs
// ("20GB"): "999 B", "1.5 KB", "20.0 GB".
func Human(n int64) string {
	if n < 1000 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KB", "MB", "GB", "TB"}
	f, i := float64(n)/1000, 0
	for f >= 1000 && i < len(units)-1 {
		f /= 1000
		i++
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}
