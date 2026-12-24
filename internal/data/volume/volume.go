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
	"path/filepath"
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

// usageHook, set by tests, sees each entry Usage walks (its base name)
// before Usage reads it.
var usageHook func(name string, d fs.DirEntry)

// Usage sums the space used by the regular files under path: allocated
// blocks where the platform reports them (Linux), so a sparse file counts
// what it really takes, else the apparent size. Symlinks are not followed;
// a missing path uses nothing. It stops with ctx's error when ctx ends.
//
// The walk stays inside path (an os.Root), as the volume's containers can
// change it while root walks: a directory swapped for a link meanwhile
// leads nowhere outside, and an entry that is gone or can't be reached
// without leaving path when the walk comes to it is not counted.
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
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			if p == "." {
				return err
			}
			return nil // changed meanwhile: a directory's entries then go uncounted
		}
		if usageHook != nil {
			usageHook(filepath.Base(p), d)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := root.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() { // removed or replaced meanwhile
			return nil
		}
		total += fileBytes(fi)
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("volume usage %s: %w", path, err)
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
