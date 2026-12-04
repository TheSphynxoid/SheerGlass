// Package volume measures volume usage against its cap. A volume without a
// cap grows; a cap is never preallocated: at 90% of it the volume is shown
// as a warning and at 100% new deploys of its app are refused.
package volume

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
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

// Usage sums the space used by the regular files under path: allocated
// blocks where the platform reports them (Linux), so a sparse file counts
// what it really takes, else the apparent size. Symlinks are not followed;
// a missing path uses nothing. It stops with ctx's error when ctx ends.
func Usage(ctx context.Context, path string) (int64, error) {
	var total int64
	err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if err != nil {
			if p == path && errors.Is(err, fs.ErrNotExist) {
				return fs.SkipAll
			}
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) { // removed while walking
			return nil
		}
		if err != nil {
			return err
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
