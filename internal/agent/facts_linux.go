//go:build linux

package agent

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// memoryMB reads MemTotal from /proc/meminfo.
func memoryMB() (int, error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return 0, err
			}
			return int(kb / 1024), nil
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("MemTotal not found in /proc/meminfo")
}

// mountPoints lists mount points from /proc/self/mounts.
func mountPoints() []string {
	b, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 {
			// Octal escapes (\040 for space) as in fstab.
			out = append(out, strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(f[1]))
		}
	}
	return out
}

// mountOf returns the longest mount point containing p.
func mountOf(p string, mounts []string) string {
	best := "/"
	for _, m := range mounts {
		if (p == m || strings.HasPrefix(p, strings.TrimSuffix(m, "/")+"/")) && len(m) > len(best) {
			best = m
		}
	}
	return best
}

// disks statfs's the filesystem of each path, once per mount point.
func disks(paths []string) ([]store.Disk, error) {
	mounts := mountPoints()
	seen := map[string]bool{}
	var out []store.Disk
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		abs = existing(abs, func(s string) error { _, err := os.Stat(s); return err })
		if real, err := filepath.EvalSymlinks(abs); err == nil {
			abs = real
		}
		m := mountOf(abs, mounts)
		if seen[m] {
			continue
		}
		var st unix.Statfs_t
		if err := unix.Statfs(abs, &st); err != nil {
			return nil, err
		}
		seen[m] = true
		out = append(out, store.Disk{Mount: m, SizeBytes: int64(st.Blocks) * int64(st.Bsize),
			FreeBytes: int64(st.Bavail) * int64(st.Bsize)})
	}
	return out, nil
}
