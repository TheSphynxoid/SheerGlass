//go:build linux

package docker

import "golang.org/x/sys/unix"

const canStatfs = true

// statfs is the use of the filesystem holding dir, as df counts it: used
// is what is allocated, and total is used plus what an unprivileged writer
// may still use, so used/total is df's Use%.
func statfs(dir string) (used, total int64, err error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return 0, 0, err
	}
	bs := int64(s.Bsize)
	used = (int64(s.Blocks) - int64(s.Bfree)) * bs
	return used, used + int64(s.Bavail)*bs, nil
}
