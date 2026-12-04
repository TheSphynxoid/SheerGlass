//go:build linux

package backup

import "os"

// lchown gives an imported file to the volume's owner; only Linux has
// owners that matter to containers.
func lchown(path string, uid, gid int) error { return os.Lchown(path, uid, gid) }
