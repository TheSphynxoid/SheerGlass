//go:build !unix

package safefile

import "io/fs"

// links is 1 off Unix (tests only): no file there has a second name we act on.
func links(fs.FileInfo) uint64 { return 1 }
