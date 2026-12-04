//go:build !linux

package volume

import "io/fs"

// fileBytes is fi's apparent size; allocated blocks are counted on Linux only.
func fileBytes(fi fs.FileInfo) int64 { return fi.Size() }
