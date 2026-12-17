//go:build !unix

package audit

import "io/fs"

// chownLike has nothing to do where files have no owner of this kind.
func chownLike(string, fs.FileInfo) error { return nil }
