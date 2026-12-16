//go:build !unix

package audit

import "os"

// openKeyFile opens path for reading.
func openKeyFile(path string) (*os.File, error) { return os.Open(path) }
