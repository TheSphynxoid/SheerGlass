//go:build !linux

package config

import "os"

// tokenFileWarnings checks the token file's owner and mode on Linux only,
// where the update units run.
func tokenFileWarnings(os.FileInfo) []string { return nil }
