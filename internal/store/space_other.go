//go:build !linux

package store

// statFree can't tell: SheerGlass runs on Linux.
func statFree(string) (free int64, ok bool) { return 0, false }
