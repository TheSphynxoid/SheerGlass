//go:build !linux

package backup

// ownTree does nothing: only Linux has owners that matter to containers,
// and volume imports run on Linux agents.
func ownTree(string, int, int) error { return nil }
