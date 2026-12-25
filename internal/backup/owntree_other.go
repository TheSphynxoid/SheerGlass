//go:build !linux

package backup

import "context"

// ownTree does nothing: only Linux has owners that matter to containers,
// and volume imports run on Linux agents.
func ownTree(context.Context, string, int, int) error { return nil }
