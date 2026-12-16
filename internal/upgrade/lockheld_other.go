//go:build !linux

package upgrade

// LockHeld can't tell off Linux.
func LockHeld(string) (held, known bool) { return false, false }
