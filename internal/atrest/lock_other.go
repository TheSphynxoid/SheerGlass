//go:build !linux

package atrest

// lockFolder locks nothing: SheerGlass runs on Linux, and two rewraps at
// once damage nothing without the lock either.
func lockFolder(string) (func(), error) { return nil, nil }
