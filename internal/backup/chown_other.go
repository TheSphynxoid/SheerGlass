//go:build !linux

package backup

func lchown(string, int, int) error { return nil }
