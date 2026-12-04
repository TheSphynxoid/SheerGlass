//go:build !linux

package docker

func chown(string, int, int) error { return nil }

func fileGroup(string) (int, bool) { return 0, false }
