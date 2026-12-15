//go:build !linux

package docker

const canStatfs = false

func statfs(string) (used, total int64, err error) { return 0, 0, nil }
