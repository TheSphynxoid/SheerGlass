//go:build !linux

package docker

import "errors"

// endProcess is not done off Linux: an exec ends at its own bound there.
func endProcess(pid int, containerID string, progs []string) error {
	return errors.New("not on Linux")
}
