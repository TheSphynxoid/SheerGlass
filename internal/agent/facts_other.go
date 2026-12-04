//go:build !linux && !windows

package agent

import "github.com/TheSphynxoid/sheerglass/internal/store"

// memoryMB is not measured on this platform.
func memoryMB() (int, error) { return 0, nil }

// disks are not measured on this platform.
func disks([]string) ([]store.Disk, error) { return nil, nil }
