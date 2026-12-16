//go:build !linux

package upgrade

import "errors"

// Off Linux the upgrade runs only in tests, and works on the disk.
func mountRAM(string) error { return errors.New("only on Linux") }

func unmountRAM(string) error { return nil }

func memAvailable() (int64, bool) { return 0, false }

func sameDisk(a, b string) bool { return true }
