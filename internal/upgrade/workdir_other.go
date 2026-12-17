//go:build !linux

package upgrade

import (
	"errors"
	"os"
)

// Off Linux the upgrade runs only in tests, and works on the disk.
func mountRAM(string) error { return errors.New("only on Linux") }

// unmountRAM removes the folder, as on Linux once nothing is mounted there:
// nothing is ever mounted off Linux.
func unmountRAM(dir string) error {
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func memAvailable() (int64, bool) { return 0, false }

func sameDisk(a, b string) bool { return true }
