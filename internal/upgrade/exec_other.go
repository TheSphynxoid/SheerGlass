//go:build !linux

package upgrade

import "errors"

// Exec is Linux-only; the upgrades that use it refuse to run elsewhere.
func Exec(path string, argv, env []string) error {
	return errors.New("exec of the new release needs Linux")
}
