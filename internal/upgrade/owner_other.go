//go:build !linux

package upgrade

import "os"

// owner is a no-op off Linux, where the upgrade runs only in tests.
type owner struct{}

func ownerOf(p string) (owner, error) {
	_, err := os.Stat(p)
	return owner{}, err
}

func (owner) applyFile(*os.File) error { return nil }

func (owner) apply(string) error { return nil }
