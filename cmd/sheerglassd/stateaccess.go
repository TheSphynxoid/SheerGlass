package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/TheSphynxoid/sheerglass/internal/masterkey"
)

// stateAccess is who may run a command that opens the state database while
// the server is stopped (scrub, clear-setting): the state folder's owner, the
// server's user. With the key bound to the TPM only root opens it, so root
// may then too; done gives back to the folder's owner what root made there,
// and must run once the database is closed. Anyone else is refused.
func stateAccess(stateDir string) (done func() error, err error) {
	if rotateAsRoot() {
		if _, err := os.Lstat(filepath.Join(stateDir, masterkey.BoundFile)); err == nil {
			before := owners(stateDir)
			return func() error {
				if err := giveBack(stateDir, before); err != nil {
					return fmt.Errorf("giving the state folder's files back to its owner: %w; chown them to the server's user before it starts", err)
				}
				return nil
			}, nil
		}
	}
	if err := ownState(stateDir); err != nil {
		return nil, err
	}
	return func() error { return nil }, nil
}
