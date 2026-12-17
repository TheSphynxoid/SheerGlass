// Package nodump keeps a process that holds keys from leaving them in a core
// dump, or in /proc for another process of the same user to read.
package nodump

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// AllowEnv, set to 1 in the process's environment, leaves dumps on: for an
// operator who debugs a crash on purpose (docs/install.md, "Core dumps").
const AllowEnv = "SHEERGLASS_ALLOW_CORE_DUMPS"

// Set marks the process not dumpable (PR_SET_DUMPABLE 0), which also makes its
// /proc files root's, and sets its core limit, soft and hard, to 0, which the
// programs it runs inherit. The mark alone is what works where dumps are
// piped to a program (Ubuntu's apport, systemd-coredump): Linux does not apply
// the limit then. An exec clears the mark, so a program calls Set first in
// main. allowed reports that AllowEnv left dumps on.
func Set() (allowed bool, err error) {
	if os.Getenv(AllowEnv) == "1" {
		return true, nil
	}
	var errs []error
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		errs = append(errs, fmt.Errorf("mark the process not dumpable: %w", err))
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		errs = append(errs, fmt.Errorf("set the core limit to 0: %w", err))
	}
	return false, errors.Join(errs...)
}

// Dumpable is the process's PR_GET_DUMPABLE.
func Dumpable() (int, error) {
	return unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
}
