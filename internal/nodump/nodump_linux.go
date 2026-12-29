// Package nodump keeps a process that holds keys from leaving them in a core
// dump, or in /proc for another process of the same user to read.
package nodump

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// AllowEnv, set to 1 in the process's environment, leaves dumps on: for an
// operator who debugs a crash on purpose (docs/install.md, "Core dumps").
const AllowEnv = "SHEERGLASS_ALLOW_CORE_DUMPS"

// Set marks the process not dumpable (PR_SET_DUMPABLE 0), which also makes its
// /proc files root's, sets its core limit, soft and hard, to 0, and empties
// its coredump_filter; the programs it runs inherit the last two. The mark alone is what works where dumps are
// piped to a program (Ubuntu's apport, systemd-coredump): Linux does not apply
// the limit then. An exec clears the mark, so a program calls Set first in
// main. allowed reports that AllowEnv left dumps on.
func Set() (allowed bool, err error) {
	if os.Getenv(AllowEnv) == "1" {
		return true, nil
	}
	var errs []error
	// First, while its /proc files are still its own (the mark makes them
	// root's). The programs it runs (restic, with a repository's password) are
	// dumpable again after their exec, and a pipe handler such as Apport
	// ignores the limit. They keep this filter across fork and exec: a dump
	// of them carries no memory, so no environment, stack or heap.
	if err := os.WriteFile("/proc/self/coredump_filter", []byte("0"), 0); err != nil {
		errs = append(errs, fmt.Errorf("empty the coredump filter: %w", err))
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		errs = append(errs, fmt.Errorf("mark the process not dumpable: %w", err))
	} else {
		chosen.Store(1)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		errs = append(errs, fmt.Errorf("set the core limit to 0: %w", err))
	}
	return false, errors.Join(errs...)
}

// chosen is 1 + the dumpable flag Set gave the process; 0 when it gave
// none.
var chosen atomic.Int32

// Chosen is the dumpable flag Set gave the process, for code that changes
// a thread's effective uid (which makes Linux set the flag to the
// system's suid_dumpable) to put back; false when Set gave none (dumps
// allowed, or Set not called).
func Chosen() (int, bool) {
	v := chosen.Load()
	return int(v) - 1, v != 0
}

// Dumpable is the process's PR_GET_DUMPABLE.
func Dumpable() (int, error) {
	return unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
}
