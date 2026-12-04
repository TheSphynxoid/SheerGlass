package upgrade

import "syscall"

// Exec replaces this process with path: a verified new release's upgrade
// runs in the same systemd unit, as root. It returns only on failure. Open
// files are close-on-exec (Go opens them so), the upgrade lock included.
func Exec(path string, argv, env []string) error {
	return syscall.Exec(path, argv, env)
}
