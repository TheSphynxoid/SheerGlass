//go:build !linux

package upgrade

// LockFile is held while an upgrade runs (Linux only).
const LockFile = "/run/sheerglass-upgrade.lock"

// Lock is a no-op off Linux, where upgrades refuse to run anyway.
func Lock() (func(), error) { return func() {}, nil }

// TryLock is a no-op off Linux.
func TryLock(string) (func(), error) { return func() {}, nil }

// ReadLock finds no lock off Linux, where no upgrade runs.
func ReadLock(string) LockState { return LockNoFile }

// TryLockExisting is a no-op off Linux.
func TryLockExisting(string) (func(), error) { return func() {}, nil }
