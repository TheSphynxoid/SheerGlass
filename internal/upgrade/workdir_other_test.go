//go:build !linux

package upgrade

// Off Linux the lock is a no-op.
const lockWorks = false
