package upgrade

// LockState is what a process that may not open a lock file can tell of it
// (ReadLock). Who asks decides what not knowing means.
type LockState int

const (
	LockUnreadable LockState = iota // the file or the list of locks can't be read
	LockNoFile                      // nobody took the lock since its folder was made
	LockFree
	// LockUnsure: a lock is held on a file with the same number on another
	// device. That is another file, or this one where the list names its
	// device differently than stat does, as on btrfs.
	LockUnsure
	LockIsHeld
)

// UpgradeRuns is the answer for the upgrade lock (LockFile). It lies in /run,
// a tmpfs, where the device is always right: LockUnsure is another file's
// lock. What can't be read counts as held.
func (s LockState) UpgradeRuns() bool { return s == LockIsHeld || s == LockUnreadable }
