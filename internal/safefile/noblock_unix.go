//go:build unix

package safefile

import "syscall"

// noBlock keeps an open from waiting on a FIFO put where a file was checked.
const noBlock = syscall.O_NONBLOCK
