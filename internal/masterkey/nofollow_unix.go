//go:build unix

package masterkey

import "syscall"

// noFollow opens a file without following a link at its name, and without
// waiting on a FIFO put there.
const noFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
