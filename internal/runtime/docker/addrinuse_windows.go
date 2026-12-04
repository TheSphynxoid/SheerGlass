package docker

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

func isAddrInUse(err error) bool {
	return errors.Is(err, syscall.Errno(windows.WSAEADDRINUSE)) || errors.Is(err, syscall.EADDRINUSE)
}
