package api

import (
	"fmt"
	"net"
	"os"
	"strconv"
)

// listenFDStart is the first file descriptor systemd passes to a
// socket-activated service (SD_LISTEN_FDS_START).
const listenFDStart = 3

// activated reports whether the environment hands this process listening
// sockets from systemd (LISTEN_PID is this process and LISTEN_FDS >= 1).
func activated(getenv func(string) string, pid int) bool {
	if getenv("LISTEN_PID") != strconv.Itoa(pid) {
		return false
	}
	n, err := strconv.Atoi(getenv("LISTEN_FDS"))
	return err == nil && n >= 1
}

// listener is the socket to serve on: the one sheerglassd.socket passes
// when socket-activated (it holds the address across restarts), else a new
// one bound to addr. An activated socket on another address than addr is
// refused: the socket unit was not reinstalled after listen changed.
func listener(addr string) (net.Listener, error) {
	if !activated(os.Getenv, os.Getpid()) {
		return net.Listen("tcp", addr)
	}
	for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		os.Unsetenv(k)
	}
	f := os.NewFile(listenFDStart, "sheerglassd.socket")
	l, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("socket from systemd: %w", err)
	}
	if err := sameAddr(l.Addr().String(), addr); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// sameAddr refuses a socket bound elsewhere than listen.
func sameAddr(got, listen string) error {
	g, err1 := net.ResolveTCPAddr("tcp", got)
	w, err2 := net.ResolveTCPAddr("tcp", listen)
	if err1 != nil || err2 != nil || !g.IP.Equal(w.IP) || g.Port != w.Port {
		return fmt.Errorf("sheerglassd.socket listens on %s but listen is %s; run `sheerglassd install-units` and restart", got, listen)
	}
	return nil
}
