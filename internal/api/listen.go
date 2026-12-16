package api

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
)

// listenFDStart is the first file descriptor systemd passes to a
// socket-activated service (SD_LISTEN_FDS_START).
const listenFDStart = 3

// The names systemd gives the two sockets' descriptors (LISTEN_FDNAMES):
// FileDescriptorName= in the socket unit, which defaults to the unit's name.
const (
	PrivateSocketName = "sheerglassd.socket"
	PublicSocketName  = "sheerglassd-public.socket"
)

// activated reports whether the environment hands this process listening
// sockets from systemd (LISTEN_PID is this process and LISTEN_FDS >= 1).
func activated(getenv func(string) string, pid int) bool {
	if getenv("LISTEN_PID") != strconv.Itoa(pid) {
		return false
	}
	n, err := strconv.Atoi(getenv("LISTEN_FDS"))
	return err == nil && n >= 1
}

// activation is the set of sockets systemd passed: n descriptors from
// listenFDStart, with their names when systemd named them all.
type activation struct {
	n     int
	names []string // nil when LISTEN_FDNAMES was absent or did not match n
}

// readActivation parses the systemd environment, nil when not activated.
func readActivation(getenv func(string) string, pid int) *activation {
	if !activated(getenv, pid) {
		return nil
	}
	n, _ := strconv.Atoi(getenv("LISTEN_FDS"))
	a := &activation{n: n}
	if v := getenv("LISTEN_FDNAMES"); v != "" {
		if names := strings.Split(v, ":"); len(names) == n {
			a.names = names
		}
	}
	return a
}

// fd is the descriptor of the socket called name. Without names (a unit
// from before the public socket) the only socket is the private one.
func (a *activation) fd(name string) (int, bool) {
	if a.names == nil {
		return listenFDStart, name == PrivateSocketName
	}
	for i, n := range a.names {
		if n == name {
			return listenFDStart + i, true
		}
	}
	return 0, false
}

var (
	envOnce sync.Once
	envAct  *activation
)

// processActivation reads the systemd environment once and removes it, so
// no child process inherits it and a second listener sees the same sockets.
func processActivation() *activation {
	envOnce.Do(func() {
		envAct = readActivation(os.Getenv, os.Getpid())
		for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
			os.Unsetenv(k)
		}
	})
	return envAct
}

// SocketPassed reports whether systemd passed this process the socket called
// name, which holds its address whether or not the process serves on it.
func SocketPassed(name string) bool {
	act := processActivation()
	if act == nil {
		return false
	}
	_, ok := act.fd(name)
	return ok
}

// fileListener turns a descriptor systemd passed into a listener.
func fileListener(fd int, name string) (net.Listener, error) {
	f := os.NewFile(uintptr(fd), name)
	l, err := net.FileListener(f)
	f.Close()
	return l, err
}

// listener is the socket named name (PrivateSocketName or PublicSocketName)
// to serve on: the one systemd passes when socket-activated (it holds the
// address across restarts), else a new one bound to addr. An activated
// socket on another address than addr, or a socket systemd did not pass, is
// refused: the socket units were not reinstalled after the config changed.
func listener(name, addr string) (net.Listener, error) {
	return listenerFor(processActivation(), fileListener, name, addr)
}

func listenerFor(act *activation, mk func(fd int, name string) (net.Listener, error), name, addr string) (net.Listener, error) {
	if act == nil {
		return net.Listen("tcp", addr)
	}
	key := "listen"
	if name == PublicSocketName {
		key = "public_listen"
	}
	fd, ok := act.fd(name)
	if !ok {
		return nil, fmt.Errorf("systemd passed no %s but %s is set; run `sheerglassd install-units` and restart", name, key)
	}
	l, err := mk(fd, name)
	if err != nil {
		return nil, fmt.Errorf("socket from systemd: %w", err)
	}
	if addr != "" {
		if err := sameAddr(name, key, l.Addr().String(), addr); err != nil {
			l.Close()
			return nil, err
		}
	}
	return l, nil
}

// sameAddr refuses a socket bound elsewhere than the config says.
func sameAddr(name, key, got, want string) error {
	g, err1 := net.ResolveTCPAddr("tcp", got)
	w, err2 := net.ResolveTCPAddr("tcp", want)
	if err1 != nil || err2 != nil || !g.IP.Equal(w.IP) || g.Port != w.Port {
		return fmt.Errorf("%s listens on %s but %s is %s; run `sheerglassd install-units` and restart", name, got, key, want)
	}
	return nil
}
