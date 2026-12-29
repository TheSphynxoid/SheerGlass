package agent

import (
	"context"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
	"golang.org/x/sys/unix"
)

// On Linux the verifier's socket is bound to its interface
// (SO_BINDTODEVICE, root's): here loopback's, with 127.0.0.1, which a
// connection through loopback still reaches; bound to another interface,
// the same address is reached by no connection through loopback, as a
// container of another network reaches no verifier bound to sg-edge.
func TestVerifierSocketBoundToItsInterface(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("SO_BINDTODEVICE needs root")
	}
	lc := net.ListenConfig{Control: verifyControl("lo")}
	l, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	raw, err := l.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var dev string
	var gerr error
	raw.Control(func(fd uintptr) { dev, gerr = unix.GetsockoptString(int(fd), syscall.SOL_SOCKET, unix.SO_BINDTODEVICE) })
	if gerr != nil || dev != "lo" {
		t.Errorf("bound to %q, %v", dev, gerr)
	}
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
		}
	}()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatalf("through loopback: %v", err)
	}
	c.Close()
}

func TestVerifierSocketRefusesAnotherInterface(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("SO_BINDTODEVICE needs root")
	}
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	other := ""
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 && i.Flags&net.FlagUp != 0 {
			other = i.Name
			break
		}
	}
	if other == "" {
		t.Skip("no interface but loopback")
	}
	lc := net.ListenConfig{Control: verifyControl(other)}
	l, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	d := net.Dialer{Timeout: testwait.Ceiling}
	if c, err := d.Dial("tcp4", l.Addr().String()); err == nil {
		c.Close()
		t.Errorf("a connection through loopback reached a socket bound to %s", other)
	}
}
