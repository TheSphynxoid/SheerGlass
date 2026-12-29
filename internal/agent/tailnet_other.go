//go:build !linux

package agent

import (
	"context"
	"io/fs"
	"net"
	"os"
	"path/filepath"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
)

// dialTailnet connects to tailscaled's socket in dir by its path, refusing
// a link there: sg-tailnet runs on Linux alone, and this serves tests and
// development elsewhere (tailnet_linux.go is the one that runs on a box).
//
// Off Linux the dial is made as the agent's own uid, with no drop to
// tailnetUID (a root caller has tailscaled's write rights), and the poll
// still says tailnet=1. No pair ever runs there to be asked: the driver
// reads a holder's routes from the host's /proc, which such a system does
// not have, so it stops the pair (tailnet-route-unread) before any check
// could reach it.
func dialTailnet(ctx context.Context, _, dir string) (net.Conn, error) {
	p := filepath.Join(dir, ingress.TailnetSocket)
	if fi, err := os.Lstat(p); err != nil || fi.Mode()&fs.ModeSymlink != 0 {
		return nil, errTailnetSocket
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", p)
	if err != nil {
		return nil, errTailnetUnreached
	}
	return c, nil
}
