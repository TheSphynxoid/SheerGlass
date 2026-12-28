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
