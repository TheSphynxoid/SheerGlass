//go:build !linux

package nofollow

import (
	"context"
	"os/exec"
)

// Command is ErrUnsupported off Linux: there is no nosymfollow.
func Command(ctx context.Context, dir string, write bool, path string, args ...string) (*exec.Cmd, error) {
	return nil, ErrUnsupported
}
