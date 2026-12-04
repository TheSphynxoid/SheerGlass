package upgrade

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Systemctl is the box's systemctl (the Systemd an upgrade uses on a box).
type Systemctl struct{}

// Systemctl runs systemctl with args, for at most 2 minutes.
func (Systemctl) Systemctl(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// IsActive reports whether unit is active.
func (Systemctl) IsActive(ctx context.Context, unit string) bool {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit).Run() == nil
}
