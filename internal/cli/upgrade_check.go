package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/units"
)

// updateCheckTimeout bounds how long `upgrade --check` follows the check;
// the box stops one after 15 minutes.
const updateCheckTimeout = 20 * time.Minute

// upgradeCheck asks the box to look for releases now and, unless noWait,
// follows the check to its end and says what it found.
func (c *CLI) upgradeCheck(ctx context.Context, f *flags, noWait bool) error {
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	got, err := cl.RequestUpdateCheck(ctx)
	if err != nil {
		c.showSecurity(ctx, cl)
	}
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return errors.New("this server is from before v0.19.0 and can't be asked to check; on the box, run `sudo systemctl start " + units.CheckService + "`")
	}
	if err != nil {
		return err
	}
	if got.State == api.UpdateCheckRunning {
		fmt.Fprintln(c.Stdout, "the box is already checking for releases")
	} else {
		fmt.Fprintln(c.Stdout, "asked the box to check for releases")
	}
	if noWait {
		return nil
	}
	info, err := c.followCheck(ctx, cl)
	if err != nil {
		c.showSecurity(ctx, cl)
		return err
	}
	if info.Check.State != api.UpdateCheckDone {
		c.printSecurity(info)
		return errors.New(info.Check.Message)
	}
	fmt.Fprintf(c.Stdout, "done at %s\n", info.Check.EndedAt.Format(time.RFC3339))
	c.printSecurity(info)
	if info.Latest == "" || semver.Compare(info.Latest, info.Running) <= 0 {
		fmt.Fprintf(c.Stdout, "there is no newer release than the running %s\n", orDash(info.Running))
		return nil
	}
	fmt.Fprintf(c.Stdout, "%s is available (running %s); to install it: sheerglass upgrade\n", info.Latest, orDash(info.Running))
	if info.LatestPatch != "" && info.LatestPatch != info.Latest {
		fmt.Fprintf(c.Stdout, "%s is the newest patch of the running %s; to install that instead: sheerglass upgrade --to %s\n",
			info.LatestPatch, semver.MajorMinor(info.Running), info.LatestPatch)
	}
	return nil
}

// showSecurity prints what the server knows of its security although the
// check did not go well. The error that follows is the check's; one of this
// look is not added to it.
func (c *CLI) showSecurity(ctx context.Context, cl *api.Client) {
	ctx, cancel := context.WithTimeout(ctx, defaultUpgradeCall)
	defer cancel()
	if info, err := cl.Update(ctx); err == nil {
		c.printSecurity(info)
	}
}

// followCheck polls the box until the check ends, and prints each state it
// is in meanwhile. A server that restarts is asked again for a while.
func (c *CLI) followCheck(ctx context.Context, cl *api.Client) (*api.UpdateInfo, error) {
	retry, call := c.UpgradeRetry, c.UpgradeCall
	if retry <= 0 {
		retry = defaultUpgradeRetry
	}
	if call <= 0 {
		call = defaultUpgradeCall
	}
	var out *api.UpdateInfo
	var downSince time.Time
	last := ""
	err := c.await(ctx, updateCheckTimeout, func() error {
		return fmt.Errorf("the check did not end within %s; `journalctl -u %s` on the box says why", updateCheckTimeout, units.CheckService)
	}, func(ctx context.Context) (bool, error) {
		pctx, cancel := context.WithTimeout(ctx, call)
		defer cancel()
		info, err := cl.Update(pctx)
		if err != nil {
			var ae *api.Error
			if errors.As(err, &ae) && ae.Status < 500 || ctx.Err() != nil {
				return false, err
			}
			if downSince.IsZero() {
				downSince = time.Now()
			}
			if time.Since(downSince) > retry {
				return false, fmt.Errorf("the box has not answered for %s (%w); the check may still be running", retry, err)
			}
			return false, nil
		}
		downSince = time.Time{}
		if info.Check == nil {
			return false, errors.New("the server does not say how the check goes")
		}
		if s := info.Check.State; s == api.UpdateCheckAsked || s == api.UpdateCheckRunning {
			if s != last {
				last = s
				fmt.Fprintln(c.Stdout, s)
			}
			return false, nil
		}
		out = info
		return true, nil
	})
	return out, err
}
