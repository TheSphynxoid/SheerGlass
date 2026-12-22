package docker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
)

// Nothing of the node's own goes into an app's network. A pinned range is
// checked against what the node reaches when it is made (reached.go), but
// what the node reaches may change after: a registry or a backup server
// that comes to an address inside a range an app's network pins now. That
// network is kept (pinned.go), and so the node checks again at the moment
// it would connect: a pull, a registry's access check and every restic
// command first resolve where they go, and send nothing, the logins and
// the repository's password included, to an address inside a pinned range
// of a network SheerGlass made on the node. Where they go that can't be
// told (a host that doesn't resolve, an rclone: repository) is not sent to
// either while the node has such a network. With none, there is nothing to
// check.

// errSendRefused marks a connection the node did not make.
var errSendRefused = errors.New("nothing is sent there")

// pinnedRanges is the ranges the managed networks on the node pin.
func (d *Driver) pinnedRanges(ctx context.Context) ([]netip.Prefix, error) {
	nets, err := d.cli.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list networks: %w", err)
	}
	var out []netip.Prefix
	for _, n := range nets.Items {
		if !isManaged(n.Labels, d.Selector) || strings.Trim(n.Labels[labelPinned], ",") == "" {
			continue
		}
		out = append(out, subnets(n.Network)...)
	}
	return out, nil
}

// sendsTo returns nil when the node may connect to host (what, for the
// refusal: "the registry ghcr.io"), ranges being the pinned ranges on the
// node, an error with errSendRefused when it may not: an address of host
// is inside one of them, or host can't be resolved.
func (d *Driver) sendsTo(ctx context.Context, what, host string, ranges []netip.Prefix) error {
	if host == "" || len(ranges) == 0 || d.LookupHost == nil {
		return nil
	}
	var addrs []netip.Addr
	if a, perr := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")); perr == nil {
		addrs = []netip.Addr{a}
	} else {
		lctx, cancel := context.WithTimeout(ctx, reachTimeout)
		var err error
		addrs, err = d.LookupHost(lctx, host)
		cancel()
		if err != nil || len(addrs) == 0 {
			return fmt.Errorf("%s: %w: it can't be resolved, and a network on the node pins a range", what, errSendRefused)
		}
	}
	for _, a := range addrs {
		for _, r := range ranges {
			if r.Contains(a.Unmap()) {
				return fmt.Errorf("%s: %w: its address %s is in a range a network on the node pins", what, errSendRefused, a.Unmap())
			}
		}
	}
	return nil
}

// guarded is the pinned ranges on the node, nil when there is nothing to
// check (none, or no resolver: a test's driver).
func (d *Driver) guarded(ctx context.Context) ([]netip.Prefix, error) {
	if d.LookupHost == nil {
		return nil, nil
	}
	ranges, err := d.pinnedRanges(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: the node's pinned networks can't be listed", errSendRefused)
	}
	return ranges, nil
}

// registryOK is sendsTo for the registries a pull of ref reaches: its own,
// and Docker's mirrors for Docker Hub's.
func (d *Driver) registryOK(ctx context.Context, ref string) error {
	ranges, err := d.guarded(ctx)
	if err != nil || len(ranges) == 0 {
		return err
	}
	h, err := registryHost(ref)
	if err != nil {
		return fmt.Errorf("the registry of %s: %w: it can't be told", ref, errSendRefused)
	}
	hosts := []string{h}
	if h == "docker.io" {
		hosts = []string{"registry-1.docker.io"}
		ms, err := d.mirrors(ctx)
		if err != nil {
			return fmt.Errorf("docker's registry mirrors: %w: they can't be read", errSendRefused)
		}
		hosts = append(hosts, ms...)
	}
	for _, h := range hosts {
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
		if err := d.sendsTo(ctx, "the registry "+h, h, ranges); err != nil {
			return err
		}
	}
	return nil
}

// RepoOK is sendsTo for a restic repository's host (backup.Restic.Allow):
// a repository whose host can't be told is refused while a network on the
// node pins a range.
func (d *Driver) RepoOK(ctx context.Context, repo string) error {
	ranges, err := d.guarded(ctx)
	if err != nil || len(ranges) == 0 {
		return err
	}
	getenv := d.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	h, known := backup.RepoHost(repo, getenv)
	if !known {
		return fmt.Errorf("the backup repository: %w: its host can't be told, and a network on the node pins a range", errSendRefused)
	}
	return d.sendsTo(ctx, "the backup server "+h, h, ranges)
}
