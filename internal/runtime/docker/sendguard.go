package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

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

// guard is what a send is checked against: the ranges of every network
// SheerGlass made on the node, read from Docker (what the network holds,
// whatever its labels say: a pin made before labelPinned carries none), and
// whether one of them pins its range or may (pinned): only then is a host
// that can't be told refused too.
type guard struct {
	ranges []netip.Prefix
	pinned bool
	// gateways are the gateways Docker names of the networks that pin
	// nothing: the node's own address on each, never an app's, so a target
	// there (a store on the node itself) is sent to. One Docker does not
	// name is not guessed.
	gateways map[netip.Addr]bool
}

// guardRanges reads the guard from the managed networks on the node.
func (d *Driver) guardRanges(ctx context.Context) (guard, error) {
	nets, err := d.cli.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		return guard{}, fmt.Errorf("list networks: %w", err)
	}
	var g guard
	for _, n := range nets.Items {
		if !isManaged(n.Labels, d.Selector) {
			continue
		}
		g.ranges = append(g.ranges, subnets(n.Network)...)
		// The gateway of a network that pins nothing (labelled so): Docker
		// chose its range, and the gateway is the node's own address there.
		// A pin chooses its gateway, and one made before the label may be
		// a pin's: neither's is taken for the node.
		v, labelled := n.Labels[labelPinned]
		ownGateway := labelled && strings.Trim(v, ",") == ""
		for _, c := range n.IPAM.Config {
			if ownGateway && c.Gateway.IsValid() {
				if g.gateways == nil {
					g.gateways = map[netip.Addr]bool{}
				}
				g.gateways[c.Gateway.Unmap()] = true
			}
		}
		if v, labelled := n.Labels[labelPinned]; labelled {
			g.pinned = g.pinned || strings.Trim(v, ",") != ""
		} else if !d.unpinnedOld(n.Name) {
			g.pinned = true
		}
	}
	return g, nil
}

// unpinnedOld reports whether the network name, made before labelPinned,
// was found pinning nothing by the last plan of its network (notePins):
// until a plan has seen it, it may pin.
func (d *Driver) unpinnedOld(name string) bool {
	d.pinsMu.Lock()
	defer d.pinsMu.Unlock()
	pins, seen := d.oldPins[name]
	return seen && !pins
}

// notePins records, for each network of plans made before labelPinned,
// whether its spec pins a range (unpinnedOld).
func (d *Driver) notePins(plans []netPlan) {
	d.pinsMu.Lock()
	defer d.pinsMu.Unlock()
	for _, p := range plans {
		if p.existing == nil {
			continue
		}
		if _, labelled := p.existing.Labels[labelPinned]; labelled {
			continue
		}
		if d.oldPins == nil {
			d.oldPins = map[string]bool{}
		}
		d.oldPins[p.spec.Name] = p.spec.IPv4Subnet != "" || p.spec.IPv6Subnet != ""
	}
}

// sendsTo returns nil when the node may connect to host (what, for the
// refusal: "the registry ghcr.io"), an error with errSendRefused when it
// may not: an address of host is inside one of g's ranges, or host can't
// be resolved while a network pins a range.
func (d *Driver) sendsTo(ctx context.Context, what, host string, g guard) error {
	if host == "" || len(g.ranges) == 0 || d.LookupHost == nil {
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
			if !g.pinned {
				return nil
			}
			return fmt.Errorf("%s: %w: it can't be resolved, and a network on the node pins a range", what, errSendRefused)
		}
	}
	for _, a := range addrs {
		if g.gateways[a.Unmap()] {
			continue // the node's own address on that network
		}
		for _, r := range g.ranges {
			if r.Contains(a.Unmap()) {
				return fmt.Errorf("%s: %w: its address %s is in the range of a network on the node", what, errSendRefused, a.Unmap())
			}
		}
	}
	return nil
}

// guarded is the guard, empty when there is nothing to check (no managed
// network, or no resolver: a test's driver).
func (d *Driver) guarded(ctx context.Context) (guard, error) {
	if d.LookupHost == nil {
		return guard{}, nil
	}
	g, err := d.guardRanges(ctx)
	if err != nil {
		return guard{}, fmt.Errorf("%w: the node's networks can't be listed", errSendRefused)
	}
	return g, nil
}

// registryOK is sendsTo for the registries a pull of ref reaches: its own,
// and Docker's mirrors for Docker Hub's.
func (d *Driver) registryOK(ctx context.Context, ref string) error {
	g, err := d.guarded(ctx)
	if err != nil || len(g.ranges) == 0 {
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
		if err != nil && g.pinned {
			return fmt.Errorf("docker's registry mirrors: %w: they can't be read", errSendRefused)
		}
		hosts = append(hosts, ms...)
	}
	for _, h := range hosts {
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
		if err := d.sendsTo(ctx, "the registry "+h, h, g); err != nil {
			return err
		}
	}
	return nil
}

// RepoOK is sendsTo for a restic repository's host (backup.Restic.Allow):
// a repository whose host can't be told is refused while a network on the
// node pins a range. An rclone remote not named in rclone's config is
// refused on every node (backup.RcloneRemoteOK).
func (d *Driver) RepoOK(ctx context.Context, repo string) error {
	if err := backup.RcloneRemoteOK(repo); err != nil {
		return fmt.Errorf("the backup repository: %w: %w", errSendRefused, err)
	}
	g, err := d.guarded(ctx)
	if err != nil || len(g.ranges) == 0 {
		return err
	}
	h, known, why := d.repoHosts().Host(ctx, repo)
	if !known {
		if !g.pinned {
			return nil
		}
		return fmt.Errorf("the backup repository: %w: its host can't be told (%s), and a network on the node pins a range", errSendRefused, why)
	}
	return d.sendsTo(ctx, "the backup server "+h, h, g)
}

// repoHosts tells the hosts of backup repositories as the driver is set up
// to (ToolOutput, BackupHosts, Getenv).
func (d *Driver) repoHosts() backup.RepoHosts {
	getenv := d.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	return backup.RepoHosts{Getenv: getenv, Output: d.ToolOutput, Declared: d.BackupHosts}
}

// toolTimeout bounds one run of a local tool (RunTool), and toolOutputMax
// what of its output is read.
const (
	toolTimeout   = 10 * time.Second
	toolOutputMax = 4 << 20
)

// RunTool runs a local program by name, without a shell, with the agent's
// environment, and returns what it printed on its standard output, at most
// toolOutputMax. Its standard error is dropped: nothing of a tool's config
// is said.
func RunTool(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out limitedBuffer
	out.max = toolOutputMax
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil { // ran out of time: said so, not as a failure of the tool
			return nil, fmt.Errorf("%s: %w", name, ctx.Err())
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if out.over {
		return nil, fmt.Errorf("%s: its output is too large", name)
	}
	return out.b.Bytes(), nil
}

// limitedBuffer keeps the first max bytes written to it, and says when
// more came.
type limitedBuffer struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); len(p) > room {
		l.over = true
		if room > 0 {
			l.b.Write(p[:room])
		}
		return len(p), nil
	}
	return l.b.Write(p)
}
